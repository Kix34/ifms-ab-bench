//! Integration tests for JWT authentication, revocation and RBAC (EXP-06 evidence).
//!
//! Each test gets a fresh PostgreSQL database (`#[sqlx::test]`, migrations applied) and an
//! in-process Tonic server built by `app::serve`, i.e. the production middleware stack.
//! Requires `DATABASE_URL` pointing to a PostgreSQL server where the user may create databases
//! (e.g. `docker compose -f docker-compose.yml -f compose.dev.yaml up -d postgres`).

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ifms_backend::{
    app::{self, AppState},
    auth::revocation,
    proto::v1::{
        CheckRequest, LoginRequest, LogoutRequest, Role as PbRole, WhoAmIRequest,
        auth_service_client::AuthServiceClient, health_service_client::HealthServiceClient,
    },
    security::{
        Permission, Role, Secret,
        jwt::{DEFAULT_AUDIENCE, DEFAULT_ISSUER, JwtConfig, JwtService, now_secs},
        password::hash_password,
    },
    users,
};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde_json::{Value, json};
use sqlx::PgPool;
use std::sync::Arc;
use tonic::{Code, Request, transport::Channel, transport::server::TcpIncoming};
use uuid::Uuid;

/// Test-only password; never a real credential.
const TEST_PASSWORD: &str = "test-only-password-1";

fn session_token(meta: &tonic::metadata::MetadataMap) -> String {
    let value = meta.get("set-cookie").unwrap().to_str().unwrap();
    ifms_backend::auth::cookie::token_from_set_cookie(value)
        .unwrap()
        .to_string()
}

struct TestApp {
    addr: std::net::SocketAddr,
    secret: Vec<u8>,
    users: Users,
}

struct Users {
    admin_a: Uuid,
    operator_a: Uuid,
    viewer_a: Uuid,
}

async fn start(pool: PgPool) -> TestApp {
    // Random 256-bit key per test run (two v4 UUIDs = 32 random bytes).
    let mut secret = Uuid::new_v4().as_bytes().to_vec();
    secret.extend_from_slice(Uuid::new_v4().as_bytes());
    let jwt = Arc::new(
        JwtService::new(&JwtConfig {
            secret: Secret::new(secret.clone()),
            issuer: DEFAULT_ISSUER.into(),
            audience: DEFAULT_AUDIENCE.into(),
        })
        .unwrap(),
    );
    let users = seed(&pool).await;

    let incoming = TcpIncoming::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = incoming.local_addr().unwrap();
    let state = AppState {
        pool,
        jwt,
        login_policy: Default::default(),
        upload_dir: std::env::temp_dir().join(format!("ifms-test-uploads-{}", Uuid::new_v4())),
        mailer: None,
        self_registration: false,
        totp: None,
        #[cfg(feature = "vuln-lab")]
        lab: Default::default(),
    };
    tokio::spawn(async move {
        app::serve(state, incoming, std::future::pending())
            .await
            .unwrap();
    });
    TestApp {
        addr,
        secret,
        users,
    }
}

async fn seed(pool: &PgPool) -> Users {
    let hash = hash_password(TEST_PASSWORD).unwrap();
    let mut ids = Vec::new();
    for (org, suffix) in [("Company A", "a"), ("Company B", "b")] {
        let org_id: Uuid =
            sqlx::query_scalar("INSERT INTO organizations (name) VALUES ($1) RETURNING id")
                .bind(org)
                .fetch_one(pool)
                .await
                .unwrap();
        for (login, role) in [
            ("admin", "ADMIN"),
            ("operator", "OPERATOR"),
            ("viewer", "VIEWER"),
        ] {
            let id: Uuid = sqlx::query_scalar(
                "INSERT INTO users (organization_id, role_id, email, password_hash, display_name)
                 SELECT $1, r.id, $2, $3, $4 FROM roles r WHERE r.code = $5 RETURNING id",
            )
            .bind(org_id)
            .bind(format!("{login}_{suffix}@ifms.test"))
            .bind(&hash)
            .bind(format!("{login}_{suffix}"))
            .bind(role)
            .fetch_one(pool)
            .await
            .unwrap();
            ids.push(id);
        }
    }
    Users {
        admin_a: ids[0],
        operator_a: ids[1],
        viewer_a: ids[2],
    }
}

impl TestApp {
    async fn auth(&self) -> AuthServiceClient<Channel> {
        AuthServiceClient::connect(format!("http://{}", self.addr))
            .await
            .unwrap()
    }

    async fn login(&self, email: &str) -> String {
        let res = self
            .auth()
            .await
            .login(LoginRequest {
                email: email.into(),
                password: TEST_PASSWORD.into(),
            })
            .await
            .unwrap();
        session_token(res.metadata())
    }

    fn valid_claims(&self, user: Uuid) -> Value {
        let now = now_secs();
        json!({
            "sub": user.to_string(), "iss": DEFAULT_ISSUER, "aud": DEFAULT_AUDIENCE,
            "exp": now + 600, "iat": now, "jti": Uuid::new_v4().to_string(),
        })
    }

    fn sign(&self, claims: &Value) -> String {
        sign_with(claims, &self.secret)
    }
}

fn sign_with(claims: &Value, secret: &[u8]) -> String {
    encode(
        &Header::new(Algorithm::HS256),
        claims,
        &EncodingKey::from_secret(secret).unwrap(),
    )
    .unwrap()
}

fn bearer<T>(msg: T, token: &str) -> Request<T> {
    let mut req = Request::new(msg);
    req.metadata_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    req
}

async fn who_am_i_code(app: &TestApp, token: &str) -> Code {
    match app
        .auth()
        .await
        .who_am_i(bearer(WhoAmIRequest {}, token))
        .await
    {
        Ok(_) => Code::Ok,
        Err(s) => {
            // Rejections never reveal the specific reason.
            if s.code() == Code::Unauthenticated {
                assert_eq!(s.message(), "invalid or expired token");
            }
            s.code()
        }
    }
}

// ---------------------------------------------------------------- public endpoints

#[sqlx::test]
async fn health_check_is_public(pool: PgPool) {
    let app = start(pool).await;
    let mut c = HealthServiceClient::connect(format!("http://{}", app.addr))
        .await
        .unwrap();
    let res = c.check(CheckRequest {}).await.unwrap().into_inner();
    assert_eq!(res.status, "SERVING");
}

// ---------------------------------------------------------------- login / passwords

#[sqlx::test]
async fn correct_password_returns_token_and_current_user(pool: PgPool) {
    let app = start(pool).await;
    let res = app
        .auth()
        .await
        .login(LoginRequest {
            email: "  Admin_A@IFMS.test ".into(),
            password: TEST_PASSWORD.into(),
        })
        .await
        .unwrap();
    let set_cookie = res
        .metadata()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let access_token = session_token(res.metadata());
    let res = res.into_inner();
    // The token is delivered only as a hardened HttpOnly cookie.
    for attr in [
        "__Host-ifms_session=",
        "Path=/",
        "Secure",
        "HttpOnly",
        "SameSite=Strict",
    ] {
        assert!(set_cookie.contains(attr), "cookie lacks {attr}");
    }
    assert_eq!(res.expires_in_seconds, 900);
    let user = res.user.unwrap();
    assert_eq!(user.email, "admin_a@ifms.test");
    assert_eq!(user.role, PbRole::Admin as i32);
    assert_eq!(user.organization_name, "Company A");
    assert!(user.permissions.contains(&"audit:read".to_string()));

    // The token contains identity only — no role, organization or password.
    let payload: Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(access_token.split('.').nth(1).unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(payload["sub"], app.users.admin_a.to_string());
    for forbidden in ["role", "org", "organization_id", "password", "email"] {
        assert!(
            payload.get(forbidden).is_none(),
            "token must not contain {forbidden}"
        );
    }
    assert_eq!(who_am_i_code(&app, &access_token).await, Code::Ok);
}

#[sqlx::test]
async fn session_cookie_authenticates_and_logout_clears_it(pool: PgPool) {
    let app = start(pool).await;
    let token = app.login("admin_a@ifms.test").await;
    let with_cookie = |cookie: String| {
        let mut req = Request::new(WhoAmIRequest {});
        req.metadata_mut().insert("cookie", cookie.parse().unwrap());
        req
    };

    // The browser path: only the cookie, no Authorization header.
    let who = app
        .auth()
        .await
        .who_am_i(with_cookie(format!("theme=x; __Host-ifms_session={token}")))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(who.user.unwrap().email, "admin_a@ifms.test");
    assert!(who.expires_at > now_secs() as i64);

    // A cookie with another name is not a session.
    let err = app
        .auth()
        .await
        .who_am_i(with_cookie(format!("ifms_session={token}")))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::Unauthenticated);

    // Logout (via cookie) revokes the token and expires the cookie.
    let mut req = Request::new(LogoutRequest {});
    req.metadata_mut().insert(
        "cookie",
        format!("__Host-ifms_session={token}").parse().unwrap(),
    );
    let res = app.auth().await.logout(req).await.unwrap();
    let cleared = res.metadata().get("set-cookie").unwrap().to_str().unwrap();
    assert!(cleared.contains("Max-Age=0"));
    let err = app
        .auth()
        .await
        .who_am_i(with_cookie(format!("__Host-ifms_session={token}")))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::Unauthenticated);
}

#[sqlx::test]
async fn invalid_password_is_rejected_with_generic_error(pool: PgPool) {
    let app = start(pool.clone()).await;
    let mut c = app.auth().await;
    let wrong = c
        .login(LoginRequest {
            email: "admin_a@ifms.test".into(),
            password: "wrong-password".into(),
        })
        .await
        .unwrap_err();
    let unknown = c
        .login(LoginRequest {
            email: "nobody@ifms.test".into(),
            password: TEST_PASSWORD.into(),
        })
        .await
        .unwrap_err();
    // Same code and message for wrong password and unknown user (no user enumeration).
    assert_eq!(wrong.code(), Code::Unauthenticated);
    assert_eq!(unknown.code(), Code::Unauthenticated);
    assert_eq!(wrong.message(), unknown.message());
    assert_eq!(wrong.message(), "invalid email or password");

    let empty = c
        .login(LoginRequest {
            email: "".into(),
            password: "".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(empty.code(), Code::InvalidArgument);

    // Failed attempts are audited without credentials.
    let rows: Vec<(String, Value)> =
        sqlx::query_as("SELECT action, details FROM audit_logs WHERE action = 'LOGIN_FAILED'")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(rows.len(), 2);
    for (_, details) in rows {
        let text = details.to_string();
        assert!(
            !text.contains("wrong-password")
                && !text.contains(TEST_PASSWORD)
                && !text.contains('@')
        );
    }
}

#[sqlx::test]
async fn inactive_user_cannot_log_in(pool: PgPool) {
    let app = start(pool.clone()).await;
    sqlx::query("UPDATE users SET is_active = false WHERE id = $1")
        .bind(app.users.viewer_a)
        .execute(&pool)
        .await
        .unwrap();
    let err = app
        .auth()
        .await
        .login(LoginRequest {
            email: "viewer_a@ifms.test".into(),
            password: TEST_PASSWORD.into(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::Unauthenticated);
}

// ---------------------------------------------------------------- bearer token validation

#[sqlx::test]
async fn missing_or_malformed_bearer_is_rejected(pool: PgPool) {
    let app = start(pool).await;
    let mut c = app.auth().await;
    let err = c.who_am_i(WhoAmIRequest {}).await.unwrap_err();
    assert_eq!(err.code(), Code::Unauthenticated);
    assert_eq!(err.message(), "authentication required");
    assert_eq!(
        c.logout(LogoutRequest {}).await.unwrap_err().code(),
        Code::Unauthenticated
    );

    let mut req = Request::new(WhoAmIRequest {});
    req.metadata_mut()
        .insert("authorization", "Basic YWRtaW46YWRtaW4=".parse().unwrap());
    assert_eq!(
        c.who_am_i(req).await.unwrap_err().code(),
        Code::Unauthenticated
    );
}

#[sqlx::test]
async fn invalid_signature_is_rejected(pool: PgPool) {
    let app = start(pool).await;
    let token = sign_with(
        &app.valid_claims(app.users.admin_a),
        b"attacker-chosen-secret-32-bytes-long!!",
    );
    assert_eq!(who_am_i_code(&app, &token).await, Code::Unauthenticated);
}

#[sqlx::test]
async fn expired_token_is_rejected(pool: PgPool) {
    let app = start(pool).await;
    let now = now_secs();
    let mut claims = app.valid_claims(app.users.admin_a);
    claims["iat"] = json!(now - 1000);
    claims["exp"] = json!(now - 100);
    assert_eq!(
        who_am_i_code(&app, &app.sign(&claims)).await,
        Code::Unauthenticated
    );
}

#[sqlx::test]
async fn wrong_issuer_or_audience_is_rejected(pool: PgPool) {
    let app = start(pool).await;
    let mut iss = app.valid_claims(app.users.admin_a);
    iss["iss"] = json!("https://evil.example");
    assert_eq!(
        who_am_i_code(&app, &app.sign(&iss)).await,
        Code::Unauthenticated
    );
    let mut aud = app.valid_claims(app.users.admin_a);
    aud["aud"] = json!("another-service");
    assert_eq!(
        who_am_i_code(&app, &app.sign(&aud)).await,
        Code::Unauthenticated
    );
}

#[sqlx::test]
async fn missing_claims_are_rejected(pool: PgPool) {
    let app = start(pool).await;
    for claim in ["sub", "iss", "aud", "exp", "iat", "jti"] {
        let mut claims = app.valid_claims(app.users.admin_a);
        claims.as_object_mut().unwrap().remove(claim);
        assert_eq!(
            who_am_i_code(&app, &app.sign(&claims)).await,
            Code::Unauthenticated,
            "without {claim}"
        );
    }
}

#[sqlx::test]
async fn alg_none_is_rejected(pool: PgPool) {
    let app = start(pool).await;
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#);
    let payload =
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&app.valid_claims(app.users.admin_a)).unwrap());
    assert_eq!(
        who_am_i_code(&app, &format!("{header}.{payload}.")).await,
        Code::Unauthenticated
    );
}

#[sqlx::test]
async fn validly_signed_token_for_unknown_user_is_rejected(pool: PgPool) {
    let app = start(pool).await;
    let token = app.sign(&app.valid_claims(Uuid::new_v4()));
    assert_eq!(who_am_i_code(&app, &token).await, Code::Unauthenticated);
}

/// ASVS 5.0.0 V9.1.3: the verification key comes only from the server configuration. A token
/// that names its own key source (`jku`, `x5u`, `kid`) or embeds a key (`jwk`) and is signed with
/// the attacker's key is rejected; the header fields do not change which key is used.
#[sqlx::test]
async fn token_naming_its_own_key_source_is_rejected(pool: PgPool) {
    let app = start(pool).await;
    let attacker_key = b"attacker-controlled-hmac-key-0123456789";
    let claims = app.valid_claims(app.users.admin_a);
    let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
    let headers = [
        json!({"alg": "HS256", "typ": "JWT", "jku": "https://attacker.example/jwks.json"}),
        json!({"alg": "HS256", "typ": "JWT", "x5u": "https://attacker.example/cert.pem"}),
        json!({"alg": "HS256", "typ": "JWT", "kid": "../../../../dev/null"}),
        json!({"alg": "HS256", "typ": "JWT",
               "jwk": {"kty": "oct", "k": URL_SAFE_NO_PAD.encode(attacker_key)}}),
    ];
    for header in headers {
        let head = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let signing_input = format!("{head}.{payload}");
        let sig = jsonwebtoken::crypto::sign(
            signing_input.as_bytes(),
            &EncodingKey::from_secret(attacker_key).unwrap(),
            Algorithm::HS256,
        )
        .unwrap();
        assert_eq!(
            who_am_i_code(&app, &format!("{signing_input}.{sig}")).await,
            Code::Unauthenticated,
            "header {header}"
        );
    }
}

/// ASVS 5.0.0 V7.2.2: session tokens are generated per login (unique `jti`, fresh signature),
/// not a static secret shared by sessions.
#[sqlx::test]
async fn every_login_issues_a_new_unique_token(pool: PgPool) {
    let app = start(pool).await;
    let first = app.login("admin_a@ifms.test").await;
    let second = app.login("admin_a@ifms.test").await;
    assert_ne!(first, second);
    let jti = |t: &str| -> String {
        let claims: Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(t.split('.').nth(1).unwrap())
                .unwrap(),
        )
        .unwrap();
        claims["jti"].as_str().unwrap().to_string()
    };
    assert_ne!(jti(&first), jti(&second));
    assert_eq!(who_am_i_code(&app, &first).await, Code::Ok);
    assert_eq!(who_am_i_code(&app, &second).await, Code::Ok);
}

// ---------------------------------------------------------------- logout / revocation

#[sqlx::test]
async fn logout_revokes_the_current_token(pool: PgPool) {
    let app = start(pool.clone()).await;
    let token = app.login("operator_a@ifms.test").await;
    let other_session = app.login("operator_a@ifms.test").await;
    assert_eq!(who_am_i_code(&app, &token).await, Code::Ok);

    app.auth()
        .await
        .logout(bearer(LogoutRequest {}, &token))
        .await
        .unwrap();

    assert_eq!(who_am_i_code(&app, &token).await, Code::Unauthenticated);
    let again = app
        .auth()
        .await
        .logout(bearer(LogoutRequest {}, &token))
        .await
        .unwrap_err();
    assert_eq!(again.code(), Code::Unauthenticated);
    // Only the presented token (jti) is revoked; another session stays valid.
    assert_eq!(who_am_i_code(&app, &other_session).await, Code::Ok);

    let (count, ttl_ok): (i64, bool) = sqlx::query_as(
        "SELECT COUNT(*), bool_and(expires_at > now() AND expires_at <= now() + interval '15 minutes')
         FROM revoked_tokens",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(count, 1);
    assert!(ttl_ok, "revocation is stored until the token expires");
    let logouts: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_logs WHERE action = 'LOGOUT'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(logouts, 1);
}

#[sqlx::test]
async fn revoked_jti_is_rejected(pool: PgPool) {
    let app = start(pool.clone()).await;
    let jti = Uuid::new_v4();
    let mut claims = app.valid_claims(app.users.admin_a);
    claims["jti"] = json!(jti.to_string());
    let token = app.sign(&claims);
    assert_eq!(who_am_i_code(&app, &token).await, Code::Ok);
    revocation::revoke(&pool, jti, now_secs() + 600)
        .await
        .unwrap();
    assert_eq!(who_am_i_code(&app, &token).await, Code::Unauthenticated);
}

#[sqlx::test]
async fn cleanup_removes_only_expired_revocations(pool: PgPool) {
    let expired = Uuid::new_v4();
    let active = Uuid::new_v4();
    revocation::revoke(&pool, expired, now_secs() - 60)
        .await
        .unwrap();
    revocation::revoke(&pool, active, now_secs() + 600)
        .await
        .unwrap();
    assert_eq!(revocation::cleanup_expired(&pool).await.unwrap(), 1);
    assert!(!revocation::is_revoked(&pool, expired).await.unwrap());
    assert!(revocation::is_revoked(&pool, active).await.unwrap());
}

// ---------------------------------------------------------------- RBAC / database authority

#[sqlx::test]
async fn role_and_status_are_loaded_from_database_not_token(pool: PgPool) {
    let app = start(pool.clone()).await;
    let token = app.login("viewer_a@ifms.test").await;

    // Promote in the DB: the SAME token now yields the new role.
    sqlx::query(
        "UPDATE users SET role_id = (SELECT id FROM roles WHERE code = 'ADMIN') WHERE id = $1",
    )
    .bind(app.users.viewer_a)
    .execute(&pool)
    .await
    .unwrap();
    let me = app
        .auth()
        .await
        .who_am_i(bearer(WhoAmIRequest {}, &token))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(me.user.unwrap().role, PbRole::Admin as i32);

    // Deactivate: the still-unexpired token is rejected immediately.
    sqlx::query("UPDATE users SET is_active = false WHERE id = $1")
        .bind(app.users.viewer_a)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(who_am_i_code(&app, &token).await, Code::Unauthenticated);
}

#[sqlx::test]
async fn role_restrictions_are_enforced_for_db_principals(pool: PgPool) {
    let app = start(pool.clone()).await;
    let viewer = users::load_principal(&pool, app.users.viewer_a)
        .await
        .unwrap()
        .unwrap();
    let operator = users::load_principal(&pool, app.users.operator_a)
        .await
        .unwrap()
        .unwrap();
    let admin = users::load_principal(&pool, app.users.admin_a)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (viewer.role, operator.role, admin.role),
        (Role::Viewer, Role::Operator, Role::Admin)
    );

    for p in [
        Permission::ProductsWrite,
        Permission::InventoryWrite,
        Permission::OrdersCreate,
        Permission::AuditRead,
    ] {
        let err = viewer.require(p).unwrap_err();
        assert_eq!(
            err.code(),
            Code::PermissionDenied,
            "VIEWER must not have {p:?}"
        );
        assert_eq!(err.message(), "permission denied");
    }
    assert!(viewer.require(Permission::ProductsRead).is_ok());

    assert!(operator.require(Permission::ProductsWrite).is_ok());
    assert!(operator.require(Permission::InventoryWrite).is_ok());
    for p in [
        Permission::AuditRead,
        Permission::WarehousesWrite,
        Permission::OrdersManage,
    ] {
        assert_eq!(
            operator.require(p).unwrap_err().code(),
            Code::PermissionDenied,
            "OPERATOR {p:?}"
        );
    }
    for p in Permission::ALL {
        assert!(admin.require(p).is_ok());
    }

    // Permissions exposed to the UI match the backend matrix.
    let token = app.login("viewer_a@ifms.test").await;
    let me = app
        .auth()
        .await
        .who_am_i(bearer(WhoAmIRequest {}, &token))
        .await
        .unwrap()
        .into_inner();
    let mut perms = me.user.unwrap().permissions;
    perms.sort();
    assert_eq!(
        perms,
        vec![
            "files:read",
            "inventory:read",
            "orders:read",
            "products:read",
            "warehouses:read"
        ]
    );
}

#[sqlx::test]
async fn relogin_terminates_the_presented_session(pool: PgPool) {
    // V7.2.4: a new login issues a new token and terminates the one the client still holds.
    let app = start(pool).await;
    let old = app.login("operator_a@ifms.test").await;
    let mut req = Request::new(LoginRequest {
        email: "operator_a@ifms.test".into(),
        password: TEST_PASSWORD.into(),
    });
    req.metadata_mut().insert(
        "cookie",
        format!("__Host-ifms_session={old}").parse().unwrap(),
    );
    let res = app.auth().await.login(req).await.unwrap();
    let new = session_token(res.metadata());
    assert_ne!(new, old);
    assert_eq!(who_am_i_code(&app, &old).await, Code::Unauthenticated);
    assert_eq!(who_am_i_code(&app, &new).await, Code::Ok);
}
