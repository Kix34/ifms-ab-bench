//! Integration tests for account management, initial passwords, password change and
//! session invalidation (UserService).

mod common;

use common::{TEST_PASSWORD, TestApp, bearer, start};
use ifms_backend::proto::v1::{
    ChangePasswordRequest, CreateUserRequest, CreateUserResponse, ListProductsRequest,
    ListUsersRequest, Role as PbRole, SetUserActiveRequest, WhoAmIRequest,
};
use sqlx::PgPool;
use tonic::Code;

const NEW_PASSWORD: &str = "a long and fresh passphrase";

async fn create(app: &TestApp, admin: &str, email: &str, role: PbRole) -> CreateUserResponse {
    app.users()
        .await
        .create_user(bearer(
            CreateUserRequest {
                email: email.into(),
                display_name: "New User".into(),
                role: role as i32,
            },
            admin,
        ))
        .await
        .unwrap()
        .into_inner()
}

async fn products_code(app: &TestApp, token: &str) -> Code {
    match app
        .products()
        .await
        .list_products(bearer(ListProductsRequest::default(), token))
        .await
    {
        Ok(_) => Code::Ok,
        Err(s) => s.code(),
    }
}

async fn change(app: &TestApp, token: &str, current: &str, new: &str) -> Code {
    match app
        .users()
        .await
        .change_password(bearer(
            ChangePasswordRequest {
                current_password: current.into(),
                new_password: new.into(),
            },
            token,
        ))
        .await
    {
        Ok(_) => Code::Ok,
        Err(s) => s.code(),
    }
}

#[sqlx::test]
async fn only_admins_manage_users_of_their_own_organization(pool: PgPool) {
    let app = start(pool).await;
    let admin_a = app.login("admin_a@ifms.test").await;
    let admin_b = app.login("admin_b@ifms.test").await;
    let created = create(&app, &admin_a, " New.User@Example.ORG ", PbRole::Operator).await;
    let user = created.user.unwrap();
    assert_eq!(user.email, "new.user@example.org");
    assert!(user.must_change_password);
    assert_eq!(created.initial_password.len(), 20);

    let list = |token: String| {
        let app = &app;
        async move {
            app.users()
                .await
                .list_users(bearer(ListUsersRequest {}, &token))
                .await
        }
    };
    let a_users = list(admin_a.clone()).await.unwrap().into_inner().users;
    assert!(a_users.iter().any(|u| u.id == user.id));
    let b_users = list(admin_b.clone()).await.unwrap().into_inner().users;
    assert!(b_users.iter().all(|u| u.id != user.id), "tenant isolation");

    for login in ["operator_a@ifms.test", "viewer_a@ifms.test"] {
        let t = app.login(login).await;
        assert_eq!(list(t).await.unwrap_err().code(), Code::PermissionDenied);
    }

    // Admin B cannot deactivate a user of organization A (not found, no disclosure).
    let err = app
        .users()
        .await
        .set_user_active(bearer(
            SetUserActiveRequest {
                user_id: user.id.clone(),
                active: false,
            },
            &admin_b,
        ))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::NotFound);

    // Duplicate e-mail and missing role are rejected.
    let dup = app
        .users()
        .await
        .create_user(bearer(
            CreateUserRequest {
                email: "new.user@example.org".into(),
                display_name: "x".into(),
                role: PbRole::Viewer as i32,
            },
            &admin_a,
        ))
        .await
        .unwrap_err();
    assert_eq!(dup.code(), Code::AlreadyExists);
    let no_role = app
        .users()
        .await
        .create_user(bearer(
            CreateUserRequest {
                email: "other@example.org".into(),
                display_name: "x".into(),
                role: 0,
            },
            &admin_a,
        ))
        .await
        .unwrap_err();
    assert_eq!(no_role.code(), Code::InvalidArgument);
}

#[sqlx::test]
async fn initial_password_must_be_changed_and_change_invalidates_sessions(pool: PgPool) {
    let app = start(pool.clone()).await;
    let admin = app.login("admin_a@ifms.test").await;
    let created = create(&app, &admin, "first@example.org", PbRole::Viewer).await;
    let initial = created.initial_password;

    let token = app
        .try_login_with("first@example.org", &initial)
        .await
        .unwrap();
    let who = app
        .auth()
        .await
        .who_am_i(bearer(WhoAmIRequest {}, &token))
        .await
        .unwrap()
        .into_inner();
    assert!(who.user.unwrap().must_change_password);
    // Every business RPC is refused until the initial password is replaced.
    assert_eq!(products_code(&app, &token).await, Code::PermissionDenied);

    assert_eq!(
        change(&app, &token, "wrong current password", NEW_PASSWORD).await,
        Code::InvalidArgument
    );
    assert_eq!(
        change(&app, &token, &initial, "too-short").await,
        Code::InvalidArgument
    );
    assert_eq!(
        change(&app, &token, &initial, "q1w2e3r4t5y6").await,
        Code::InvalidArgument
    );
    assert_eq!(change(&app, &token, &initial, NEW_PASSWORD).await, Code::Ok);

    // The session used for the change is no longer valid; the old password neither.
    assert_eq!(products_code(&app, &token).await, Code::Unauthenticated);
    assert_eq!(
        app.try_login_with("first@example.org", &initial)
            .await
            .unwrap_err()
            .code(),
        Code::Unauthenticated
    );
    let fresh = app
        .try_login_with("first@example.org", NEW_PASSWORD)
        .await
        .unwrap();
    assert_eq!(products_code(&app, &fresh).await, Code::Ok);

    // Password changes are audited without any secret.
    let details: Vec<String> = sqlx::query_scalar(
        "SELECT details::text FROM audit_logs WHERE action IN ('USER_CREATED', 'PASSWORD_CHANGED')",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(details.len(), 2);
    assert!(
        details
            .iter()
            .all(|d| !d.contains(&initial) && !d.contains(NEW_PASSWORD))
    );
}

#[sqlx::test]
async fn other_sessions_are_invalidated_by_password_change(pool: PgPool) {
    let app = start(pool.clone()).await;
    let first = app.login("operator_a@ifms.test").await;
    // Make the first session strictly older than the change (iat has 1 s resolution).
    sqlx::query("UPDATE users SET sessions_valid_after = NULL")
        .execute(&pool)
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let second = app.login("operator_a@ifms.test").await;
    assert_eq!(
        change(&app, &second, TEST_PASSWORD, NEW_PASSWORD).await,
        Code::Ok
    );
    assert_eq!(products_code(&app, &first).await, Code::Unauthenticated);
    assert_eq!(products_code(&app, &second).await, Code::Unauthenticated);
}

#[sqlx::test]
async fn expired_initial_password_is_rejected(pool: PgPool) {
    let app = start(pool.clone()).await;
    let admin = app.login("admin_a@ifms.test").await;
    let created = create(&app, &admin, "late@example.org", PbRole::Viewer).await;
    sqlx::query(
        "UPDATE users SET password_expires_at = now() - interval '1 minute' WHERE email = $1",
    )
    .bind("late@example.org")
    .execute(&pool)
    .await
    .unwrap();
    let err = app
        .try_login_with("late@example.org", &created.initial_password)
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::Unauthenticated);
}

#[sqlx::test]
async fn deactivated_user_loses_access_immediately(pool: PgPool) {
    let app = start(pool).await;
    let admin = app.login("admin_a@ifms.test").await;
    let operator = app.login("operator_a@ifms.test").await;
    assert_eq!(products_code(&app, &operator).await, Code::Ok);

    let set = |token: String, id: String, active: bool| {
        let app = &app;
        async move {
            app.users()
                .await
                .set_user_active(bearer(
                    SetUserActiveRequest {
                        user_id: id,
                        active,
                    },
                    &token,
                ))
                .await
        }
    };
    set(admin.clone(), app.a.operator.to_string(), false)
        .await
        .unwrap();
    assert_eq!(products_code(&app, &operator).await, Code::Unauthenticated);
    assert_eq!(
        app.try_login_with("operator_a@ifms.test", TEST_PASSWORD)
            .await
            .unwrap_err()
            .code(),
        Code::Unauthenticated
    );
    // An admin cannot deactivate their own account.
    let err = set(admin.clone(), app.a.admin.to_string(), false)
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition);
    // Re-activation restores access with a new login.
    set(admin, app.a.operator.to_string(), true).await.unwrap();
    let again = app.login("operator_a@ifms.test").await;
    assert_eq!(products_code(&app, &again).await, Code::Ok);
}

#[sqlx::test]
async fn new_password_must_differ_from_current_and_previous(pool: PgPool) {
    // V6.4.1: the initial secret must not become the long-term password; also no reuse of
    // the password being replaced or the one before it.
    let app = start(pool).await;
    let admin = app.login("admin_a@ifms.test").await;
    let email = "reuse@ifms.test";
    let initial = create(&app, &admin, email, PbRole::Viewer)
        .await
        .initial_password;
    let token = app.try_login_with(email, &initial).await.unwrap();
    assert_eq!(
        change(&app, &token, &initial, &initial).await,
        Code::InvalidArgument
    );

    const SECOND: &str = "second long passphrase";
    assert_eq!(change(&app, &token, &initial, NEW_PASSWORD).await, Code::Ok);
    let token = app.try_login_with(email, NEW_PASSWORD).await.unwrap();
    assert_eq!(
        change(&app, &token, NEW_PASSWORD, NEW_PASSWORD).await,
        Code::InvalidArgument,
        "current password"
    );
    assert_eq!(
        change(&app, &token, NEW_PASSWORD, &initial).await,
        Code::InvalidArgument,
        "previous (initial) password"
    );
    assert_eq!(change(&app, &token, NEW_PASSWORD, SECOND).await, Code::Ok);
    let token = app.try_login_with(email, SECOND).await.unwrap();
    assert_eq!(
        change(&app, &token, SECOND, NEW_PASSWORD).await,
        Code::InvalidArgument,
        "previous password"
    );
}

/// ASVS 5.0.0 V6.2.5 and V6.2.8: any composition is allowed (no character-class rules: only
/// lower-case letters and spaces, non-ASCII letters, 128 characters), and the password is
/// verified exactly as entered (no case folding, trimming or truncation).
#[sqlx::test]
async fn passwords_of_any_composition_are_verified_exactly(pool: PgPool) {
    let app = start(pool).await;
    let admin = app.login("admin_a@ifms.test").await;
    let email = "compose@ifms.test";
    let initial = create(&app, &admin, email, PbRole::Viewer)
        .await
        .initial_password;
    let token = app.try_login_with(email, &initial).await.unwrap();

    const LOWER: &str = "only lower case words here";
    assert_eq!(change(&app, &token, &initial, LOWER).await, Code::Ok);
    let token = app.try_login_with(email, LOWER).await.unwrap();
    let unicode = format!("Пароль-фраза складу {}", "я".repeat(108));
    assert_eq!(unicode.chars().count(), 128);
    assert_eq!(change(&app, &token, LOWER, &unicode).await, Code::Ok);

    // Exactly as entered: other case, a trimmed or a truncated variant must not match.
    let upper = unicode.to_uppercase();
    let truncated: String = unicode.chars().take(72).collect();
    let padded = format!(" {unicode}");
    for wrong in [upper.as_str(), truncated.as_str(), padded.as_str()] {
        assert_eq!(
            app.try_login_with(email, wrong).await.unwrap_err().code(),
            Code::Unauthenticated
        );
    }
    app.try_login_with(email, &unicode).await.unwrap();
}

/// ASVS 5.0.0 V6.3.2: the schema and migrations create no accounts (no default "admin",
/// "root" or similar); every account is created by an administrator or by the demo seed tool.
#[sqlx::test]
async fn migrations_create_no_default_accounts(pool: PgPool) {
    let users: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(users, 0);
}

/// ASVS 5.0.0 V15.3.1: user objects returned by the API carry only the fields the client
/// needs; password hashes, initial passwords and session state never leave the server.
#[sqlx::test]
async fn user_responses_expose_no_secret_fields(pool: PgPool) {
    let app = start(pool.clone()).await;
    let admin = app.login("admin_a@ifms.test").await;
    let initial = create(&app, &admin, "fields@ifms.test", PbRole::Viewer)
        .await
        .initial_password;
    let listed = app
        .users()
        .await
        .list_users(bearer(ListUsersRequest::default(), &admin))
        .await
        .unwrap()
        .into_inner();
    let who = app
        .auth()
        .await
        .who_am_i(bearer(WhoAmIRequest {}, &admin))
        .await
        .unwrap()
        .into_inner();
    let hashes: Vec<String> = sqlx::query_scalar("SELECT password_hash FROM users")
        .fetch_all(&pool)
        .await
        .unwrap();
    for text in [format!("{listed:?}"), format!("{who:?}")] {
        assert!(!text.contains("$argon2"), "password hash in a response");
        assert!(!text.contains(&initial), "initial password in a listing");
        assert!(hashes.iter().all(|h| !text.contains(h.as_str())));
        for field in ["password_hash", "sessions_valid_after", "failed_attempts"] {
            assert!(!text.contains(field), "{field} in a response");
        }
    }
}

/// ASVS 5.0.0 V6.4.2: there are no password hints or knowledge-based questions — neither in
/// the API contract (proto) nor in the database schema.
#[sqlx::test]
async fn no_password_hints_or_secret_questions(pool: PgPool) {
    let forbidden = [
        "hint",
        "question",
        "secret_answer",
        "security_answer",
        "recovery_answer",
    ];
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../proto/ifms/v1");
    let mut protos = 0;
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "proto") {
            protos += 1;
            // Declarations only: comments may use the words in another sense ("UI hints").
            let text: String = std::fs::read_to_string(&path)
                .unwrap()
                .lines()
                .map(|l| l.split("//").next().unwrap_or("").to_lowercase() + "\n")
                .collect();
            for word in forbidden {
                assert!(!text.contains(word), "{word} in {}", path.display());
            }
        }
    }
    assert!(protos > 0, "no proto files found in {}", dir.display());
    let columns: Vec<String> = sqlx::query_scalar(
        "SELECT column_name::text FROM information_schema.columns WHERE table_schema = 'public'",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(!columns.is_empty());
    for c in &columns {
        assert!(forbidden.iter().all(|w| !c.contains(w)), "column {c}");
    }
}
