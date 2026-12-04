//! Shared harness: fresh database per test (`#[sqlx::test]`) + in-process server built by
//! `app::serve` (production middleware stack) + deterministic fixtures for two tenants.
#![allow(dead_code)]

use ifms_backend::{
    app::{self, AppState},
    mail::RecordingMailer,
    proto::v1::{
        LoginRequest, audit_service_client::AuditServiceClient,
        auth_service_client::AuthServiceClient, dashboard_service_client::DashboardServiceClient,
        file_service_client::FileServiceClient, inventory_service_client::InventoryServiceClient,
        order_service_client::OrderServiceClient, product_service_client::ProductServiceClient,
        user_service_client::UserServiceClient, warehouse_service_client::WarehouseServiceClient,
    },
    security::{
        Secret,
        jwt::{DEFAULT_AUDIENCE, DEFAULT_ISSUER, JwtConfig, JwtService},
        password::hash_password,
    },
};
use sqlx::PgPool;
use std::sync::Arc;
use tonic::{Request, transport::Channel, transport::server::TcpIncoming};
use uuid::Uuid;

/// Test-only password; never a real credential.
pub const TEST_PASSWORD: &str = "test-only-password-1";

#[derive(Clone, Copy, Debug)]
pub struct Tenant {
    pub org: Uuid,
    pub admin: Uuid,
    pub operator: Uuid,
    pub viewer: Uuid,
    pub warehouse: Uuid,
    /// Product with 20 units in `warehouse`.
    pub stocked_product: Uuid,
    /// Product without stock or references.
    pub free_product: Uuid,
    /// NEW order (2 x stocked_product) in `warehouse`.
    pub order: Uuid,
}

pub struct TestApp {
    pub addr: std::net::SocketAddr,
    pub pool: PgPool,
    /// Every e-mail the server sent (one-time codes, notices).
    pub mail: Arc<RecordingMailer>,
    pub a: Tenant,
    pub b: Tenant,
}

pub async fn start(pool: PgPool) -> TestApp {
    start_with(pool, |_| {}).await
}

/// Lab build only: the same harness with the given `IFMS_LAB_VULNS` value.
#[cfg(feature = "vuln-lab")]
pub async fn start_lab(pool: PgPool, vulns: &str) -> TestApp {
    let flags = ifms_backend::lab::LabFlags::parse(vulns);
    start_with(pool, move |state| state.lab = flags).await
}

/// Lab build only: like [`start_lab`] with the JSON transport mounted (`IFMS_LAB_JSON_API=1`).
#[cfg(feature = "vuln-lab")]
#[allow(dead_code)]
pub async fn start_lab_json(pool: PgPool, vulns: &str) -> TestApp {
    let mut flags = ifms_backend::lab::LabFlags::parse(vulns);
    flags.json_api = true;
    start_with(pool, move |state| state.lab = flags).await
}

/// The harness without the TOTP key (two-step verification not configured).
pub async fn start_without_totp(pool: PgPool) -> TestApp {
    start_with(pool, |state| state.totp = None).await
}

/// The harness without outgoing e-mail (mail not configured).
pub async fn start_without_mail(pool: PgPool) -> TestApp {
    start_with(pool, |state| state.mailer = None).await
}

impl TestApp {
    /// The one-time code from the latest e-mail sent to `to`.
    pub fn last_code(&self, to: &str) -> String {
        let mail = self
            .mail
            .sent()
            .into_iter()
            .rev()
            .find(|m| m.to == to)
            .unwrap_or_else(|| panic!("no e-mail sent to {to}"));
        let at = mail
            .body
            .find("code: ")
            .unwrap_or_else(|| panic!("no code in e-mail: {}", mail.subject));
        mail.body[at + 6..at + 12].to_string()
    }
}

async fn start_with(pool: PgPool, configure: impl FnOnce(&mut AppState)) -> TestApp {
    let mut secret = Uuid::new_v4().as_bytes().to_vec();
    secret.extend_from_slice(Uuid::new_v4().as_bytes());
    let jwt = Arc::new(
        JwtService::new(&JwtConfig {
            secret: Secret::new(secret),
            issuer: DEFAULT_ISSUER.into(),
            audience: DEFAULT_AUDIENCE.into(),
        })
        .unwrap(),
    );
    let hash = hash_password(TEST_PASSWORD).unwrap();
    let a = seed_tenant(&pool, "Company A", "a", &hash).await;
    let b = seed_tenant(&pool, "Company B", "b", &hash).await;

    let incoming = TcpIncoming::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = incoming.local_addr().unwrap();
    let mail = Arc::new(RecordingMailer::default());
    let mut state = AppState {
        pool: pool.clone(),
        jwt,
        login_policy: Default::default(),
        upload_dir: std::env::temp_dir().join(format!("ifms-test-uploads-{}", Uuid::new_v4())),
        mailer: Some(mail.clone()),
        self_registration: true,
        totp: Some(ifms_backend::auth::totp::SecretBox::new(
            *Uuid::new_v4()
                .as_bytes()
                .repeat(2)
                .first_chunk::<32>()
                .unwrap(),
        )),
        #[cfg(feature = "vuln-lab")]
        lab: Default::default(),
    };
    configure(&mut state);
    tokio::spawn(async move {
        app::serve(state, incoming, std::future::pending())
            .await
            .unwrap();
    });
    TestApp {
        addr,
        pool,
        mail,
        a,
        b,
    }
}

async fn seed_tenant(pool: &PgPool, name: &str, s: &str, hash: &str) -> Tenant {
    let org: Uuid = sqlx::query_scalar("INSERT INTO organizations (name) VALUES ($1) RETURNING id")
        .bind(name)
        .fetch_one(pool)
        .await
        .unwrap();
    let mut users = Vec::new();
    for (login, role) in [
        ("admin", "ADMIN"),
        ("operator", "OPERATOR"),
        ("viewer", "VIEWER"),
    ] {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO users (organization_id, role_id, email, password_hash, display_name)
             SELECT $1, r.id, $2, $3, $4 FROM roles r WHERE r.code = $5 RETURNING id",
        )
        .bind(org)
        .bind(format!("{login}_{s}@ifms.test"))
        .bind(hash)
        .bind(format!("{login}_{s}"))
        .bind(role)
        .fetch_one(pool)
        .await
        .unwrap();
        users.push(id);
    }
    let warehouse: Uuid = sqlx::query_scalar(
        "INSERT INTO warehouses (organization_id, code, name) VALUES ($1, 'MAIN', $2) RETURNING id",
    )
    .bind(org)
    .bind(format!("{name} main"))
    .fetch_one(pool)
    .await
    .unwrap();
    let product = |sku: String, price: i64| {
        sqlx::query_scalar::<_, Uuid>(
            "INSERT INTO products (organization_id, sku, name, unit_price_cents) VALUES ($1, $2, $2, $3) RETURNING id",
        )
        .bind(org)
        .bind(sku)
        .bind(price)
        .fetch_one(pool)
    };
    let up = s.to_uppercase();
    let stocked_product = product(format!("{up}-STOCKED"), 150).await.unwrap();
    let free_product = product(format!("{up}-FREE"), 99).await.unwrap();
    sqlx::query(
        "INSERT INTO inventory_balances (organization_id, warehouse_id, product_id, quantity) VALUES ($1, $2, $3, 20)",
    )
    .bind(org)
    .bind(warehouse)
    .bind(stocked_product)
    .execute(pool)
    .await
    .unwrap();
    let order: Uuid = sqlx::query_scalar(
        "INSERT INTO orders (organization_id, order_number, warehouse_id, created_by)
         VALUES ($1, $2, $3, $4) RETURNING id",
    )
    .bind(org)
    .bind(format!("{up}-0001"))
    .bind(warehouse)
    .bind(users[0])
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO order_items (organization_id, order_id, product_id, quantity, unit_price_cents)
         VALUES ($1, $2, $3, 2, 150)",
    )
    .bind(org)
    .bind(order)
    .bind(stocked_product)
    .execute(pool)
    .await
    .unwrap();
    Tenant {
        org,
        admin: users[0],
        operator: users[1],
        viewer: users[2],
        warehouse,
        stocked_product,
        free_product,
        order,
    }
}

impl TestApp {
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub async fn channel(&self) -> Channel {
        Channel::from_shared(self.url())
            .unwrap()
            .connect()
            .await
            .unwrap()
    }

    pub async fn auth(&self) -> AuthServiceClient<Channel> {
        AuthServiceClient::new(self.channel().await)
    }
    pub async fn products(&self) -> ProductServiceClient<Channel> {
        ProductServiceClient::new(self.channel().await)
    }
    pub async fn warehouses(&self) -> WarehouseServiceClient<Channel> {
        WarehouseServiceClient::new(self.channel().await)
    }
    pub async fn inventory(&self) -> InventoryServiceClient<Channel> {
        InventoryServiceClient::new(self.channel().await)
    }
    pub async fn orders(&self) -> OrderServiceClient<Channel> {
        OrderServiceClient::new(self.channel().await)
    }
    pub async fn audit(&self) -> AuditServiceClient<Channel> {
        AuditServiceClient::new(self.channel().await)
    }
    pub async fn users(&self) -> UserServiceClient<Channel> {
        UserServiceClient::new(self.channel().await)
    }
    pub async fn files(&self) -> FileServiceClient<Channel> {
        FileServiceClient::new(self.channel().await)
            .max_encoding_message_size(8 * 1024 * 1024)
            .max_decoding_message_size(8 * 1024 * 1024)
    }

    /// Login with an explicit password; returns the session token or the error status.
    pub async fn try_login_with(
        &self,
        email: &str,
        password: &str,
    ) -> Result<String, tonic::Status> {
        let res = self
            .auth()
            .await
            .login(LoginRequest {
                email: email.into(),
                password: password.into(),
            })
            .await?;
        Ok(session_token(res.metadata()))
    }
    pub async fn dashboard(&self) -> DashboardServiceClient<Channel> {
        DashboardServiceClient::new(self.channel().await)
    }

    /// Logs in through the real Login RPC and returns the access token taken from the
    /// `set-cookie` session cookie (the token is never in the response body).
    pub async fn login(&self, email: &str) -> String {
        let res = self
            .auth()
            .await
            .login(LoginRequest {
                email: email.into(),
                password: TEST_PASSWORD.into(),
            })
            .await
            .unwrap_or_else(|e| panic!("login {email} failed: {e:?}"));
        session_token(res.metadata())
    }

    pub async fn balance(&self, warehouse: Uuid, product: Uuid) -> i32 {
        sqlx::query_scalar(
            "SELECT quantity FROM inventory_balances WHERE warehouse_id = $1 AND product_id = $2",
        )
        .bind(warehouse)
        .bind(product)
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }
}

/// Extracts the session token from the `set-cookie` response metadata.
pub fn session_token(meta: &tonic::metadata::MetadataMap) -> String {
    let value = meta
        .get("set-cookie")
        .expect("login sets a session cookie")
        .to_str()
        .expect("ascii cookie");
    ifms_backend::auth::cookie::token_from_set_cookie(value)
        .expect("session cookie carries a token")
        .to_string()
}

pub fn bearer<T>(msg: T, token: &str) -> Request<T> {
    let mut req = Request::new(msg);
    req.metadata_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    req
}
