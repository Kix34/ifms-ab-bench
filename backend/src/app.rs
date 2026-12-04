//! Server assembly shared by `main` and the integration tests, so tests exercise
//! exactly the production middleware stack.

use crate::audit::{AuditApi, DashboardApi};
use crate::auth::{AuthApi, AuthLayer, lockout::LoginPolicy};
use crate::files::FileApi;
use crate::health::HealthApi;
use crate::inventory::InventoryApi;
use crate::orders::OrderApi;
use crate::products::ProductApi;
use crate::security::jwt::JwtService;
use crate::users::UserApi;
use crate::warehouses::WarehouseApi;
use sqlx::PgPool;
use std::future::Future;
use std::sync::Arc;
use tonic::transport::{Server, server::TcpIncoming};
use tonic_web::GrpcWebLayer;
use tower::ServiceBuilder;

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub jwt: Arc<JwtService>,
    pub login_policy: LoginPolicy,
    /// Storage directory for uploaded files (see `files`).
    pub upload_dir: std::path::PathBuf,
    /// Outgoing e-mail for one-time codes (`None` = disabled, see `mail`).
    pub mailer: Option<Arc<dyn crate::mail::Mailer>>,
    /// Public self-registration of new organizations (`IFMS_SELF_REGISTRATION`).
    pub self_registration: bool,
    /// Key for sealed TOTP secrets (`IFMS_TOTP_KEY`; `None` = two-step verification off).
    pub totp: Option<crate::auth::totp::SecretBox>,
    // Active demonstration vulnerabilities; empty/absent in the production build.
    #[cfg(feature = "vuln-lab")]
    pub lab: crate::lab::LabFlags,
}

/// Serves gRPC (HTTP/2) and gRPC-Web (HTTP/1.1) on the same listener.
/// Layer order (outermost first): [lab CORS] -> gRPC-Web translation -> authentication ->
/// services.
pub async fn serve(
    state: AppState,
    incoming: TcpIncoming,
    shutdown: impl Future<Output = ()>,
) -> Result<(), tonic::transport::Error> {
    // Lab: "lockout" weakens the brute-force key for AuthService and UserService alike.
    #[allow(unused_mut)]
    let mut login_policy = state.login_policy;
    #[cfg(feature = "vuln-lab")]
    {
        login_policy.lab_email_only = state.lab.enabled(crate::lab::Vuln::Lockout);
    }

    // TOTP: the lab may accept a used code again ("mfa-replay") or a code far outside the
    // 30-second step ("mfa-window"); the same policy applies to sign-in and to enrollment.
    #[cfg(feature = "vuln-lab")]
    let totp = state.totp.clone().map(|b| {
        b.with_lab(crate::auth::totp::LabTotp {
            allow_replay: state.lab.enabled(crate::lab::Vuln::MfaReplay),
            wide_window: state.lab.enabled(crate::lab::Vuln::MfaWindow),
        })
    });
    #[cfg(not(feature = "vuln-lab"))]
    let totp = state.totp.clone();

    // Authentication: the lab may skip the revocation check (EXP-06 "revocation") and read
    // the insecure session cookie ("cookie").
    #[cfg(feature = "vuln-lab")]
    let auth = AuthLayer::new_lab(
        state.pool.clone(),
        state.jwt.clone(),
        crate::auth::middleware::LabAuth {
            skip_revocation: state.lab.enabled(crate::lab::Vuln::Revocation),
            insecure_cookie: state.lab.enabled(crate::lab::Vuln::Cookie),
        },
    );
    #[cfg(not(feature = "vuln-lab"))]
    let auth = AuthLayer::new(state.pool.clone(), state.jwt.clone());

    // Lab JSON transport (DAST experiment, IFMS_LAB_JSON_API=1): the same product/order
    // implementations as the gRPC services below, behind the same authentication.
    #[cfg(feature = "vuln-lab")]
    let json_router = state.lab.json_api.then(|| {
        use crate::proto::v1::{
            order_service_server::OrderService, product_service_server::ProductService,
        };
        let pool = state.pool.clone();
        let products: Arc<dyn ProductService> = if state.lab.enabled(crate::lab::Vuln::Sqli) {
            Arc::new(crate::lab::products::LabProductApi::new(pool.clone()))
        } else {
            Arc::new(ProductApi::new(pool.clone()))
        };
        let orders: Arc<dyn OrderService> = if state.lab.enabled(crate::lab::Vuln::Bola) {
            Arc::new(crate::lab::orders::LabOrderApi::new(pool))
        } else {
            Arc::new(OrderApi::new(pool))
        };
        tracing::warn!(target: "vuln_lab", "lab JSON transport mounted under /lab-json/");
        crate::lab::json_api::router(products, orders, auth.clone())
    });

    // Lab "cors": outermost layer reflecting any Origin (no-op when the flag is off), then the
    // lab JSON gateway (pass-through unless mounted).
    #[cfg(feature = "vuln-lab")]
    let layers = ServiceBuilder::new()
        .layer(crate::lab::cors::LabCorsLayer::new(
            state.lab.enabled(crate::lab::Vuln::Cors),
        ))
        .layer(crate::lab::json_api::JsonGatewayLayer::new(json_router))
        .layer(GrpcWebLayer::new())
        .layer(auth)
        .into_inner();
    #[cfg(not(feature = "vuln-lab"))]
    let layers = ServiceBuilder::new()
        .layer(GrpcWebLayer::new())
        .layer(auth)
        .into_inner();
    let pool = &state.pool;

    // Health reports active lab vulnerabilities so the UI can show a warning banner.
    #[cfg(feature = "vuln-lab")]
    let health = HealthApi::with_lab(pool.clone(), state.lab.active_codes());
    #[cfg(not(feature = "vuln-lab"))]
    let health = HealthApi::new(pool.clone());

    // Auth RPCs: the lab may issue the insecure session cookie ("cookie").
    let auth_api = AuthApi::new(pool.clone(), state.jwt.clone(), login_policy)
        .with_mail(state.mailer.clone(), state.self_registration)
        .with_totp(totp.clone());
    #[cfg(feature = "vuln-lab")]
    let auth_api = if state.lab.enabled(crate::lab::Vuln::Cookie) {
        auth_api.enable_lab_insecure_cookie()
    } else {
        auth_api
    };

    let router = Server::builder()
        .accept_http1(true)
        .layer(layers)
        .add_service(health.into_server())
        .add_service(auth_api.into_server())
        .add_service(WarehouseApi::new(pool.clone()).into_server())
        .add_service(InventoryApi::new(pool.clone()).into_server())
        .add_service(AuditApi::new(pool.clone()).into_server())
        .add_service(DashboardApi::new(pool.clone()).into_server());

    // Products: vulnerable (EXP-01) variant only when the lab flag is set.
    #[cfg(feature = "vuln-lab")]
    let router = if state.lab.enabled(crate::lab::Vuln::Sqli) {
        router.add_service(crate::lab::products::LabProductApi::new(pool.clone()).into_server())
    } else {
        router.add_service(ProductApi::new(pool.clone()).into_server())
    };
    #[cfg(not(feature = "vuln-lab"))]
    let router = router.add_service(ProductApi::new(pool.clone()).into_server());

    // Orders: vulnerable (EXP-05) variant only when the lab flag is set.
    #[cfg(feature = "vuln-lab")]
    let router = if state.lab.enabled(crate::lab::Vuln::Bola) {
        router.add_service(crate::lab::orders::LabOrderApi::new(pool.clone()).into_server())
    } else {
        router.add_service(OrderApi::new(pool.clone()).into_server())
    };
    #[cfg(not(feature = "vuln-lab"))]
    let router = router.add_service(OrderApi::new(pool.clone()).into_server());

    // Users: the lab may skip the current-password check ("passwd") and allow password
    // reuse ("pwreuse") on password change.
    let users = UserApi::new(pool.clone(), login_policy)
        .with_mailer(state.mailer.clone())
        .with_totp(totp.clone());
    #[cfg(feature = "vuln-lab")]
    let users = if state.lab.enabled(crate::lab::Vuln::Passwd) {
        users.enable_lab_skip_current_password()
    } else {
        users
    };
    #[cfg(feature = "vuln-lab")]
    let users = if state.lab.enabled(crate::lab::Vuln::PwReuse) {
        users.enable_lab_allow_password_reuse()
    } else {
        users
    };
    let router = router.add_service(users.into_server());

    // Files: the lab may accept unchecked uploads stored under the client name ("upload")
    // and let every reader delete documents ("rbac").
    let files = FileApi::new(pool.clone(), state.upload_dir.clone());
    #[cfg(feature = "vuln-lab")]
    let files = if state.lab.enabled(crate::lab::Vuln::Upload) {
        files.enable_lab_unsafe_upload()
    } else {
        files
    };
    #[cfg(feature = "vuln-lab")]
    let files = if state.lab.enabled(crate::lab::Vuln::Rbac) {
        files.enable_lab_weak_delete_permission()
    } else {
        files
    };
    let router = router.add_service(files.into_server());

    router
        .serve_with_incoming_shutdown(incoming, shutdown)
        .await
}
