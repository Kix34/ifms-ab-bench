use ifms_backend::{
    app::{self, AppState},
    auth::revocation,
    config::{self, Config},
    database,
    security::jwt::JwtService,
};
use std::{sync::Arc, time::Duration};
use tonic::transport::server::TcpIncoming;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // `ifms-backend healthcheck` is used by the Docker HEALTHCHECK (no curl in the image).
    if std::env::args().nth(1).as_deref() == Some("healthcheck") {
        return healthcheck().await;
    }

    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let config = Config::from_env()?;
    let mailer: Option<Arc<dyn ifms_backend::mail::Mailer>> =
        match ifms_backend::mail::MailConfig::from_env()? {
            Some(mc) => {
                tracing::info!(host = %mc.host, port = mc.port, tls = ?mc.tls, "e-mail delivery enabled");
                Some(Arc::new(ifms_backend::mail::SmtpMailer::new(&mc)?))
            }
            None => {
                tracing::warn!(
                    "IFMS_SMTP_HOST not set: e-mail codes disabled (MFA enrolment and self-registration refused)"
                );
                None
            }
        };
    let self_registration = config.self_registration;
    let totp = ifms_backend::auth::totp::SecretBox::from_lookup(|k| std::env::var(k).ok())?;
    if totp.is_none() {
        tracing::warn!(
            "IFMS_TOTP_KEY not set: two-step verification unavailable (enrolment refused, logins of enrolled accounts fail closed)"
        );
    }

    #[cfg(not(feature = "vuln-lab"))]
    let jwt = Arc::new(JwtService::new(&config::jwt_config_from_env()?)?);

    // Vulnerable lab: read IFMS_LAB_VULNS and, if "jwt" is active, weaken token verification
    // ("revocation" is applied in app::serve via AuthLayer::new_lab).
    #[cfg(feature = "vuln-lab")]
    let lab = ifms_backend::lab::LabFlags::from_env();
    #[cfg(feature = "vuln-lab")]
    let jwt = {
        let mut svc = JwtService::new(&config::jwt_config_from_env()?)?;
        if lab.enabled(ifms_backend::lab::Vuln::Jwt) {
            svc.enable_lab_weak();
        }
        if lab.any() {
            tracing::warn!(vulnerabilities = ?lab.active_codes(), "VULNERABLE LAB build: insecure demonstration mode is ACTIVE");
        }
        Arc::new(svc)
    };

    let pool = database::connect(&config).await?;
    database::migrate(&pool).await?;
    let version = database::schema_version(&pool).await?;
    tracing::info!(schema_version = version, "database migrations applied");

    let _cleanup = revocation::spawn_cleanup_task(pool.clone(), Duration::from_secs(600));

    let incoming = TcpIncoming::bind(config.listen_addr)?;
    tracing::info!(addr = %config.listen_addr, "IFMS gRPC server (gRPC + gRPC-Web) listening");
    app::serve(
        AppState {
            pool: pool.clone(),
            jwt,
            login_policy: Default::default(),
            upload_dir: config.upload_dir.clone(),
            mailer,
            self_registration,
            totp,
            #[cfg(feature = "vuln-lab")]
            lab,
        },
        incoming,
        shutdown_signal(),
    )
    .await?;

    pool.close().await;
    tracing::info!("server stopped");
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            s.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! { _ = ctrl_c => {}, _ = terminate => {} }
}

async fn healthcheck() -> anyhow::Result<()> {
    let addr = std::env::var("IFMS_LISTEN_ADDR").unwrap_or_else(|_| "0.0.0.0:50051".into());
    let port = addr.rsplit(':').next().unwrap_or("50051");
    tokio::net::TcpStream::connect(format!("127.0.0.1:{port}")).await?;
    Ok(())
}
