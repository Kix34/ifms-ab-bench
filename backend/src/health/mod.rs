//! Public health RPC used to verify the browser -> gRPC-Web -> Tonic -> SQLx -> PostgreSQL path.

use crate::database;
use crate::proto::v1::{
    CheckRequest, CheckResponse,
    health_service_server::{HealthService, HealthServiceServer},
};
use sqlx::PgPool;
use tonic::{Request, Response, Status};

pub struct HealthApi {
    pool: PgPool,
    // Empty in the production build; set only by the vulnerable lab (feature "vuln-lab").
    lab_vulnerabilities: Vec<String>,
}

impl HealthApi {
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            lab_vulnerabilities: Vec::new(),
        }
    }

    /// Lab build only: report the active demonstration vulnerabilities to the UI.
    #[cfg(feature = "vuln-lab")]
    pub fn with_lab(pool: PgPool, lab_vulnerabilities: Vec<String>) -> Self {
        Self {
            pool,
            lab_vulnerabilities,
        }
    }

    pub fn into_server(self) -> HealthServiceServer<Self> {
        HealthServiceServer::new(self)
    }
}

#[tonic::async_trait]
impl HealthService for HealthApi {
    async fn check(&self, _req: Request<CheckRequest>) -> Result<Response<CheckResponse>, Status> {
        let (database_ok, schema_version) = match database::schema_version(&self.pool).await {
            Ok(v) => (true, v),
            Err(e) => {
                // Log details server-side only; the client gets a generic status.
                tracing::warn!(error = %e, "health check: database query failed");
                (false, 0)
            }
        };
        Ok(Response::new(CheckResponse {
            status: if database_ok { "SERVING" } else { "DEGRADED" }.to_string(),
            database_ok,
            schema_version,
            server_time: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            lab_vulnerabilities: self.lab_vulnerabilities.clone(),
        }))
    }
}
