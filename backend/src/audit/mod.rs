//! Audit logging: user, organization, action, resource, timestamp.
//! Never record JWTs, passwords, password hashes or secrets in `details`.
//! (Audit log listing RPC is added in milestone M3.)

use serde_json::Value;
use sqlx::{PgExecutor, PgPool};
use uuid::Uuid;

pub mod actions {
    pub const LOGIN_SUCCEEDED: &str = "LOGIN_SUCCEEDED";
    pub const LOGIN_FAILED: &str = "LOGIN_FAILED";
    pub const LOGOUT: &str = "LOGOUT";
    pub const LOGIN_LOCKED: &str = "LOGIN_LOCKED";
    pub const LOGIN_BLOCKED: &str = "LOGIN_BLOCKED";
    pub const PRODUCT_CREATED: &str = "PRODUCT_CREATED";
    pub const PRODUCT_UPDATED: &str = "PRODUCT_UPDATED";
    pub const PRODUCT_DELETED: &str = "PRODUCT_DELETED";
    pub const WAREHOUSE_CREATED: &str = "WAREHOUSE_CREATED";
    pub const STOCK_RECEIVED: &str = "STOCK_RECEIVED";
    pub const STOCK_ISSUED: &str = "STOCK_ISSUED";
    pub const ORDER_CREATED: &str = "ORDER_CREATED";
    pub const ORDER_STATUS_CHANGED: &str = "ORDER_STATUS_CHANGED";
    pub const USER_CREATED: &str = "USER_CREATED";
    pub const USER_ACTIVATED: &str = "USER_ACTIVATED";
    pub const USER_DEACTIVATED: &str = "USER_DEACTIVATED";
    pub const PASSWORD_CHANGED: &str = "PASSWORD_CHANGED";
    pub const FILE_UPLOADED: &str = "FILE_UPLOADED";
    pub const FILE_DELETED: &str = "FILE_DELETED";
    pub const MFA_CODE_SENT: &str = "MFA_CODE_SENT";
    pub const MFA_CODE_FAILED: &str = "MFA_CODE_FAILED";
    pub const MFA_ENABLED: &str = "MFA_ENABLED";
    pub const MFA_DISABLED: &str = "MFA_DISABLED";
    pub const ORGANIZATION_REGISTERED: &str = "ORGANIZATION_REGISTERED";
}

#[derive(Debug, Clone)]
pub struct AuditEvent<'a> {
    pub organization_id: Option<Uuid>,
    pub user_id: Option<Uuid>,
    pub action: &'a str,
    pub resource_type: &'a str,
    pub resource_id: Option<Uuid>,
    pub details: Value,
}

/// Writes an audit record using any executor (pool or an open transaction).
pub async fn record<'e>(exec: impl PgExecutor<'e>, event: AuditEvent<'_>) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO audit_logs (organization_id, user_id, action, resource_type, resource_id, details)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(event.organization_id)
    .bind(event.user_id)
    .bind(event.action)
    .bind(event.resource_type)
    .bind(event.resource_id)
    .bind(sqlx::types::Json(&event.details))
    .execute(exec)
    .await?;
    Ok(())
}

/// Best-effort variant for security events outside a transaction: a failure is logged
/// but does not change the outcome of the operation being audited.
pub async fn record_best_effort(pool: &PgPool, event: AuditEvent<'_>) {
    let action = event.action.to_string();
    if let Err(e) = record(pool, event).await {
        tracing::error!(error = %e, action, "failed to write audit log");
    }
}

pub mod service;
pub use service::{AuditApi, DashboardApi};
