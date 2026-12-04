//! AuditService (ADMIN only) and DashboardService (all roles), scoped by organization.

use crate::common::{db_error, limit, optional_text, ts};
use crate::proto::v1::{
    self as pb, GetDashboardStatsRequest, GetDashboardStatsResponse, ListAuditLogsRequest,
    ListAuditLogsResponse,
    audit_service_server::{AuditService, AuditServiceServer},
    dashboard_service_server::{DashboardService, DashboardServiceServer},
};
use crate::security::{Permission, authorize};
use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::PgPool;
use tonic::{Request, Response, Status};
use uuid::Uuid;

#[derive(sqlx::FromRow)]
struct AuditRow {
    id: Uuid,
    user_id: Option<Uuid>,
    user_email: Option<String>,
    action: String,
    resource_type: String,
    resource_id: Option<Uuid>,
    details: sqlx::types::Json<Value>,
    created_at: DateTime<Utc>,
}

pub struct AuditApi {
    pool: PgPool,
}

impl AuditApi {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
    pub fn into_server(self) -> AuditServiceServer<Self> {
        AuditServiceServer::new(self)
    }
}

#[tonic::async_trait]
impl AuditService for AuditApi {
    async fn list_audit_logs(
        &self,
        req: Request<ListAuditLogsRequest>,
    ) -> Result<Response<ListAuditLogsResponse>, Status> {
        let p = authorize(&req, Permission::AuditRead)?;
        let r = req.get_ref();
        let action = optional_text(&r.action, "action", 64)?.to_uppercase();
        let rows: Vec<AuditRow> = sqlx::query_as(
            "SELECT a.id, a.user_id, u.email AS user_email, a.action, a.resource_type, a.resource_id,
                    a.details, a.created_at
             FROM audit_logs a LEFT JOIN users u ON u.id = a.user_id
             WHERE a.organization_id = $1 AND ($2 = '' OR a.action = $2)
             ORDER BY a.created_at DESC, a.id LIMIT $3",
        )
        .bind(p.organization_id)
        .bind(&action)
        .bind(limit(r.limit, 200, 500))
        .fetch_all(&self.pool)
        .await
        .map_err(db_error)?;
        Ok(Response::new(ListAuditLogsResponse {
            entries: rows
                .into_iter()
                .map(|r| pb::AuditLogEntry {
                    id: r.id.to_string(),
                    user_id: r.user_id.map(|u| u.to_string()).unwrap_or_default(),
                    user_email: r.user_email.unwrap_or_default(),
                    action: r.action,
                    resource_type: r.resource_type,
                    resource_id: r.resource_id.map(|u| u.to_string()).unwrap_or_default(),
                    details_json: r.details.0.to_string(),
                    created_at: ts(r.created_at),
                })
                .collect(),
        }))
    }
}

pub struct DashboardApi {
    pool: PgPool,
}

impl DashboardApi {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
    pub fn into_server(self) -> DashboardServiceServer<Self> {
        DashboardServiceServer::new(self)
    }
}

#[tonic::async_trait]
impl DashboardService for DashboardApi {
    async fn get_dashboard_stats(
        &self,
        req: Request<GetDashboardStatsRequest>,
    ) -> Result<Response<GetDashboardStatsResponse>, Status> {
        // Every role can read the catalog, so product read access gates the dashboard.
        let p = authorize(&req, Permission::ProductsRead)?;
        let (products, warehouses, records, orders, units, open): (i64, i64, i64, i64, i64, i64) = sqlx::query_as(
            "SELECT
               (SELECT COUNT(*) FROM products WHERE organization_id = $1),
               (SELECT COUNT(*) FROM warehouses WHERE organization_id = $1),
               (SELECT COUNT(*) FROM inventory_balances WHERE organization_id = $1),
               (SELECT COUNT(*) FROM orders WHERE organization_id = $1),
               (SELECT COALESCE(SUM(quantity), 0)::bigint FROM inventory_balances WHERE organization_id = $1),
               (SELECT COUNT(*) FROM orders WHERE organization_id = $1 AND status IN ('NEW', 'CONFIRMED'))",
        )
        .bind(p.organization_id)
        .fetch_one(&self.pool)
        .await
        .map_err(db_error)?;
        Ok(Response::new(GetDashboardStatsResponse {
            product_count: products,
            warehouse_count: warehouses,
            inventory_record_count: records,
            order_count: orders,
            total_units_in_stock: units,
            open_order_count: open,
        }))
    }
}
