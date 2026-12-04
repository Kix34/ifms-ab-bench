//! Warehouses: list (all roles) and basic creation (ADMIN), scoped by organization.

use crate::audit::{self, AuditEvent, actions};
use crate::common::{code_text, db_error, required_text, ts};
use crate::proto::v1::{
    self as pb, CreateWarehouseRequest, CreateWarehouseResponse, ListWarehousesRequest,
    ListWarehousesResponse,
    warehouse_service_server::{WarehouseService, WarehouseServiceServer},
};
use crate::security::{Permission, authorize};
use chrono::{DateTime, Utc};
use serde_json::json;
use sqlx::PgPool;
use tonic::{Request, Response, Status};
use uuid::Uuid;

#[derive(sqlx::FromRow)]
struct WarehouseRow {
    id: Uuid,
    code: String,
    name: String,
    created_at: DateTime<Utc>,
}

impl From<WarehouseRow> for pb::Warehouse {
    fn from(r: WarehouseRow) -> Self {
        pb::Warehouse {
            id: r.id.to_string(),
            code: r.code,
            name: r.name,
            created_at: ts(r.created_at),
        }
    }
}

pub struct WarehouseApi {
    pool: PgPool,
}

impl WarehouseApi {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
    pub fn into_server(self) -> WarehouseServiceServer<Self> {
        WarehouseServiceServer::new(self)
    }
}

#[tonic::async_trait]
impl WarehouseService for WarehouseApi {
    async fn list_warehouses(
        &self,
        req: Request<ListWarehousesRequest>,
    ) -> Result<Response<ListWarehousesResponse>, Status> {
        let p = authorize(&req, Permission::WarehousesRead)?;
        let rows: Vec<WarehouseRow> = sqlx::query_as(
            "SELECT id, code, name, created_at FROM warehouses WHERE organization_id = $1 ORDER BY code",
        )
        .bind(p.organization_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_error)?;
        Ok(Response::new(ListWarehousesResponse {
            warehouses: rows.into_iter().map(Into::into).collect(),
        }))
    }

    async fn create_warehouse(
        &self,
        req: Request<CreateWarehouseRequest>,
    ) -> Result<Response<CreateWarehouseResponse>, Status> {
        let p = authorize(&req, Permission::WarehousesWrite)?;
        let r = req.get_ref();
        let code = code_text(&r.code, "code", 32)?;
        let name = required_text(&r.name, "name", 200)?;
        let mut tx = self.pool.begin().await.map_err(db_error)?;
        let row: WarehouseRow = sqlx::query_as(
            "INSERT INTO warehouses (organization_id, code, name) VALUES ($1, $2, $3)
             RETURNING id, code, name, created_at",
        )
        .bind(p.organization_id)
        .bind(&code)
        .bind(&name)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_error)?;
        audit::record(
            &mut *tx,
            AuditEvent {
                organization_id: Some(p.organization_id),
                user_id: Some(p.user_id),
                action: actions::WAREHOUSE_CREATED,
                resource_type: "warehouse",
                resource_id: Some(row.id),
                details: json!({ "code": row.code }),
            },
        )
        .await
        .map_err(db_error)?;
        tx.commit().await.map_err(db_error)?;
        Ok(Response::new(CreateWarehouseResponse {
            warehouse: Some(row.into()),
        }))
    }
}
