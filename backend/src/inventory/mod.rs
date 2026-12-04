//! Inventory balances and stock movements. Every change runs in a single transaction:
//! balance update + movement record + audit record commit or roll back together.
//! Negative stock is prevented by a conditional UPDATE (`quantity >= $n`, row-locked) and,
//! as a backstop, by the `CHECK (quantity >= 0)` constraint.

use crate::audit::{self, AuditEvent, actions};
use crate::common::{
    db_error, limit, not_found, optional_text, parse_id, parse_optional_id, quantity, ts,
};
use crate::proto::v1::{
    self as pb, IssueStockRequest, IssueStockResponse, ListBalancesRequest, ListBalancesResponse,
    ListMovementsRequest, ListMovementsResponse, MovementType, ReceiveStockRequest,
    ReceiveStockResponse,
    inventory_service_server::{InventoryService, InventoryServiceServer},
};
use crate::security::{Permission, Principal, authorize};
use chrono::{DateTime, Utc};
use serde_json::json;
use sqlx::{PgConnection, PgPool};
use tonic::{Request, Response, Status};
use uuid::Uuid;

macro_rules! balance_select {
    () => {
        "SELECT b.id, b.warehouse_id, w.code AS warehouse_code, b.product_id, p.sku AS product_sku,
                p.name AS product_name, b.quantity, b.updated_at
         FROM inventory_balances b
         JOIN warehouses w ON w.id = b.warehouse_id
         JOIN products p ON p.id = b.product_id"
    };
}

macro_rules! movement_select {
    () => {
        "SELECT m.id, m.warehouse_id, w.code AS warehouse_code, m.product_id, p.sku AS product_sku,
                m.movement_type, m.quantity, m.order_id, m.note, u.email AS created_by_email, m.created_at
         FROM stock_movements m
         JOIN warehouses w ON w.id = m.warehouse_id
         JOIN products p ON p.id = m.product_id
         JOIN users u ON u.id = m.created_by"
    };
}

#[derive(sqlx::FromRow)]
pub(crate) struct BalanceRow {
    id: Uuid,
    warehouse_id: Uuid,
    warehouse_code: String,
    product_id: Uuid,
    product_sku: String,
    product_name: String,
    quantity: i32,
    updated_at: DateTime<Utc>,
}

impl From<BalanceRow> for pb::InventoryBalance {
    fn from(r: BalanceRow) -> Self {
        pb::InventoryBalance {
            id: r.id.to_string(),
            warehouse_id: r.warehouse_id.to_string(),
            warehouse_code: r.warehouse_code,
            product_id: r.product_id.to_string(),
            product_sku: r.product_sku,
            product_name: r.product_name,
            quantity: r.quantity,
            updated_at: ts(r.updated_at),
        }
    }
}

#[derive(sqlx::FromRow)]
pub(crate) struct MovementRow {
    id: Uuid,
    warehouse_id: Uuid,
    warehouse_code: String,
    product_id: Uuid,
    product_sku: String,
    movement_type: String,
    quantity: i32,
    order_id: Option<Uuid>,
    note: String,
    created_by_email: String,
    created_at: DateTime<Utc>,
}

impl From<MovementRow> for pb::StockMovement {
    fn from(r: MovementRow) -> Self {
        let movement_type = match r.movement_type.as_str() {
            "RECEIPT" => MovementType::Receipt,
            "ISSUE" => MovementType::Issue,
            _ => MovementType::Unspecified,
        };
        pb::StockMovement {
            id: r.id.to_string(),
            warehouse_id: r.warehouse_id.to_string(),
            warehouse_code: r.warehouse_code,
            product_id: r.product_id.to_string(),
            product_sku: r.product_sku,
            movement_type: movement_type as i32,
            quantity: r.quantity,
            order_id: r.order_id.map(|u| u.to_string()).unwrap_or_default(),
            note: r.note,
            created_by_email: r.created_by_email,
            created_at: ts(r.created_at),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Direction {
    Receipt,
    Issue,
}

/// Parameters of one stock change; all ids already belong to (or are checked against) `org`.
pub struct StockChange<'a> {
    pub organization_id: Uuid,
    pub user_id: Uuid,
    pub warehouse_id: Uuid,
    pub product_id: Uuid,
    pub quantity: i32,
    pub order_id: Option<Uuid>,
    pub note: &'a str,
}

/// NOT_FOUND unless both warehouse and product belong to the organization
/// (one indistinguishable error for missing and foreign resources).
pub async fn ensure_owned(
    conn: &mut PgConnection,
    org: Uuid,
    warehouse: Uuid,
    product: Uuid,
) -> Result<(), Status> {
    let ok: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM warehouses WHERE id = $1 AND organization_id = $3)
            AND EXISTS (SELECT 1 FROM products WHERE id = $2 AND organization_id = $3)",
    )
    .bind(warehouse)
    .bind(product)
    .bind(org)
    .fetch_one(&mut *conn)
    .await
    .map_err(db_error)?;
    if ok { Ok(()) } else { Err(not_found()) }
}

/// Applies a stock change inside the caller's transaction and records the movement.
/// Returns the movement id. Issue fails with FAILED_PRECONDITION on insufficient stock.
pub async fn apply_change(
    conn: &mut PgConnection,
    dir: Direction,
    c: &StockChange<'_>,
) -> Result<Uuid, Status> {
    match dir {
        Direction::Receipt => {
            sqlx::query(
                "INSERT INTO inventory_balances (organization_id, warehouse_id, product_id, quantity)
                 VALUES ($1, $2, $3, $4)
                 ON CONFLICT (warehouse_id, product_id)
                 DO UPDATE SET quantity = inventory_balances.quantity + EXCLUDED.quantity, updated_at = now()",
            )
            .bind(c.organization_id)
            .bind(c.warehouse_id)
            .bind(c.product_id)
            .bind(c.quantity)
            .execute(&mut *conn)
            .await
            .map_err(db_error)?;
        }
        Direction::Issue => {
            // Row-locking conditional update: concurrent issues serialize on the row and the
            // `quantity >= $4` condition is re-evaluated, so stock can never go negative.
            let updated = sqlx::query(
                "UPDATE inventory_balances SET quantity = quantity - $4, updated_at = now()
                 WHERE organization_id = $1 AND warehouse_id = $2 AND product_id = $3 AND quantity >= $4",
            )
            .bind(c.organization_id)
            .bind(c.warehouse_id)
            .bind(c.product_id)
            .bind(c.quantity)
            .execute(&mut *conn)
            .await
            .map_err(db_error)?;
            if updated.rows_affected() == 0 {
                return Err(Status::failed_precondition("insufficient stock"));
            }
        }
    }
    let movement_type = if dir == Direction::Receipt {
        "RECEIPT"
    } else {
        "ISSUE"
    };
    sqlx::query_scalar(
        "INSERT INTO stock_movements
           (organization_id, warehouse_id, product_id, movement_type, quantity, order_id, note, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id",
    )
    .bind(c.organization_id)
    .bind(c.warehouse_id)
    .bind(c.product_id)
    .bind(movement_type)
    .bind(c.quantity)
    .bind(c.order_id)
    .bind(c.note)
    .bind(c.user_id)
    .fetch_one(&mut *conn)
    .await
    .map_err(db_error)
}

pub struct InventoryApi {
    pool: PgPool,
}

impl InventoryApi {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
    pub fn into_server(self) -> InventoryServiceServer<Self> {
        InventoryServiceServer::new(self)
    }

    async fn change(
        &self,
        p: &Principal,
        dir: Direction,
        warehouse_id: &str,
        product_id: &str,
        qty: i32,
        note: &str,
    ) -> Result<(pb::InventoryBalance, pb::StockMovement), Status> {
        let warehouse_id = parse_id(warehouse_id, "warehouse_id")?;
        let product_id = parse_id(product_id, "product_id")?;
        let qty = quantity(qty)?;
        let note = optional_text(note, "note", 500)?;

        let mut tx = self.pool.begin().await.map_err(db_error)?;
        ensure_owned(&mut tx, p.organization_id, warehouse_id, product_id).await?;
        let change = StockChange {
            organization_id: p.organization_id,
            user_id: p.user_id,
            warehouse_id,
            product_id,
            quantity: qty,
            order_id: None,
            note: &note,
        };
        let movement_id = apply_change(&mut tx, dir, &change).await?;
        audit::record(
            &mut *tx,
            AuditEvent {
                organization_id: Some(p.organization_id),
                user_id: Some(p.user_id),
                action: if dir == Direction::Receipt {
                    actions::STOCK_RECEIVED
                } else {
                    actions::STOCK_ISSUED
                },
                resource_type: "stock_movement",
                resource_id: Some(movement_id),
                details: json!({
                    "warehouse_id": warehouse_id.to_string(),
                    "product_id": product_id.to_string(),
                    "quantity": qty,
                }),
            },
        )
        .await
        .map_err(db_error)?;

        let balance: BalanceRow = sqlx::query_as(concat!(
            balance_select!(),
            " WHERE b.organization_id = $1 AND b.warehouse_id = $2 AND b.product_id = $3"
        ))
        .bind(p.organization_id)
        .bind(warehouse_id)
        .bind(product_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_error)?;
        let movement: MovementRow = sqlx::query_as(concat!(movement_select!(), " WHERE m.id = $1"))
            .bind(movement_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(db_error)?;
        tx.commit().await.map_err(db_error)?;
        Ok((balance.into(), movement.into()))
    }
}

#[tonic::async_trait]
impl InventoryService for InventoryApi {
    async fn list_balances(
        &self,
        req: Request<ListBalancesRequest>,
    ) -> Result<Response<ListBalancesResponse>, Status> {
        let p = authorize(&req, Permission::InventoryRead)?;
        let warehouse = parse_optional_id(&req.get_ref().warehouse_id, "warehouse_id")?;
        let rows: Vec<BalanceRow> = sqlx::query_as(concat!(
            balance_select!(),
            " WHERE b.organization_id = $1 AND ($2::uuid IS NULL OR b.warehouse_id = $2)
              ORDER BY w.code, p.sku"
        ))
        .bind(p.organization_id)
        .bind(warehouse)
        .fetch_all(&self.pool)
        .await
        .map_err(db_error)?;
        Ok(Response::new(ListBalancesResponse {
            balances: rows.into_iter().map(Into::into).collect(),
        }))
    }

    async fn receive_stock(
        &self,
        req: Request<ReceiveStockRequest>,
    ) -> Result<Response<ReceiveStockResponse>, Status> {
        let p = authorize(&req, Permission::InventoryWrite)?;
        let r = req.get_ref();
        let (balance, movement) = self
            .change(
                p,
                Direction::Receipt,
                &r.warehouse_id,
                &r.product_id,
                r.quantity,
                &r.note,
            )
            .await?;
        Ok(Response::new(ReceiveStockResponse {
            balance: Some(balance),
            movement: Some(movement),
        }))
    }

    async fn issue_stock(
        &self,
        req: Request<IssueStockRequest>,
    ) -> Result<Response<IssueStockResponse>, Status> {
        let p = authorize(&req, Permission::InventoryWrite)?;
        let r = req.get_ref();
        let (balance, movement) = self
            .change(
                p,
                Direction::Issue,
                &r.warehouse_id,
                &r.product_id,
                r.quantity,
                &r.note,
            )
            .await?;
        Ok(Response::new(IssueStockResponse {
            balance: Some(balance),
            movement: Some(movement),
        }))
    }

    async fn list_movements(
        &self,
        req: Request<ListMovementsRequest>,
    ) -> Result<Response<ListMovementsResponse>, Status> {
        let p = authorize(&req, Permission::InventoryRead)?;
        let r = req.get_ref();
        let warehouse = parse_optional_id(&r.warehouse_id, "warehouse_id")?;
        let product = parse_optional_id(&r.product_id, "product_id")?;
        let rows: Vec<MovementRow> = sqlx::query_as(concat!(
            movement_select!(),
            " WHERE m.organization_id = $1
                AND ($2::uuid IS NULL OR m.warehouse_id = $2)
                AND ($3::uuid IS NULL OR m.product_id = $3)
              ORDER BY m.created_at DESC, m.id LIMIT $4"
        ))
        .bind(p.organization_id)
        .bind(warehouse)
        .bind(product)
        .bind(limit(r.limit, 100, 500))
        .fetch_all(&self.pool)
        .await
        .map_err(db_error)?;
        Ok(Response::new(ListMovementsResponse {
            movements: rows.into_iter().map(Into::into).collect(),
        }))
    }
}
