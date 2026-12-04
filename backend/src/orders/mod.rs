//! Basic orders with tenant isolation.
//! Status flow: NEW -> CONFIRMED -> COMPLETED; NEW | CONFIRMED -> CANCELLED.
//! Completing an order issues all items from the order's warehouse in the same transaction.

use crate::audit::{self, AuditEvent, actions};
use crate::common::{db_error, limit, not_found, parse_id, quantity, ts};
use crate::inventory::{self, Direction, StockChange};
use crate::proto::v1::{
    self as pb, ChangeOrderStatusRequest, ChangeOrderStatusResponse, CreateOrderRequest,
    CreateOrderResponse, GetOrderRequest, GetOrderResponse, ListOrdersRequest, ListOrdersResponse,
    OrderStatus,
    order_service_server::{OrderService, OrderServiceServer},
};
use crate::security::{Permission, authorize};
use chrono::{DateTime, Utc};
use serde_json::json;
use sqlx::{PgConnection, PgPool};
use std::collections::HashSet;
use tonic::{Request, Response, Status};
use uuid::Uuid;

const MAX_ITEMS: usize = 50;

macro_rules! order_select {
    () => {
        "SELECT o.id, o.order_number, o.warehouse_id, w.code AS warehouse_code, o.status,
                u.email AS created_by_email, o.created_at, o.updated_at,
                (SELECT COUNT(*) FROM order_items i WHERE i.order_id = o.id)::int AS item_count,
                (SELECT COALESCE(SUM(i.quantity::bigint * i.unit_price_cents), 0)
                   FROM order_items i WHERE i.order_id = o.id)::bigint AS total_cents
         FROM orders o
         JOIN warehouses w ON w.id = o.warehouse_id
         JOIN users u ON u.id = o.created_by"
    };
}

#[derive(sqlx::FromRow)]
struct OrderRow {
    id: Uuid,
    order_number: String,
    warehouse_id: Uuid,
    warehouse_code: String,
    status: String,
    created_by_email: String,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    item_count: i32,
    total_cents: i64,
}

#[derive(sqlx::FromRow)]
struct ItemRow {
    id: Uuid,
    product_id: Uuid,
    product_sku: String,
    product_name: String,
    quantity: i32,
    unit_price_cents: i64,
}

fn status_from_db(s: &str) -> OrderStatus {
    match s {
        "NEW" => OrderStatus::New,
        "CONFIRMED" => OrderStatus::Confirmed,
        "COMPLETED" => OrderStatus::Completed,
        "CANCELLED" => OrderStatus::Cancelled,
        _ => OrderStatus::Unspecified,
    }
}

fn status_to_db(s: OrderStatus) -> Option<&'static str> {
    match s {
        OrderStatus::New => Some("NEW"),
        OrderStatus::Confirmed => Some("CONFIRMED"),
        OrderStatus::Completed => Some("COMPLETED"),
        OrderStatus::Cancelled => Some("CANCELLED"),
        OrderStatus::Unspecified => None,
    }
}

/// Allowed status transitions.
pub fn transition_allowed(from: &str, to: &str) -> bool {
    matches!(
        (from, to),
        ("NEW", "CONFIRMED")
            | ("NEW", "CANCELLED")
            | ("CONFIRMED", "COMPLETED")
            | ("CONFIRMED", "CANCELLED")
    )
}

fn to_proto(o: OrderRow, items: Vec<ItemRow>) -> pb::Order {
    pb::Order {
        id: o.id.to_string(),
        order_number: o.order_number,
        warehouse_id: o.warehouse_id.to_string(),
        warehouse_code: o.warehouse_code,
        status: status_from_db(&o.status) as i32,
        created_by_email: o.created_by_email,
        created_at: ts(o.created_at),
        updated_at: ts(o.updated_at),
        item_count: o.item_count,
        total_cents: o.total_cents,
        items: items
            .into_iter()
            .map(|i| pb::OrderItem {
                id: i.id.to_string(),
                product_id: i.product_id.to_string(),
                product_sku: i.product_sku,
                product_name: i.product_name,
                quantity: i.quantity,
                unit_price_cents: i.unit_price_cents,
            })
            .collect(),
    }
}

/// Loads an order with items, scoped by organization (NOT_FOUND for foreign/missing).
async fn load_order(conn: &mut PgConnection, org: Uuid, id: Uuid) -> Result<pb::Order, Status> {
    let order: OrderRow = sqlx::query_as(concat!(
        order_select!(),
        " WHERE o.id = $1 AND o.organization_id = $2"
    ))
    .bind(id)
    .bind(org)
    .fetch_optional(&mut *conn)
    .await
    .map_err(db_error)?
    .ok_or_else(not_found)?;
    let items: Vec<ItemRow> = sqlx::query_as(
        "SELECT i.id, i.product_id, p.sku AS product_sku, p.name AS product_name, i.quantity, i.unit_price_cents
         FROM order_items i JOIN products p ON p.id = i.product_id
         WHERE i.order_id = $1 AND i.organization_id = $2 ORDER BY p.sku",
    )
    .bind(id)
    .bind(org)
    .fetch_all(&mut *conn)
    .await
    .map_err(db_error)?;
    Ok(to_proto(order, items))
}

fn new_order_number() -> String {
    let rand = Uuid::new_v4().simple().to_string()[..6].to_uppercase();
    format!("ORD-{}-{rand}", Utc::now().format("%Y%m%d"))
}

pub struct OrderApi {
    pool: PgPool,
}

impl OrderApi {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
    pub fn into_server(self) -> OrderServiceServer<Self> {
        OrderServiceServer::new(self)
    }
}

#[tonic::async_trait]
impl OrderService for OrderApi {
    async fn list_orders(
        &self,
        req: Request<ListOrdersRequest>,
    ) -> Result<Response<ListOrdersResponse>, Status> {
        let p = authorize(&req, Permission::OrdersRead)?;
        let r = req.get_ref();
        let status = OrderStatus::try_from(r.status)
            .map_err(|_| Status::invalid_argument("unknown status"))
            .map(status_to_db)?;
        let rows: Vec<OrderRow> = sqlx::query_as(concat!(
            order_select!(),
            " WHERE o.organization_id = $1 AND ($2::text IS NULL OR o.status = $2)
              ORDER BY o.created_at DESC, o.id LIMIT $3"
        ))
        .bind(p.organization_id)
        .bind(status)
        .bind(limit(r.limit, 200, 500))
        .fetch_all(&self.pool)
        .await
        .map_err(db_error)?;
        Ok(Response::new(ListOrdersResponse {
            orders: rows.into_iter().map(|o| to_proto(o, vec![])).collect(),
        }))
    }

    async fn get_order(
        &self,
        req: Request<GetOrderRequest>,
    ) -> Result<Response<GetOrderResponse>, Status> {
        let p = authorize(&req, Permission::OrdersRead)?;
        let id = parse_id(&req.get_ref().id, "id")?;
        let mut conn = self.pool.acquire().await.map_err(db_error)?;
        let order = load_order(&mut conn, p.organization_id, id).await?;
        Ok(Response::new(GetOrderResponse { order: Some(order) }))
    }

    async fn create_order(
        &self,
        req: Request<CreateOrderRequest>,
    ) -> Result<Response<CreateOrderResponse>, Status> {
        let p = authorize(&req, Permission::OrdersCreate)?;
        let r = req.get_ref();
        let warehouse_id = parse_id(&r.warehouse_id, "warehouse_id")?;
        if r.items.is_empty() || r.items.len() > MAX_ITEMS {
            return Err(Status::invalid_argument(format!(
                "an order must have 1..{MAX_ITEMS} items"
            )));
        }
        let mut items = Vec::with_capacity(r.items.len());
        let mut seen = HashSet::new();
        for it in &r.items {
            let product_id = parse_id(&it.product_id, "product_id")?;
            if !seen.insert(product_id) {
                return Err(Status::invalid_argument("duplicate product in order items"));
            }
            items.push((product_id, quantity(it.quantity)?));
        }

        let mut tx = self.pool.begin().await.map_err(db_error)?;
        let wh_ok: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM warehouses WHERE id = $1 AND organization_id = $2)",
        )
        .bind(warehouse_id)
        .bind(p.organization_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_error)?;
        if !wh_ok {
            return Err(not_found());
        }
        let order_id: Uuid = sqlx::query_scalar(
            "INSERT INTO orders (organization_id, order_number, warehouse_id, created_by)
             VALUES ($1, $2, $3, $4) RETURNING id",
        )
        .bind(p.organization_id)
        .bind(new_order_number())
        .bind(warehouse_id)
        .bind(p.user_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_error)?;
        for (product_id, qty) in &items {
            // Price snapshot from the caller's own catalog; foreign/missing product -> NOT_FOUND.
            let inserted = sqlx::query(
                "INSERT INTO order_items (organization_id, order_id, product_id, quantity, unit_price_cents)
                 SELECT $1, $2, p.id, $4, p.unit_price_cents FROM products p
                 WHERE p.id = $3 AND p.organization_id = $1",
            )
            .bind(p.organization_id)
            .bind(order_id)
            .bind(product_id)
            .bind(qty)
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
            if inserted.rows_affected() == 0 {
                return Err(not_found()); // transaction is rolled back on drop
            }
        }
        audit::record(
            &mut *tx,
            AuditEvent {
                organization_id: Some(p.organization_id),
                user_id: Some(p.user_id),
                action: actions::ORDER_CREATED,
                resource_type: "order",
                resource_id: Some(order_id),
                details: json!({ "items": items.len() }),
            },
        )
        .await
        .map_err(db_error)?;
        let order = load_order(&mut tx, p.organization_id, order_id).await?;
        tx.commit().await.map_err(db_error)?;
        Ok(Response::new(CreateOrderResponse { order: Some(order) }))
    }

    async fn change_order_status(
        &self,
        req: Request<ChangeOrderStatusRequest>,
    ) -> Result<Response<ChangeOrderStatusResponse>, Status> {
        let p = authorize(&req, Permission::OrdersManage)?;
        let r = req.get_ref();
        let id = parse_id(&r.id, "id")?;
        let target = OrderStatus::try_from(r.status)
            .ok()
            .and_then(status_to_db)
            .ok_or_else(|| Status::invalid_argument("a valid target status is required"))?;

        let mut tx = self.pool.begin().await.map_err(db_error)?;
        // Lock the order row (scoped by organization) to serialize concurrent status changes.
        let (current, warehouse_id): (String, Uuid) = sqlx::query_as(
            "SELECT status, warehouse_id FROM orders WHERE id = $1 AND organization_id = $2 FOR UPDATE",
        )
        .bind(id)
        .bind(p.organization_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_error)?
        .ok_or_else(not_found)?;
        if !transition_allowed(&current, target) {
            return Err(Status::failed_precondition(format!(
                "cannot change status from {current} to {target}"
            )));
        }

        if target == "COMPLETED" {
            let lines: Vec<(Uuid, i32)> =
                sqlx::query_as("SELECT product_id, quantity FROM order_items WHERE order_id = $1 AND organization_id = $2")
                    .bind(id)
                    .bind(p.organization_id)
                    .fetch_all(&mut *tx)
                    .await
                    .map_err(db_error)?;
            for (product_id, qty) in lines {
                let note = format!("Order {id} completed");
                let change = StockChange {
                    organization_id: p.organization_id,
                    user_id: p.user_id,
                    warehouse_id,
                    product_id,
                    quantity: qty,
                    order_id: Some(id),
                    note: &note,
                };
                inventory::apply_change(&mut tx, Direction::Issue, &change)
                    .await
                    .map_err(|s| {
                        if s.code() == tonic::Code::FailedPrecondition {
                            Status::failed_precondition("insufficient stock to complete the order")
                        } else {
                            s
                        }
                    })?;
            }
        }

        sqlx::query("UPDATE orders SET status = $3, updated_at = now() WHERE id = $1 AND organization_id = $2")
            .bind(id)
            .bind(p.organization_id)
            .bind(target)
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
        audit::record(
            &mut *tx,
            AuditEvent {
                organization_id: Some(p.organization_id),
                user_id: Some(p.user_id),
                action: actions::ORDER_STATUS_CHANGED,
                resource_type: "order",
                resource_id: Some(id),
                details: json!({ "from": current, "to": target }),
            },
        )
        .await
        .map_err(db_error)?;
        let order = load_order(&mut tx, p.organization_id, id).await?;
        tx.commit().await.map_err(db_error)?;
        Ok(Response::new(ChangeOrderStatusResponse {
            order: Some(order),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_transitions() {
        for (from, to) in [
            ("NEW", "CONFIRMED"),
            ("NEW", "CANCELLED"),
            ("CONFIRMED", "COMPLETED"),
            ("CONFIRMED", "CANCELLED"),
        ] {
            assert!(transition_allowed(from, to), "{from}->{to}");
        }
        for (from, to) in [
            ("NEW", "COMPLETED"),
            ("COMPLETED", "CANCELLED"),
            ("CANCELLED", "NEW"),
            ("COMPLETED", "NEW"),
            ("NEW", "NEW"),
        ] {
            assert!(!transition_allowed(from, to), "{from}->{to}");
        }
    }

    #[test]
    fn order_numbers_are_formatted_and_distinct() {
        let a = new_order_number();
        assert!(a.starts_with("ORD-") && a.len() == 19, "{a}");
        assert_ne!(a, new_order_number());
    }
}
