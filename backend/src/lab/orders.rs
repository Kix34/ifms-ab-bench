//! EXP-05 (BOLA/IDOR) live demonstration service. Feature `vuln-lab` only.
//!
//! `get_order` looks up an order by id WITHOUT the organization_id filter, so an
//! authenticated user of one organization can read an order belonging to another just by
//! knowing (or guessing) its id. All other methods delegate to the safe `OrderApi`.
//! The safe implementation is in `crate::orders`.

use crate::common::{db_error, not_found, parse_id, ts};
use crate::orders::OrderApi;
use crate::proto::v1::{
    self as pb, ChangeOrderStatusRequest, ChangeOrderStatusResponse, CreateOrderRequest,
    CreateOrderResponse, GetOrderRequest, GetOrderResponse, ListOrdersRequest, ListOrdersResponse,
    OrderStatus,
    order_service_server::{OrderService, OrderServiceServer},
};
use crate::security::{Permission, authorize};
use chrono::{DateTime, Utc};
use sqlx::PgPool;
use tonic::{Request, Response, Status};
use uuid::Uuid;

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

fn status_to_i32(s: &str) -> i32 {
    let v = match s {
        "NEW" => OrderStatus::New,
        "CONFIRMED" => OrderStatus::Confirmed,
        "COMPLETED" => OrderStatus::Completed,
        "CANCELLED" => OrderStatus::Cancelled,
        _ => OrderStatus::Unspecified,
    };
    v as i32
}

pub struct LabOrderApi {
    pool: PgPool,
    inner: OrderApi,
}

impl LabOrderApi {
    pub fn new(pool: PgPool) -> Self {
        Self {
            inner: OrderApi::new(pool.clone()),
            pool,
        }
    }

    pub fn into_server(self) -> OrderServiceServer<Self> {
        OrderServiceServer::new(self)
    }
}

#[tonic::async_trait]
impl OrderService for LabOrderApi {
    // VULNERABLE (EXP-05): no organization_id filter, so any order id is readable.
    async fn get_order(
        &self,
        req: Request<GetOrderRequest>,
    ) -> Result<Response<GetOrderResponse>, Status> {
        authorize(&req, Permission::OrdersRead)?;
        let id = parse_id(&req.get_ref().id, "id")?;
        tracing::warn!(target: "vuln_lab", "EXP-05 vulnerable cross-tenant order read executed");

        let order: OrderRow = sqlx::query_as(
            "SELECT o.id, o.order_number, o.warehouse_id, w.code AS warehouse_code, o.status,
                    u.email AS created_by_email, o.created_at, o.updated_at,
                    (SELECT COUNT(*) FROM order_items i WHERE i.order_id = o.id)::int AS item_count,
                    (SELECT COALESCE(SUM(i.quantity::bigint * i.unit_price_cents), 0)
                       FROM order_items i WHERE i.order_id = o.id)::bigint AS total_cents
             FROM orders o
             JOIN warehouses w ON w.id = o.warehouse_id
             JOIN users u ON u.id = o.created_by
             WHERE o.id = $1", // <-- organization_id filter intentionally omitted
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_error)?
        .ok_or_else(not_found)?;

        let items: Vec<ItemRow> = sqlx::query_as(
            "SELECT i.id, i.product_id, p.sku AS product_sku, p.name AS product_name,
                    i.quantity, i.unit_price_cents
             FROM order_items i JOIN products p ON p.id = i.product_id
             WHERE i.order_id = $1 ORDER BY p.sku",
        )
        .bind(id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_error)?;

        let order = pb::Order {
            id: order.id.to_string(),
            order_number: order.order_number,
            warehouse_id: order.warehouse_id.to_string(),
            warehouse_code: order.warehouse_code,
            status: status_to_i32(&order.status),
            created_by_email: order.created_by_email,
            created_at: ts(order.created_at),
            updated_at: ts(order.updated_at),
            item_count: order.item_count,
            total_cents: order.total_cents,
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
        };
        Ok(Response::new(GetOrderResponse { order: Some(order) }))
    }

    async fn list_orders(
        &self,
        req: Request<ListOrdersRequest>,
    ) -> Result<Response<ListOrdersResponse>, Status> {
        self.inner.list_orders(req).await
    }

    async fn create_order(
        &self,
        req: Request<CreateOrderRequest>,
    ) -> Result<Response<CreateOrderResponse>, Status> {
        self.inner.create_order(req).await
    }

    async fn change_order_status(
        &self,
        req: Request<ChangeOrderStatusRequest>,
    ) -> Result<Response<ChangeOrderStatusResponse>, Status> {
        self.inner.change_order_status(req).await
    }
}
