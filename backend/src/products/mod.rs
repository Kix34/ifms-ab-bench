//! Product catalog CRUD. Every query is scoped by the principal's organization_id.

use crate::audit::{self, AuditEvent, actions};
use crate::common::{
    code_text, db_error, limit, not_found, optional_text, parse_id, required_text, ts,
};
use crate::proto::v1::{
    self as pb, CreateProductRequest, CreateProductResponse, DeleteProductRequest,
    DeleteProductResponse, GetProductRequest, GetProductResponse, ListProductsRequest,
    ListProductsResponse, UpdateProductRequest, UpdateProductResponse,
    product_service_server::{ProductService, ProductServiceServer},
};
use crate::security::{Permission, authorize};
use chrono::{DateTime, Utc};
use serde_json::json;
use sqlx::PgPool;
use tonic::{Request, Response, Status};
use uuid::Uuid;

const MAX_PRICE_CENTS: i64 = 100_000_000_000; // 1 billion currency units
// Compile-time literal (concat!), never runtime string formatting of SQL.
macro_rules! columns {
    () => {
        "id, sku, name, description, unit_price_cents, created_at, updated_at"
    };
}

#[derive(sqlx::FromRow)]
struct ProductRow {
    id: Uuid,
    sku: String,
    name: String,
    description: String,
    unit_price_cents: i64,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl From<ProductRow> for pb::Product {
    fn from(r: ProductRow) -> Self {
        pb::Product {
            id: r.id.to_string(),
            sku: r.sku,
            name: r.name,
            description: r.description,
            unit_price_cents: r.unit_price_cents,
            created_at: ts(r.created_at),
            updated_at: ts(r.updated_at),
        }
    }
}

struct ProductInput {
    sku: String,
    name: String,
    description: String,
    unit_price_cents: i64,
}

fn validate(sku: &str, name: &str, description: &str, price: i64) -> Result<ProductInput, Status> {
    if !(0..=MAX_PRICE_CENTS).contains(&price) {
        return Err(Status::invalid_argument(
            "unit_price_cents must be between 0 and 100000000000",
        ));
    }
    Ok(ProductInput {
        sku: code_text(sku, "sku", 64)?,
        name: required_text(name, "name", 200)?,
        description: optional_text(description, "description", 2000)?,
        unit_price_cents: price,
    })
}

pub struct ProductApi {
    pool: PgPool,
}

impl ProductApi {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
    pub fn into_server(self) -> ProductServiceServer<Self> {
        ProductServiceServer::new(self)
    }
}

#[tonic::async_trait]
impl ProductService for ProductApi {
    async fn list_products(
        &self,
        req: Request<ListProductsRequest>,
    ) -> Result<Response<ListProductsResponse>, Status> {
        let p = authorize(&req, Permission::ProductsRead)?;
        let r = req.get_ref();
        let query = optional_text(&r.query, "query", 100)?;
        // ILIKE pattern is a bound parameter; wildcard characters from the user are escaped.
        let pattern = format!(
            "%{}%",
            query
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_")
        );
        let rows: Vec<ProductRow> = sqlx::query_as(concat!(
            "SELECT ",
            columns!(),
            " FROM products
             WHERE organization_id = $1 AND ($2 = '' OR sku ILIKE $3 OR name ILIKE $3)
             ORDER BY sku LIMIT $4"
        ))
        .bind(p.organization_id)
        .bind(&query)
        .bind(&pattern)
        .bind(limit(r.limit, 200, 500))
        .fetch_all(&self.pool)
        .await
        .map_err(db_error)?;
        Ok(Response::new(ListProductsResponse {
            products: rows.into_iter().map(Into::into).collect(),
        }))
    }

    async fn get_product(
        &self,
        req: Request<GetProductRequest>,
    ) -> Result<Response<GetProductResponse>, Status> {
        let p = authorize(&req, Permission::ProductsRead)?;
        let id = parse_id(&req.get_ref().id, "id")?;
        let row: ProductRow = sqlx::query_as(concat!(
            "SELECT ",
            columns!(),
            " FROM products WHERE id = $1 AND organization_id = $2"
        ))
        .bind(id)
        .bind(p.organization_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_error)?
        .ok_or_else(not_found)?;
        Ok(Response::new(GetProductResponse {
            product: Some(row.into()),
        }))
    }

    async fn create_product(
        &self,
        req: Request<CreateProductRequest>,
    ) -> Result<Response<CreateProductResponse>, Status> {
        let p = authorize(&req, Permission::ProductsWrite)?;
        let r = req.get_ref();
        let input = validate(&r.sku, &r.name, &r.description, r.unit_price_cents)?;
        let mut tx = self.pool.begin().await.map_err(db_error)?;
        let row: ProductRow = sqlx::query_as(concat!(
            "INSERT INTO products (organization_id, sku, name, description, unit_price_cents)
             VALUES ($1, $2, $3, $4, $5) RETURNING ",
            columns!(),
            ""
        ))
        .bind(p.organization_id)
        .bind(&input.sku)
        .bind(&input.name)
        .bind(&input.description)
        .bind(input.unit_price_cents)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_error)?;
        audit::record(
            &mut *tx,
            AuditEvent {
                organization_id: Some(p.organization_id),
                user_id: Some(p.user_id),
                action: actions::PRODUCT_CREATED,
                resource_type: "product",
                resource_id: Some(row.id),
                details: json!({ "sku": row.sku }),
            },
        )
        .await
        .map_err(db_error)?;
        tx.commit().await.map_err(db_error)?;
        Ok(Response::new(CreateProductResponse {
            product: Some(row.into()),
        }))
    }

    async fn update_product(
        &self,
        req: Request<UpdateProductRequest>,
    ) -> Result<Response<UpdateProductResponse>, Status> {
        let p = authorize(&req, Permission::ProductsWrite)?;
        let r = req.get_ref();
        let id = parse_id(&r.id, "id")?;
        let input = validate(&r.sku, &r.name, &r.description, r.unit_price_cents)?;
        let mut tx = self.pool.begin().await.map_err(db_error)?;
        let row: ProductRow = sqlx::query_as(concat!(
            "UPDATE products SET sku = $3, name = $4, description = $5, unit_price_cents = $6, updated_at = now()
             WHERE id = $1 AND organization_id = $2 RETURNING ", columns!(), ""
        ))
        .bind(id)
        .bind(p.organization_id)
        .bind(&input.sku)
        .bind(&input.name)
        .bind(&input.description)
        .bind(input.unit_price_cents)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_error)?
        .ok_or_else(not_found)?;
        audit::record(
            &mut *tx,
            AuditEvent {
                organization_id: Some(p.organization_id),
                user_id: Some(p.user_id),
                action: actions::PRODUCT_UPDATED,
                resource_type: "product",
                resource_id: Some(row.id),
                details: json!({ "sku": row.sku }),
            },
        )
        .await
        .map_err(db_error)?;
        tx.commit().await.map_err(db_error)?;
        Ok(Response::new(UpdateProductResponse {
            product: Some(row.into()),
        }))
    }

    async fn delete_product(
        &self,
        req: Request<DeleteProductRequest>,
    ) -> Result<Response<DeleteProductResponse>, Status> {
        let p = authorize(&req, Permission::ProductsWrite)?;
        let id = parse_id(&req.get_ref().id, "id")?;
        let mut tx = self.pool.begin().await.map_err(db_error)?;
        // Products with stock history, balances or order lines cannot be deleted (FK -> FAILED_PRECONDITION).
        let sku: String = sqlx::query_scalar(
            "DELETE FROM products WHERE id = $1 AND organization_id = $2 RETURNING sku",
        )
        .bind(id)
        .bind(p.organization_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| match db_error(e) {
            s if s.code() == tonic::Code::FailedPrecondition => Status::failed_precondition(
                "product has stock, movements or order lines and cannot be deleted",
            ),
            s => s,
        })?
        .ok_or_else(not_found)?;
        audit::record(
            &mut *tx,
            AuditEvent {
                organization_id: Some(p.organization_id),
                user_id: Some(p.user_id),
                action: actions::PRODUCT_DELETED,
                resource_type: "product",
                resource_id: Some(id),
                details: json!({ "sku": sku }),
            },
        )
        .await
        .map_err(db_error)?;
        tx.commit().await.map_err(db_error)?;
        Ok(Response::new(DeleteProductResponse {}))
    }
}
