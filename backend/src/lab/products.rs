//! EXP-01 (SQL injection) live demonstration service. Feature `vuln-lab` only.
//!
//! `list_products` builds the SQL text by string interpolation instead of using bind
//! parameters, so a crafted search term can alter the WHERE clause and return rows of
//! other organizations. All other methods delegate to the safe `ProductApi`, so only the
//! one intended defect is present. The safe implementation is in `crate::products`.

use crate::common::{db_error, ts};
use crate::products::ProductApi;
use crate::proto::v1::{
    self as pb, CreateProductRequest, CreateProductResponse, DeleteProductRequest,
    DeleteProductResponse, GetProductRequest, GetProductResponse, ListProductsRequest,
    ListProductsResponse, UpdateProductRequest, UpdateProductResponse,
    product_service_server::{ProductService, ProductServiceServer},
};
use crate::security::{Permission, authorize};
use chrono::{DateTime, Utc};
use sqlx::PgPool;
use tonic::{Request, Response, Status};
use uuid::Uuid;

#[derive(sqlx::FromRow)]
struct Row {
    id: Uuid,
    sku: String,
    name: String,
    description: String,
    unit_price_cents: i64,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl From<Row> for pb::Product {
    fn from(r: Row) -> Self {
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

pub struct LabProductApi {
    pool: PgPool,
    inner: ProductApi,
}

impl LabProductApi {
    pub fn new(pool: PgPool) -> Self {
        Self {
            inner: ProductApi::new(pool.clone()),
            pool,
        }
    }

    pub fn into_server(self) -> ProductServiceServer<Self> {
        ProductServiceServer::new(self)
    }
}

#[tonic::async_trait]
impl ProductService for LabProductApi {
    // VULNERABLE (EXP-01): SQL assembled with string interpolation. Do not copy into real code.
    async fn list_products(
        &self,
        req: Request<ListProductsRequest>,
    ) -> Result<Response<ListProductsResponse>, Status> {
        let p = authorize(&req, Permission::ProductsRead)?;
        let query = req.get_ref().query.clone();
        let sql = format!(
            "SELECT id, sku, name, description, unit_price_cents, created_at, updated_at \
             FROM products \
             WHERE organization_id = '{org}' AND (name ILIKE '%{term}%' OR sku ILIKE '%{term}%') \
             ORDER BY sku LIMIT 500",
            org = p.organization_id,
            term = query
        );
        tracing::warn!(target: "vuln_lab", "EXP-01 vulnerable product search executed");
        // sqlx 0.9 refuses non-literal SQL at compile time (the very defence EXP-01 is about);
        // AssertSqlSafe bypasses that guard so the lab can demonstrate the injection at runtime.
        let rows: Vec<Row> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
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
        self.inner.get_product(req).await
    }

    async fn create_product(
        &self,
        req: Request<CreateProductRequest>,
    ) -> Result<Response<CreateProductResponse>, Status> {
        self.inner.create_product(req).await
    }

    async fn update_product(
        &self,
        req: Request<UpdateProductRequest>,
    ) -> Result<Response<UpdateProductResponse>, Status> {
        self.inner.update_product(req).await
    }

    async fn delete_product(
        &self,
        req: Request<DeleteProductRequest>,
    ) -> Result<Response<DeleteProductResponse>, Status> {
        self.inner.delete_product(req).await
    }
}
