//! Lab-only JSON transport for the DAST transport experiment. Feature `vuln-lab` only, and
//! mounted only when `IFMS_LAB_JSON_API=1`.
//!
//! Question the experiment answers: does a generic DAST scanner miss the EXP-01 injection
//! because of the defect or because of the transport? This gateway exposes the SAME service
//! implementations the gRPC-Web clients call (the vulnerable `LabProductApi` when "sqli" is
//! active, the safe `ProductApi` otherwise) over plain `POST` + `application/json`. Only the
//! wire format differs; authentication goes through the same `AuthLayer` (session cookie or
//! Bearer token), authorization and SQL are the services' own.
//!
//! Endpoints mirror the gRPC method paths under `/lab-json/`:
//! `ifms.v1.ProductService/ListProducts`, `.../GetProduct`, `ifms.v1.OrderService/ListOrders`,
//! `.../GetOrder`. The production build has no JSON API at all.

use crate::auth::AuthLayer;
use crate::proto::v1::{
    self as pb, GetOrderRequest, GetProductRequest, ListOrdersRequest, ListProductsRequest,
    order_service_server::OrderService, product_service_server::ProductService,
};
use crate::security::AuthContext;
use axum::body::{Bytes, HttpBody};
use axum::extract::State;
use axum::response::{IntoResponse, Response as AxumResponse};
use axum::routing::post;
use axum::{Extension, Json, Router};
use http::{Request, Response, StatusCode};
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tonic::{Code, Status};
use tower::{BoxError, Layer, Service};

/// Path prefix handled by the gateway; everything else goes to the gRPC-Web stack.
pub const PREFIX: &str = "/lab-json/";

#[derive(Clone)]
struct Services {
    products: Arc<dyn ProductService>,
    orders: Arc<dyn OrderService>,
}

#[derive(Deserialize)]
struct ListProductsIn {
    #[serde(default)]
    query: String,
    #[serde(default)]
    limit: i32,
}

#[derive(Deserialize)]
struct IdIn {
    #[serde(default)]
    id: String,
}

#[derive(Deserialize)]
struct ListOrdersIn {
    #[serde(default)]
    limit: i32,
}

#[derive(Serialize)]
struct ProductOut {
    id: String,
    sku: String,
    name: String,
    description: String,
    unit_price_cents: i64,
}

impl From<pb::Product> for ProductOut {
    fn from(p: pb::Product) -> Self {
        Self {
            id: p.id,
            sku: p.sku,
            name: p.name,
            description: p.description,
            unit_price_cents: p.unit_price_cents,
        }
    }
}

#[derive(Serialize)]
struct OrderItemOut {
    product_sku: String,
    product_name: String,
    quantity: i32,
    unit_price_cents: i64,
}

#[derive(Serialize)]
struct OrderOut {
    id: String,
    order_number: String,
    warehouse_code: String,
    status: &'static str,
    created_at: String,
    item_count: i32,
    total_cents: i64,
    items: Vec<OrderItemOut>,
}

impl From<pb::Order> for OrderOut {
    fn from(o: pb::Order) -> Self {
        Self {
            status: pb::OrderStatus::try_from(o.status)
                .unwrap_or_default()
                .as_str_name(),
            id: o.id,
            order_number: o.order_number,
            warehouse_code: o.warehouse_code,
            created_at: o.created_at,
            item_count: o.item_count,
            total_cents: o.total_cents,
            items: o
                .items
                .into_iter()
                .map(|i| OrderItemOut {
                    product_sku: i.product_sku,
                    product_name: i.product_name,
                    quantity: i.quantity,
                    unit_price_cents: i.unit_price_cents,
                })
                .collect(),
        }
    }
}

/// A gRPC request carrying the authentication context the `AuthLayer` attached.
fn grpc_request<T>(msg: T, ctx: Option<Extension<AuthContext>>) -> tonic::Request<T> {
    let mut req = tonic::Request::new(msg);
    if let Some(Extension(ctx)) = ctx {
        req.extensions_mut().insert(ctx);
    }
    req
}

/// gRPC status -> HTTP status with the same generic message the gRPC client would see.
fn error(s: Status) -> AxumResponse {
    let code = match s.code() {
        Code::InvalidArgument | Code::OutOfRange => StatusCode::BAD_REQUEST,
        Code::Unauthenticated => StatusCode::UNAUTHORIZED,
        Code::PermissionDenied => StatusCode::FORBIDDEN,
        Code::NotFound => StatusCode::NOT_FOUND,
        Code::AlreadyExists | Code::FailedPrecondition | Code::Aborted => StatusCode::CONFLICT,
        Code::ResourceExhausted => StatusCode::TOO_MANY_REQUESTS,
        Code::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (code, Json(serde_json::json!({ "error": s.message() }))).into_response()
}

async fn list_products(
    State(svc): State<Services>,
    ctx: Option<Extension<AuthContext>>,
    Json(body): Json<ListProductsIn>,
) -> AxumResponse {
    let req = grpc_request(
        ListProductsRequest {
            query: body.query,
            limit: body.limit,
        },
        ctx,
    );
    match svc.products.list_products(req).await {
        Ok(r) => {
            let products: Vec<ProductOut> = r
                .into_inner()
                .products
                .into_iter()
                .map(Into::into)
                .collect();
            Json(serde_json::json!({ "products": products })).into_response()
        }
        Err(s) => error(s),
    }
}

async fn get_product(
    State(svc): State<Services>,
    ctx: Option<Extension<AuthContext>>,
    Json(body): Json<IdIn>,
) -> AxumResponse {
    let req = grpc_request(GetProductRequest { id: body.id }, ctx);
    match svc.products.get_product(req).await {
        Ok(r) => {
            let product = r.into_inner().product.map(ProductOut::from);
            Json(serde_json::json!({ "product": product })).into_response()
        }
        Err(s) => error(s),
    }
}

async fn list_orders(
    State(svc): State<Services>,
    ctx: Option<Extension<AuthContext>>,
    Json(body): Json<ListOrdersIn>,
) -> AxumResponse {
    let req = grpc_request(
        ListOrdersRequest {
            status: 0,
            limit: body.limit,
        },
        ctx,
    );
    match svc.orders.list_orders(req).await {
        Ok(r) => {
            let orders: Vec<OrderOut> = r.into_inner().orders.into_iter().map(Into::into).collect();
            Json(serde_json::json!({ "orders": orders })).into_response()
        }
        Err(s) => error(s),
    }
}

async fn get_order(
    State(svc): State<Services>,
    ctx: Option<Extension<AuthContext>>,
    Json(body): Json<IdIn>,
) -> AxumResponse {
    let req = grpc_request(GetOrderRequest { id: body.id }, ctx);
    match svc.orders.get_order(req).await {
        Ok(r) => {
            let order = r.into_inner().order.map(OrderOut::from);
            Json(serde_json::json!({ "order": order })).into_response()
        }
        Err(s) => error(s),
    }
}

/// The JSON routes, each behind the same authentication layer as the gRPC services.
pub fn router(
    products: Arc<dyn ProductService>,
    orders: Arc<dyn OrderService>,
    auth: AuthLayer,
) -> Router {
    Router::new()
        .route(
            "/lab-json/ifms.v1.ProductService/ListProducts",
            post(list_products),
        )
        .route(
            "/lab-json/ifms.v1.ProductService/GetProduct",
            post(get_product),
        )
        .route(
            "/lab-json/ifms.v1.OrderService/ListOrders",
            post(list_orders),
        )
        .route("/lab-json/ifms.v1.OrderService/GetOrder", post(get_order))
        .layer(auth)
        .layer(axum::middleware::map_response(grpc_status_to_http))
        .with_state(Services { products, orders })
}

/// The authentication layer answers in gRPC form (HTTP 200 + `grpc-status`); a JSON client
/// gets the matching HTTP error instead.
async fn grpc_status_to_http(res: AxumResponse) -> AxumResponse {
    match Status::from_header_map(res.headers()) {
        Some(status) if status.code() != Code::Ok => error(status),
        _ => res,
    }
}

/// Outer layer: requests under [`PREFIX`] go to the JSON router (when mounted), all others
/// continue to the gRPC-Web stack unchanged. Sits in front of `GrpcWebLayer`, which rejects
/// non-gRPC HTTP/1.1 requests.
#[derive(Clone)]
pub struct JsonGatewayLayer {
    router: Option<Router>,
}

impl JsonGatewayLayer {
    pub fn new(router: Option<Router>) -> Self {
        Self { router }
    }
}

impl<S> Layer<S> for JsonGatewayLayer {
    type Service = JsonGateway<S>;
    fn layer(&self, inner: S) -> Self::Service {
        JsonGateway {
            inner,
            router: self.router.clone(),
        }
    }
}

#[derive(Clone)]
pub struct JsonGateway<S> {
    inner: S,
    router: Option<Router>,
}

impl<S, ReqBody> Service<Request<ReqBody>> for JsonGateway<S>
where
    S: Service<Request<ReqBody>, Response = Response<tonic::body::Body>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    ReqBody: HttpBody<Data = Bytes> + Send + 'static,
    ReqBody::Error: Into<BoxError>,
{
    type Response = Response<tonic::body::Body>;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<ReqBody>) -> Self::Future {
        if let Some(router) = &self.router
            && req.uri().path().starts_with(PREFIX)
        {
            let mut router = router.clone();
            return Box::pin(async move {
                let res = match router.call(req).await {
                    Ok(res) => res,
                    Err(never) => match never {},
                };
                Ok(res.map(tonic::body::Body::new))
            });
        }
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        Box::pin(async move { inner.call(req).await })
    }
}
