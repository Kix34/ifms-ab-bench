//! Integration tests for business RPCs: tenant isolation (BOLA/IDOR regression for EXP-05),
//! RBAC on real RPCs, transactional inventory, orders, audit and dashboard.

mod common;

use common::{TestApp, bearer, start};
use ifms_backend::proto::v1::{
    ChangeOrderStatusRequest, CreateOrderItem, CreateOrderRequest, CreateProductRequest,
    CreateWarehouseRequest, DeleteProductRequest, GetDashboardStatsRequest, GetOrderRequest,
    GetProductRequest, IssueStockRequest, ListAuditLogsRequest, ListBalancesRequest,
    ListMovementsRequest, ListOrdersRequest, ListProductsRequest, ListWarehousesRequest,
    OrderStatus, ReceiveStockRequest, UpdateProductRequest,
};
use sqlx::PgPool;
use tonic::{Code, Status};
use uuid::Uuid;

const NOT_FOUND_MSG: &str = "resource not found";

fn assert_not_found(r: Result<impl std::fmt::Debug, Status>) {
    let s = r.expect_err("expected NOT_FOUND");
    assert_eq!(s.code(), Code::NotFound, "{s:?}");
    assert_eq!(
        s.message(),
        NOT_FOUND_MSG,
        "message must not disclose details"
    );
}

fn assert_code(r: Result<impl std::fmt::Debug, Status>, code: Code) {
    let s = r.expect_err("expected an error");
    assert_eq!(s.code(), code, "{s:?}");
}

fn product_req(sku: &str) -> CreateProductRequest {
    CreateProductRequest {
        sku: sku.into(),
        name: format!("Product {sku}"),
        description: String::new(),
        unit_price_cents: 500,
    }
}

fn issue(w: Uuid, p: Uuid, q: i32) -> IssueStockRequest {
    IssueStockRequest {
        warehouse_id: w.to_string(),
        product_id: p.to_string(),
        quantity: q,
        note: String::new(),
    }
}

fn receive(w: Uuid, p: Uuid, q: i32) -> ReceiveStockRequest {
    ReceiveStockRequest {
        warehouse_id: w.to_string(),
        product_id: p.to_string(),
        quantity: q,
        note: String::new(),
    }
}

fn status_req(id: Uuid, s: OrderStatus) -> ChangeOrderStatusRequest {
    ChangeOrderStatusRequest {
        id: id.to_string(),
        status: s as i32,
    }
}

async fn order_status(app: &TestApp, id: Uuid) -> String {
    sqlx::query_scalar("SELECT status FROM orders WHERE id = $1")
        .bind(id)
        .fetch_one(&app.pool)
        .await
        .unwrap()
}

// ===================================================================== tenant isolation

#[sqlx::test]
async fn company_a_cannot_read_company_b_products(pool: PgPool) {
    let app = start(pool).await;
    let t = app.login("admin_a@ifms.test").await;
    let mut c = app.products().await;

    let list = c
        .list_products(bearer(ListProductsRequest::default(), &t))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(list.products.len(), 2);
    assert!(
        list.products.iter().all(|p| p.sku.starts_with("A-")),
        "only own products: {:?}",
        list.products
    );

    // Foreign product and non-existent product are indistinguishable.
    assert_not_found(
        c.get_product(bearer(
            GetProductRequest {
                id: app.b.stocked_product.to_string(),
            },
            &t,
        ))
        .await,
    );
    assert_not_found(
        c.get_product(bearer(
            GetProductRequest {
                id: Uuid::new_v4().to_string(),
            },
            &t,
        ))
        .await,
    );
}

#[sqlx::test]
async fn company_a_cannot_modify_company_b_products(pool: PgPool) {
    let app = start(pool).await;
    let t = app.login("admin_a@ifms.test").await;
    let mut c = app.products().await;
    let upd = UpdateProductRequest {
        id: app.b.free_product.to_string(),
        sku: "HACKED".into(),
        name: "hacked".into(),
        description: String::new(),
        unit_price_cents: 1,
    };
    assert_not_found(c.update_product(bearer(upd, &t)).await);
    assert_not_found(
        c.delete_product(bearer(
            DeleteProductRequest {
                id: app.b.free_product.to_string(),
            },
            &t,
        ))
        .await,
    );

    let (sku, exists): (String, bool) =
        sqlx::query_as("SELECT sku, true FROM products WHERE id = $1")
            .bind(app.b.free_product)
            .fetch_one(&app.pool)
            .await
            .unwrap();
    assert!(exists);
    assert_eq!(sku, "B-FREE", "foreign product unchanged");
}

#[sqlx::test]
async fn company_a_cannot_read_company_b_orders(pool: PgPool) {
    let app = start(pool).await;
    let t = app.login("viewer_a@ifms.test").await;
    let mut c = app.orders().await;
    let list = c
        .list_orders(bearer(ListOrdersRequest::default(), &t))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(list.orders.len(), 1);
    assert_eq!(list.orders[0].id, app.a.order.to_string());
    assert_not_found(
        c.get_order(bearer(
            GetOrderRequest {
                id: app.b.order.to_string(),
            },
            &t,
        ))
        .await,
    );
}

#[sqlx::test]
async fn company_a_cannot_modify_company_b_orders(pool: PgPool) {
    let app = start(pool).await;
    let t = app.login("admin_a@ifms.test").await;
    let mut c = app.orders().await;
    assert_not_found(
        c.change_order_status(bearer(status_req(app.b.order, OrderStatus::Cancelled), &t))
            .await,
    );
    assert_eq!(
        order_status(&app, app.b.order).await,
        "NEW",
        "foreign order unchanged"
    );
}

#[sqlx::test]
async fn cross_tenant_references_are_rejected(pool: PgPool) {
    let app = start(pool).await;
    let t = app.login("operator_a@ifms.test").await;
    let (a, b) = (app.a, app.b);
    let mut inv = app.inventory().await;

    // Foreign warehouse or foreign product in stock operations.
    assert_not_found(
        inv.receive_stock(bearer(receive(b.warehouse, a.stocked_product, 5), &t))
            .await,
    );
    assert_not_found(
        inv.receive_stock(bearer(receive(a.warehouse, b.stocked_product, 5), &t))
            .await,
    );
    assert_not_found(
        inv.issue_stock(bearer(issue(b.warehouse, b.stocked_product, 1), &t))
            .await,
    );
    assert_eq!(app.balance(b.warehouse, b.stocked_product).await, 20);

    // Filters with foreign ids return nothing.
    let bal = inv
        .list_balances(bearer(
            ListBalancesRequest {
                warehouse_id: b.warehouse.to_string(),
            },
            &t,
        ))
        .await
        .unwrap()
        .into_inner();
    assert!(bal.balances.is_empty());
    let mov = inv
        .list_movements(bearer(
            ListMovementsRequest {
                product_id: b.stocked_product.to_string(),
                ..Default::default()
            },
            &t,
        ))
        .await
        .unwrap()
        .into_inner();
    assert!(mov.movements.is_empty());

    // Orders referencing foreign product / warehouse.
    let mut orders = app.orders().await;
    let foreign_product = CreateOrderRequest {
        warehouse_id: a.warehouse.to_string(),
        items: vec![
            CreateOrderItem {
                product_id: a.free_product.to_string(),
                quantity: 1,
            },
            CreateOrderItem {
                product_id: b.free_product.to_string(),
                quantity: 1,
            },
        ],
    };
    assert_not_found(orders.create_order(bearer(foreign_product, &t)).await);
    let foreign_wh = CreateOrderRequest {
        warehouse_id: b.warehouse.to_string(),
        items: vec![CreateOrderItem {
            product_id: a.free_product.to_string(),
            quantity: 1,
        }],
    };
    assert_not_found(orders.create_order(bearer(foreign_wh, &t)).await);
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM orders WHERE organization_id = $1")
        .bind(a.org)
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!(count, 1, "failed order creation was fully rolled back");
}

#[sqlx::test]
async fn client_cannot_override_organization_identity(pool: PgPool) {
    let app = start(pool).await;
    let t = app.login("admin_a@ifms.test").await;
    let mut c = app.products().await;

    // Attempt to smuggle a tenant id via metadata: ignored, tenant comes from the principal.
    let mut req = bearer(product_req("OVERRIDE-1"), &t);
    req.metadata_mut()
        .insert("x-organization-id", app.b.org.to_string().parse().unwrap());
    let created = c
        .create_product(req)
        .await
        .unwrap()
        .into_inner()
        .product
        .unwrap();
    let org: Uuid = sqlx::query_scalar("SELECT organization_id FROM products WHERE id = $1::uuid")
        .bind(&created.id)
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!(org, app.a.org);

    let mut req = bearer(ListProductsRequest::default(), &t);
    req.metadata_mut()
        .insert("x-organization-id", app.b.org.to_string().parse().unwrap());
    let list = c.list_products(req).await.unwrap().into_inner();
    assert!(list.products.iter().all(|p| !p.sku.starts_with("B-")));
}

#[sqlx::test]
async fn search_input_is_parameterized(pool: PgPool) {
    let app = start(pool).await;
    let t = app.login("viewer_a@ifms.test").await;
    let mut c = app.products().await;
    for q in ["' OR '1'='1", "%' OR 1=1 --", "B-STOCKED"] {
        let list = c
            .list_products(bearer(
                ListProductsRequest {
                    query: q.into(),
                    limit: 0,
                },
                &t,
            ))
            .await
            .unwrap()
            .into_inner();
        assert!(
            list.products.is_empty(),
            "query {q:?} must not return rows: {:?}",
            list.products
        );
    }
    let list = c
        .list_products(bearer(
            ListProductsRequest {
                query: "stocked".into(),
                limit: 0,
            },
            &t,
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(list.products.len(), 1);
}

// ===================================================================== RBAC on real RPCs

#[sqlx::test]
async fn viewer_is_read_only(pool: PgPool) {
    let app = start(pool).await;
    let t = app.login("viewer_a@ifms.test").await;
    let a = app.a;
    let pd = Code::PermissionDenied;

    assert_code(
        app.products()
            .await
            .create_product(bearer(product_req("V-1"), &t))
            .await,
        pd,
    );
    let upd = UpdateProductRequest {
        id: a.free_product.to_string(),
        sku: "X".into(),
        name: "x".into(),
        description: String::new(),
        unit_price_cents: 1,
    };
    assert_code(
        app.products().await.update_product(bearer(upd, &t)).await,
        pd,
    );
    assert_code(
        app.products()
            .await
            .delete_product(bearer(
                DeleteProductRequest {
                    id: a.free_product.to_string(),
                },
                &t,
            ))
            .await,
        pd,
    );
    assert_code(
        app.inventory()
            .await
            .receive_stock(bearer(receive(a.warehouse, a.stocked_product, 1), &t))
            .await,
        pd,
    );
    assert_code(
        app.inventory()
            .await
            .issue_stock(bearer(issue(a.warehouse, a.stocked_product, 1), &t))
            .await,
        pd,
    );
    let order = CreateOrderRequest {
        warehouse_id: a.warehouse.to_string(),
        items: vec![CreateOrderItem {
            product_id: a.free_product.to_string(),
            quantity: 1,
        }],
    };
    assert_code(app.orders().await.create_order(bearer(order, &t)).await, pd);
    assert_code(
        app.orders()
            .await
            .change_order_status(bearer(status_req(a.order, OrderStatus::Confirmed), &t))
            .await,
        pd,
    );
    let wh = CreateWarehouseRequest {
        code: "V".into(),
        name: "v".into(),
    };
    assert_code(
        app.warehouses()
            .await
            .create_warehouse(bearer(wh, &t))
            .await,
        pd,
    );
    assert_code(
        app.audit()
            .await
            .list_audit_logs(bearer(ListAuditLogsRequest::default(), &t))
            .await,
        pd,
    );

    assert_eq!(
        app.balance(a.warehouse, a.stocked_product).await,
        20,
        "no data changed"
    );

    // Read access works.
    app.products()
        .await
        .list_products(bearer(ListProductsRequest::default(), &t))
        .await
        .unwrap();
    app.warehouses()
        .await
        .list_warehouses(bearer(ListWarehousesRequest {}, &t))
        .await
        .unwrap();
    app.inventory()
        .await
        .list_balances(bearer(ListBalancesRequest::default(), &t))
        .await
        .unwrap();
    app.orders()
        .await
        .list_orders(bearer(ListOrdersRequest::default(), &t))
        .await
        .unwrap();
    app.dashboard()
        .await
        .get_dashboard_stats(bearer(GetDashboardStatsRequest {}, &t))
        .await
        .unwrap();
}

#[sqlx::test]
async fn operator_permissions_are_limited(pool: PgPool) {
    let app = start(pool).await;
    let t = app.login("operator_a@ifms.test").await;
    let a = app.a;
    app.products()
        .await
        .create_product(bearer(product_req("OP-1"), &t))
        .await
        .unwrap();
    app.inventory()
        .await
        .receive_stock(bearer(receive(a.warehouse, a.stocked_product, 5), &t))
        .await
        .unwrap();
    let order = CreateOrderRequest {
        warehouse_id: a.warehouse.to_string(),
        items: vec![CreateOrderItem {
            product_id: a.free_product.to_string(),
            quantity: 1,
        }],
    };
    app.orders()
        .await
        .create_order(bearer(order, &t))
        .await
        .unwrap();

    let pd = Code::PermissionDenied;
    assert_code(
        app.audit()
            .await
            .list_audit_logs(bearer(ListAuditLogsRequest::default(), &t))
            .await,
        pd,
    );
    let wh = CreateWarehouseRequest {
        code: "OP".into(),
        name: "op".into(),
    };
    assert_code(
        app.warehouses()
            .await
            .create_warehouse(bearer(wh, &t))
            .await,
        pd,
    );
    assert_code(
        app.orders()
            .await
            .change_order_status(bearer(status_req(a.order, OrderStatus::Confirmed), &t))
            .await,
        pd,
    );
}

#[sqlx::test]
async fn admin_can_create_warehouse(pool: PgPool) {
    let app = start(pool).await;
    let t = app.login("admin_a@ifms.test").await;
    let wh = CreateWarehouseRequest {
        code: "north-1".into(),
        name: "North".into(),
    };
    let created = app
        .warehouses()
        .await
        .create_warehouse(bearer(wh, &t))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(created.warehouse.unwrap().code, "NORTH-1");
    let dup = CreateWarehouseRequest {
        code: "NORTH-1".into(),
        name: "dup".into(),
    };
    assert_code(
        app.warehouses()
            .await
            .create_warehouse(bearer(dup, &t))
            .await,
        Code::AlreadyExists,
    );
}

// ===================================================================== inventory

#[sqlx::test]
async fn issuing_more_than_available_is_rejected(pool: PgPool) {
    let app = start(pool).await;
    let t = app.login("operator_a@ifms.test").await;
    let (w, p) = (app.a.warehouse, app.a.stocked_product);
    let mut inv = app.inventory().await;

    let err = inv
        .issue_stock(bearer(issue(w, p, 21), &t))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition);
    assert_eq!(err.message(), "insufficient stock");
    assert_eq!(app.balance(w, p).await, 20);
    let issues: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM stock_movements WHERE movement_type = 'ISSUE'")
            .fetch_one(&app.pool)
            .await
            .unwrap();
    assert_eq!(issues, 0, "rolled back: no movement recorded");

    let res = inv
        .issue_stock(bearer(issue(w, p, 20), &t))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(res.balance.unwrap().quantity, 0);
    // Issuing from a product without a balance row is also insufficient stock.
    assert_code(
        inv.issue_stock(bearer(issue(w, app.a.free_product, 1), &t))
            .await,
        Code::FailedPrecondition,
    );
    // Invalid quantities.
    assert_code(
        inv.issue_stock(bearer(issue(w, p, 0), &t)).await,
        Code::InvalidArgument,
    );
    assert_code(
        inv.receive_stock(bearer(receive(w, p, -5), &t)).await,
        Code::InvalidArgument,
    );
}

#[sqlx::test]
async fn receiving_creates_balance_movement_and_audit(pool: PgPool) {
    let app = start(pool).await;
    let t = app.login("operator_a@ifms.test").await;
    let (w, p) = (app.a.warehouse, app.a.free_product);
    let res = app
        .inventory()
        .await
        .receive_stock(bearer(receive(w, p, 7), &t))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(res.balance.unwrap().quantity, 7);
    let m = res.movement.unwrap();
    assert_eq!(m.quantity, 7);
    assert_eq!(m.created_by_email, "operator_a@ifms.test");
    let audited: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_logs WHERE action = 'STOCK_RECEIVED' AND user_id = $1 AND organization_id = $2",
    )
    .bind(app.a.operator)
    .bind(app.a.org)
    .fetch_one(&app.pool)
    .await
    .unwrap();
    assert_eq!(audited, 1);
}

#[sqlx::test]
async fn concurrent_issues_never_make_stock_negative(pool: PgPool) {
    let app = start(pool).await;
    let t = app.login("operator_a@ifms.test").await;
    let (w, p) = (app.a.warehouse, app.a.stocked_product);
    let mut handles = Vec::new();
    for _ in 0..10 {
        let mut c = app.inventory().await;
        let t = t.clone();
        handles.push(tokio::spawn(async move {
            c.issue_stock(bearer(issue(w, p, 3), &t)).await
        }));
    }
    let (mut ok, mut insufficient) = (0, 0);
    for h in handles {
        match h.await.unwrap() {
            Ok(_) => ok += 1,
            Err(s) if s.code() == Code::FailedPrecondition => insufficient += 1,
            Err(s) => panic!("unexpected {s:?}"),
        }
    }
    assert_eq!(
        (ok, insufficient),
        (6, 4),
        "20 units allow exactly six issues of 3"
    );
    assert_eq!(app.balance(w, p).await, 2);
}

// ===================================================================== orders

#[sqlx::test]
async fn order_lifecycle_issues_stock_on_completion(pool: PgPool) {
    let app = start(pool).await;
    let op = app.login("operator_a@ifms.test").await;
    let admin = app.login("admin_a@ifms.test").await;
    let a = app.a;
    let mut c = app.orders().await;

    let req = CreateOrderRequest {
        warehouse_id: a.warehouse.to_string(),
        items: vec![CreateOrderItem {
            product_id: a.stocked_product.to_string(),
            quantity: 5,
        }],
    };
    let order = c
        .create_order(bearer(req, &op))
        .await
        .unwrap()
        .into_inner()
        .order
        .unwrap();
    assert_eq!(order.status, OrderStatus::New as i32);
    assert_eq!(order.total_cents, 5 * 150, "price snapshot from catalog");
    let id: Uuid = order.id.parse().unwrap();

    assert_code(
        c.change_order_status(bearer(status_req(id, OrderStatus::Completed), &admin))
            .await,
        Code::FailedPrecondition,
    );
    c.change_order_status(bearer(status_req(id, OrderStatus::Confirmed), &admin))
        .await
        .unwrap();
    let done = c
        .change_order_status(bearer(status_req(id, OrderStatus::Completed), &admin))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(done.order.unwrap().status, OrderStatus::Completed as i32);
    assert_eq!(app.balance(a.warehouse, a.stocked_product).await, 15);
    let linked: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM stock_movements WHERE order_id = $1 AND movement_type = 'ISSUE'",
    )
    .bind(id)
    .fetch_one(&app.pool)
    .await
    .unwrap();
    assert_eq!(linked, 1);
    assert_code(
        c.change_order_status(bearer(status_req(id, OrderStatus::Cancelled), &admin))
            .await,
        Code::FailedPrecondition,
    );
}

#[sqlx::test]
async fn completing_order_without_stock_is_rolled_back(pool: PgPool) {
    let app = start(pool).await;
    let admin = app.login("admin_a@ifms.test").await;
    let a = app.a;
    let mut c = app.orders().await;
    let req = CreateOrderRequest {
        warehouse_id: a.warehouse.to_string(),
        items: vec![
            CreateOrderItem {
                product_id: a.stocked_product.to_string(),
                quantity: 5,
            },
            CreateOrderItem {
                product_id: a.free_product.to_string(),
                quantity: 1,
            }, // no stock
        ],
    };
    let id: Uuid = c
        .create_order(bearer(req, &admin))
        .await
        .unwrap()
        .into_inner()
        .order
        .unwrap()
        .id
        .parse()
        .unwrap();
    c.change_order_status(bearer(status_req(id, OrderStatus::Confirmed), &admin))
        .await
        .unwrap();
    let err = c
        .change_order_status(bearer(status_req(id, OrderStatus::Completed), &admin))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition);
    assert_eq!(order_status(&app, id).await, "CONFIRMED");
    assert_eq!(
        app.balance(a.warehouse, a.stocked_product).await,
        20,
        "partial issue rolled back"
    );
}

#[sqlx::test]
async fn order_input_validation(pool: PgPool) {
    let app = start(pool).await;
    let t = app.login("operator_a@ifms.test").await;
    let a = app.a;
    let mut c = app.orders().await;
    let empty = CreateOrderRequest {
        warehouse_id: a.warehouse.to_string(),
        items: vec![],
    };
    assert_code(
        c.create_order(bearer(empty, &t)).await,
        Code::InvalidArgument,
    );
    let dup = CreateOrderRequest {
        warehouse_id: a.warehouse.to_string(),
        items: vec![
            CreateOrderItem {
                product_id: a.free_product.to_string(),
                quantity: 1,
            },
            CreateOrderItem {
                product_id: a.free_product.to_string(),
                quantity: 2,
            },
        ],
    };
    assert_code(c.create_order(bearer(dup, &t)).await, Code::InvalidArgument);
    let zero = CreateOrderRequest {
        warehouse_id: a.warehouse.to_string(),
        items: vec![CreateOrderItem {
            product_id: a.free_product.to_string(),
            quantity: 0,
        }],
    };
    assert_code(
        c.create_order(bearer(zero, &t)).await,
        Code::InvalidArgument,
    );
    let bad_id = CreateOrderRequest {
        warehouse_id: "not-a-uuid".into(),
        items: vec![],
    };
    assert_code(
        c.create_order(bearer(bad_id, &t)).await,
        Code::InvalidArgument,
    );
}

// ===================================================================== products

#[sqlx::test]
async fn product_validation_and_uniqueness(pool: PgPool) {
    let app = start(pool).await;
    let ta = app.login("admin_a@ifms.test").await;
    let tb = app.login("admin_b@ifms.test").await;
    let mut c = app.products().await;
    let ia = Code::InvalidArgument;
    assert_code(c.create_product(bearer(product_req(""), &ta)).await, ia);
    assert_code(
        c.create_product(bearer(product_req("A'; DROP TABLE products;--"), &ta))
            .await,
        ia,
    );
    let mut neg = product_req("NEG-1");
    neg.unit_price_cents = -1;
    assert_code(c.create_product(bearer(neg, &ta)).await, ia);
    let mut long = product_req("LONG-1");
    long.name = "x".repeat(201);
    assert_code(c.create_product(bearer(long, &ta)).await, ia);

    c.create_product(bearer(product_req("shared-1"), &ta))
        .await
        .unwrap();
    assert_code(
        c.create_product(bearer(product_req("SHARED-1"), &ta)).await,
        Code::AlreadyExists,
    );
    // The same SKU is allowed in another organization.
    c.create_product(bearer(product_req("SHARED-1"), &tb))
        .await
        .unwrap();
}

#[sqlx::test]
async fn product_crud_and_delete_in_use(pool: PgPool) {
    let app = start(pool).await;
    let t = app.login("operator_a@ifms.test").await;
    let mut c = app.products().await;
    let p = c
        .create_product(bearer(product_req("CRUD-1"), &t))
        .await
        .unwrap()
        .into_inner()
        .product
        .unwrap();
    let upd = UpdateProductRequest {
        id: p.id.clone(),
        sku: "CRUD-1".into(),
        name: "Renamed".into(),
        description: "desc".into(),
        unit_price_cents: 777,
    };
    let u = c
        .update_product(bearer(upd, &t))
        .await
        .unwrap()
        .into_inner()
        .product
        .unwrap();
    assert_eq!((u.name.as_str(), u.unit_price_cents), ("Renamed", 777));
    c.delete_product(bearer(DeleteProductRequest { id: p.id.clone() }, &t))
        .await
        .unwrap();
    assert_not_found(
        c.get_product(bearer(GetProductRequest { id: p.id }, &t))
            .await,
    );

    // Stocked product (balance + order line) cannot be deleted.
    let err = c
        .delete_product(bearer(
            DeleteProductRequest {
                id: app.a.stocked_product.to_string(),
            },
            &t,
        ))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition);
}

// ===================================================================== audit & dashboard

#[sqlx::test]
async fn audit_log_is_scoped_and_contains_no_secrets(pool: PgPool) {
    let app = start(pool).await;
    let ta = app.login("admin_a@ifms.test").await;
    let tb = app.login("admin_b@ifms.test").await;
    app.products()
        .await
        .create_product(bearer(product_req("AUD-A"), &ta))
        .await
        .unwrap();
    app.products()
        .await
        .create_product(bearer(product_req("AUD-B"), &tb))
        .await
        .unwrap();

    let entries = app
        .audit()
        .await
        .list_audit_logs(bearer(ListAuditLogsRequest::default(), &ta))
        .await
        .unwrap()
        .into_inner()
        .entries;
    assert!(
        entries
            .iter()
            .any(|e| e.action == "PRODUCT_CREATED" && e.user_email == "admin_a@ifms.test")
    );
    assert!(entries.iter().any(|e| e.action == "LOGIN_SUCCEEDED"));
    assert!(
        entries.iter().all(|e| e.user_email != "admin_b@ifms.test"),
        "no foreign entries"
    );
    assert!(!entries.iter().any(|e| e.details_json.contains("AUD-B")));
    for e in &entries {
        assert!(
            !e.details_json.contains(&ta)
                && !e.details_json.contains("eyJ")
                && !e.details_json.contains("password")
        );
        assert!(!e.created_at.is_empty() && !e.resource_type.is_empty());
    }
    let filtered = app
        .audit()
        .await
        .list_audit_logs(bearer(
            ListAuditLogsRequest {
                action: "product_created".into(),
                limit: 0,
            },
            &ta,
        ))
        .await
        .unwrap()
        .into_inner()
        .entries;
    assert_eq!(filtered.len(), 1);
}

#[sqlx::test]
async fn dashboard_counts_only_own_organization(pool: PgPool) {
    let app = start(pool).await;
    let t = app.login("viewer_b@ifms.test").await;
    let s = app
        .dashboard()
        .await
        .get_dashboard_stats(bearer(GetDashboardStatsRequest {}, &t))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        (
            s.product_count,
            s.warehouse_count,
            s.inventory_record_count,
            s.order_count,
            s.total_units_in_stock,
            s.open_order_count
        ),
        (2, 1, 1, 1, 20, 1)
    );
}
