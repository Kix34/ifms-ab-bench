//! Idempotent LOCAL-ONLY demonstration data for the IFMS experiment.
//!
//! Usage: DATABASE_URL=... SEED_DEMO_PASSWORD=... cargo run --bin seed
//! The demo password is read from the environment and hashed with Argon2id;
//! no password or hash is stored in the source code.

use ifms_backend::{config::Config, database, security::password::hash_password};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

struct OrgSeed {
    name: &'static str,
    suffix: &'static str,
    sku_prefix: &'static str,
}

const ORGS: [OrgSeed; 2] = [
    OrgSeed {
        name: "Company A",
        suffix: "a",
        sku_prefix: "A",
    },
    OrgSeed {
        name: "Company B",
        suffix: "b",
        sku_prefix: "B",
    },
];

const ROLES: [(&str, &str); 3] = [
    ("admin", "ADMIN"),
    ("operator", "OPERATOR"),
    ("viewer", "VIEWER"),
];

// (sku suffix, name, unit price in cents)
const PRODUCTS: [(&str, &str, i64); 5] = [
    ("001", "Steel bolt M8", 25),
    ("002", "Hex nut M8", 10),
    ("003", "Cardboard box 40x30x20", 150),
    ("004", "Packing tape 50m", 320),
    ("005", "Pallet wrap film", 1290),
];

/// (order number suffix, status, [(sku suffix, quantity)])
type SeedOrder = (&'static str, &'static str, &'static [(&'static str, i32)]);

// (code, name)
const WAREHOUSES: [(&str, &str); 2] = [("MAIN", "Main warehouse"), ("RES", "Reserve warehouse")];

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let password = std::env::var("SEED_DEMO_PASSWORD")
        .map_err(|_| anyhow::anyhow!("SEED_DEMO_PASSWORD is not set"))?;
    anyhow::ensure!(
        password.len() >= 12,
        "SEED_DEMO_PASSWORD must be at least 12 characters"
    );

    let config = Config::from_env()?;
    let pool = database::connect(&config).await?;
    database::migrate(&pool).await?;

    for org in &ORGS {
        seed_org(&pool, org, &password).await?;
    }
    print_summary(&pool).await?;
    Ok(())
}

async fn seed_org(pool: &PgPool, org: &OrgSeed, password: &str) -> anyhow::Result<()> {
    let mut tx = pool.begin().await?;

    sqlx::query("INSERT INTO organizations (name) VALUES ($1) ON CONFLICT (name) DO NOTHING")
        .bind(org.name)
        .execute(&mut *tx)
        .await?;
    let org_id: Uuid = sqlx::query_scalar("SELECT id FROM organizations WHERE name = $1")
        .bind(org.name)
        .fetch_one(&mut *tx)
        .await?;

    // Users: one per role.
    let mut admin_id = None;
    for (login, role) in ROLES {
        let email = format!("{login}_{}@ifms.local", org.suffix);
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM users WHERE email = $1)")
                .bind(&email)
                .fetch_one(&mut *tx)
                .await?;
        if !exists {
            let hash = hash_password(password)?;
            sqlx::query(
                "INSERT INTO users (organization_id, role_id, email, password_hash, display_name)
                 SELECT $1, r.id, $2, $3, $4 FROM roles r WHERE r.code = $5",
            )
            .bind(org_id)
            .bind(&email)
            .bind(&hash)
            .bind(format!("{login}_{}", org.suffix))
            .bind(role)
            .execute(&mut *tx)
            .await?;
        }
        if role == "ADMIN" {
            let id: Uuid = sqlx::query_scalar("SELECT id FROM users WHERE email = $1")
                .bind(&email)
                .fetch_one(&mut *tx)
                .await?;
            admin_id = Some(id);
        }
    }
    let admin_id = admin_id.expect("admin user seeded");

    for (code, name) in WAREHOUSES {
        sqlx::query(
            "INSERT INTO warehouses (organization_id, code, name) VALUES ($1, $2, $3)
             ON CONFLICT (organization_id, code) DO NOTHING",
        )
        .bind(org_id)
        .bind(code)
        .bind(format!("{} - {name}", org.name))
        .execute(&mut *tx)
        .await?;
    }
    for (sku, name, price) in PRODUCTS {
        sqlx::query(
            "INSERT INTO products (organization_id, sku, name, unit_price_cents) VALUES ($1, $2, $3, $4)
             ON CONFLICT (organization_id, sku) DO NOTHING",
        )
        .bind(org_id)
        .bind(format!("{}-{sku}", org.sku_prefix))
        .bind(name)
        .bind(price)
        .execute(&mut *tx)
        .await?;
    }

    // Opening stock is recorded as RECEIPT movements so balances match history.
    let already_stocked: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM inventory_balances WHERE organization_id = $1)",
    )
    .bind(org_id)
    .fetch_one(&mut *tx)
    .await?;
    if !already_stocked {
        let main_wh = warehouse_id(&mut tx, org_id, "MAIN").await?;
        let res_wh = warehouse_id(&mut tx, org_id, "RES").await?;
        for (i, (sku, _, _)) in PRODUCTS.iter().enumerate() {
            let product = product_id(&mut tx, org_id, &format!("{}-{sku}", org.sku_prefix)).await?;
            let qty_main = 100 + 50 * i as i32;
            receive(&mut tx, org_id, main_wh, product, qty_main, admin_id).await?;
            if i < 2 {
                receive(&mut tx, org_id, res_wh, product, 40, admin_id).await?;
            }
        }
    }

    // Two sample orders per organization.
    let order_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM orders WHERE organization_id = $1")
            .bind(org_id)
            .fetch_one(&mut *tx)
            .await?;
    if order_count == 0 {
        let main_wh = warehouse_id(&mut tx, org_id, "MAIN").await?;
        let orders: [SeedOrder; 2] = [
            ("0001", "NEW", &[("001", 10), ("002", 10)]),
            ("0002", "CONFIRMED", &[("003", 5)]),
        ];
        for (num, status, items) in orders {
            let order_id: Uuid = sqlx::query_scalar(
                "INSERT INTO orders (organization_id, order_number, warehouse_id, status, created_by)
                 VALUES ($1, $2, $3, $4, $5) RETURNING id",
            )
            .bind(org_id)
            .bind(format!("{}-{num}", org.sku_prefix))
            .bind(main_wh)
            .bind(status)
            .bind(admin_id)
            .fetch_one(&mut *tx)
            .await?;
            for (sku, qty) in items {
                sqlx::query(
                    "INSERT INTO order_items (organization_id, order_id, product_id, quantity, unit_price_cents)
                     SELECT $1, $2, p.id, $3, p.unit_price_cents FROM products p
                     WHERE p.organization_id = $1 AND p.sku = $4",
                )
                .bind(org_id)
                .bind(order_id)
                .bind(*qty)
                .bind(format!("{}-{sku}", org.sku_prefix))
                .execute(&mut *tx)
                .await?;
            }
        }
    }

    tx.commit().await?;
    Ok(())
}

async fn warehouse_id(
    tx: &mut Transaction<'_, Postgres>,
    org: Uuid,
    code: &str,
) -> sqlx::Result<Uuid> {
    sqlx::query_scalar("SELECT id FROM warehouses WHERE organization_id = $1 AND code = $2")
        .bind(org)
        .bind(code)
        .fetch_one(&mut **tx)
        .await
}

async fn product_id(
    tx: &mut Transaction<'_, Postgres>,
    org: Uuid,
    sku: &str,
) -> sqlx::Result<Uuid> {
    sqlx::query_scalar("SELECT id FROM products WHERE organization_id = $1 AND sku = $2")
        .bind(org)
        .bind(sku)
        .fetch_one(&mut **tx)
        .await
}

async fn receive(
    tx: &mut Transaction<'_, Postgres>,
    org: Uuid,
    warehouse: Uuid,
    product: Uuid,
    qty: i32,
    user: Uuid,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO inventory_balances (organization_id, warehouse_id, product_id, quantity)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (warehouse_id, product_id)
         DO UPDATE SET quantity = inventory_balances.quantity + EXCLUDED.quantity, updated_at = now()",
    )
    .bind(org)
    .bind(warehouse)
    .bind(product)
    .bind(qty)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "INSERT INTO stock_movements (organization_id, warehouse_id, product_id, movement_type, quantity, note, created_by)
         VALUES ($1, $2, $3, 'RECEIPT', $4, 'Opening balance (seed)', $5)",
    )
    .bind(org)
    .bind(warehouse)
    .bind(product)
    .bind(qty)
    .bind(user)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn print_summary(pool: &PgPool) -> anyhow::Result<()> {
    let rows: Vec<(String, i64, i64, i64, i64, i64)> = sqlx::query_as(
        "SELECT o.name,
                (SELECT COUNT(*) FROM users u WHERE u.organization_id = o.id),
                (SELECT COUNT(*) FROM products p WHERE p.organization_id = o.id),
                (SELECT COUNT(*) FROM warehouses w WHERE w.organization_id = o.id),
                (SELECT COUNT(*) FROM inventory_balances b WHERE b.organization_id = o.id),
                (SELECT COUNT(*) FROM orders r WHERE r.organization_id = o.id)
         FROM organizations o ORDER BY o.name",
    )
    .fetch_all(pool)
    .await?;
    println!("organization | users | products | warehouses | balances | orders");
    for (name, u, p, w, b, o) in rows {
        println!("{name} | {u} | {p} | {w} | {b} | {o}");
    }
    Ok(())
}
