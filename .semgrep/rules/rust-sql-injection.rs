// Semgrep rule test file (run: semgrep --test .semgrep/rules).
// `ruleid:` marks lines that MUST match, `ok:` marks lines that must NOT match.

async fn direct(pool: &sqlx::PgPool, name: &str) {
    // ruleid: ifms-rust-sqlx-query-built-with-format
    let _ = sqlx::query(&format!("SELECT * FROM products WHERE name = '{name}'")).fetch_all(pool).await;

    // ruleid: ifms-rust-sqlx-query-built-with-format
    let _ = sqlx::query_as::<_, (i64,)>(&format!("SELECT count(*) FROM products WHERE sku = '{}'", name)).fetch_one(pool).await;

    // ruleid: ifms-rust-sqlx-query-built-with-format
    let _ = sqlx::query_scalar(&format!("SELECT id FROM users WHERE email = '{name}'")).fetch_one(pool).await;
}

async fn via_variable(pool: &sqlx::PgPool, term: &str) {
    let sql = format!("SELECT id FROM products WHERE name LIKE '%{term}%'");
    // ruleid: ifms-rust-sqlx-query-built-with-format
    let _ = sqlx::query(&sql).fetch_all(pool).await;
}

async fn via_assert_sql_safe(pool: &sqlx::PgPool, term: &str) {
    // ruleid: ifms-rust-sqlx-query-built-with-format
    let _ = sqlx::query_as::<_, (i64,)>(sqlx::AssertSqlSafe(format!("SELECT {term}"))).fetch_all(pool).await;

    let sql = format!("SELECT id FROM products WHERE name LIKE '%{term}%'");
    // ruleid: ifms-rust-sqlx-query-built-with-format
    let _ = sqlx::query(sqlx::AssertSqlSafe(sql)).fetch_all(pool).await;
}

async fn assert_sql_safe_on_literal(pool: &sqlx::PgPool, name: &str) {
    // ok: ifms-rust-sqlx-query-built-with-format
    let _ = sqlx::query(sqlx::AssertSqlSafe("SELECT * FROM products WHERE name = $1")).bind(name).fetch_all(pool).await;
}

async fn safe(pool: &sqlx::PgPool, name: &str) {
    // ok: ifms-rust-sqlx-query-built-with-format
    let _ = sqlx::query("SELECT * FROM products WHERE name = $1").bind(name).fetch_all(pool).await;

    // ok: ifms-rust-sqlx-query-built-with-format
    let _ = sqlx::query_as::<_, (i64,)>(concat!("SELECT count(*) ", "FROM products WHERE sku = $1")).bind(name).fetch_one(pool).await;

    // A formatted *bind value* (not SQL text) is safe.
    let pattern = format!("%{name}%");
    // ok: ifms-rust-sqlx-query-built-with-format
    let _ = sqlx::query("SELECT id FROM products WHERE name ILIKE $1").bind(&pattern).fetch_all(pool).await;
}
