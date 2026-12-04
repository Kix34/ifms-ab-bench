// EXP-01 controlled defect (VULNERABLE). Isolated fixture: NOT compiled into the IFMS backend.
//
// Threat: SQL Injection (CWE-89, OWASP Top 10:2025 A05 Injection).
// The search term is interpolated into SQL text with format!(). Input such as
//     ' OR '1'='1
// changes the WHERE clause and returns products of ALL organizations (tenant bypass);
// stacked/UNION payloads could read other tables (e.g. users.password_hash).
// Expected detection: Semgrep rule `ifms-rust-sqlx-query-built-with-format`.

use sqlx::PgPool;
use uuid::Uuid;

pub async fn search_products(
    pool: &PgPool,
    organization_id: Uuid,
    term: &str,
) -> sqlx::Result<Vec<(Uuid, String, String)>> {
    let sql = format!(
        "SELECT id, sku, name FROM products \
         WHERE organization_id = '{organization_id}' AND name ILIKE '%{term}%' ORDER BY sku"
    );
    sqlx::query_as::<_, (Uuid, String, String)>(&sql)
        .fetch_all(pool)
        .await
}
