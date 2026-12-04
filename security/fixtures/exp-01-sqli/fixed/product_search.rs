// EXP-01 remediation (FIXED). Isolated fixture: NOT compiled into the IFMS backend.
//
// The SQL text is a constant; the organization id and the search pattern are passed as
// bind parameters ($1, $2), so user input can never change the structure of the query.
// LIKE wildcards in the user input are escaped so they are matched literally.
// The same approach is used in the real application (backend/src/products/mod.rs).

use sqlx::PgPool;
use uuid::Uuid;

pub async fn search_products(
    pool: &PgPool,
    organization_id: Uuid,
    term: &str,
) -> sqlx::Result<Vec<(Uuid, String, String)>> {
    let escaped = term.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_");
    let pattern = format!("%{escaped}%"); // bind VALUE, not SQL text
    sqlx::query_as::<_, (Uuid, String, String)>(
        "SELECT id, sku, name FROM products \
         WHERE organization_id = $1 AND name ILIKE $2 ORDER BY sku",
    )
    .bind(organization_id)
    .bind(&pattern)
    .fetch_all(pool)
    .await
}
