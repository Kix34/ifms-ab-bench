//! Access-token revocation by `jti`, stored in PostgreSQL until the token expires.

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use std::time::Duration;
use uuid::Uuid;

pub async fn revoke(pool: &PgPool, jti: Uuid, expires_at_unix: u64) -> sqlx::Result<()> {
    let expires_at =
        DateTime::<Utc>::from_timestamp(expires_at_unix as i64, 0).unwrap_or_else(Utc::now);
    sqlx::query(
        "INSERT INTO revoked_tokens (jti, expires_at) VALUES ($1, $2) ON CONFLICT (jti) DO NOTHING",
    )
    .bind(jti)
    .bind(expires_at)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn is_revoked(pool: &PgPool, jti: Uuid) -> sqlx::Result<bool> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM revoked_tokens WHERE jti = $1)")
        .bind(jti)
        .fetch_one(pool)
        .await
}

/// Deletes revocation records whose tokens have already expired (they are rejected by `exp`).
pub async fn cleanup_expired(pool: &PgPool) -> sqlx::Result<u64> {
    let r = sqlx::query("DELETE FROM revoked_tokens WHERE expires_at < now()")
        .execute(pool)
        .await?;
    Ok(r.rows_affected())
}

/// Periodic cleanup task.
pub fn spawn_cleanup_task(pool: PgPool, every: Duration) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(every);
        loop {
            tick.tick().await;
            match cleanup_expired(&pool).await {
                Ok(0) => {}
                Ok(n) => tracing::info!(removed = n, "expired token revocations cleaned up"),
                Err(e) => tracing::warn!(error = %e, "revocation cleanup failed"),
            }
        }
    })
}
