//! Brute-force protection: after `max_failures` failed attempts for the same e-mail FROM THE
//! SAME CLIENT IP within `failure_window`, further attempts for that pair are refused for
//! `lock_duration` (even with the correct password).
//!
//! - Keyed by normalized e-mail, so unknown accounts are throttled identically and the
//!   lockout does not reveal account existence.
//! - Keyed also by client IP, so failures from an attacker's address do not lock the
//!   legitimate user out from their own address (prevents malicious account lockout,
//!   ASVS 5.0.0 V6.1.1). Request-rate limiting per IP across accounts (credential stuffing)
//!   is done by nginx `limit_req` in front of the backend.
//!
//! The client IP comes from the `x-real-ip` header that nginx sets from `$remote_addr`
//! (overwriting any client-supplied value). The backend port is not published outside the
//! container network, so only nginx can set it. Without the header (tests, direct calls)
//! the TCP peer address is used.

use sqlx::PgPool;
use std::net::IpAddr;
use std::time::Duration;
use tonic::Request;

#[derive(Debug, Clone, Copy)]
pub struct LoginPolicy {
    pub max_failures: i32,
    pub lock_duration: Duration,
    /// Failures older than this no longer count towards the limit.
    pub failure_window: Duration,
    /// VULNERABLE lab switch "lockout" (feature "vuln-lab"): key by e-mail only, so failures
    /// from any address lock the account everywhere (malicious account lockout).
    #[cfg(feature = "vuln-lab")]
    pub lab_email_only: bool,
}

impl Default for LoginPolicy {
    fn default() -> Self {
        Self {
            max_failures: 5,
            lock_duration: Duration::from_secs(5 * 60),
            failure_window: Duration::from_secs(15 * 60),
            #[cfg(feature = "vuln-lab")]
            lab_email_only: false,
        }
    }
}

impl LoginPolicy {
    /// Lockout key for an attempt (normalized e-mail + client IP).
    pub fn attempt_key(&self, email: &str, client_ip: String) -> AttemptKey {
        #[cfg(feature = "vuln-lab")]
        if self.lab_email_only {
            tracing::warn!(target: "vuln_lab", "lab flag lockout: lockout keyed by e-mail only");
            return AttemptKey::new(email, "*".to_string());
        }
        AttemptKey::new(email, client_ip)
    }
}

/// Lockout key: normalized e-mail + client IP.
#[derive(Debug, Clone)]
pub struct AttemptKey {
    pub email: String,
    pub client_ip: String,
}

impl AttemptKey {
    pub fn new(email: &str, client_ip: String) -> Self {
        Self {
            email: email.to_string(),
            client_ip,
        }
    }
}

/// Client IP of a request: `x-real-ip` set by nginx, else the TCP peer, else "unknown".
/// Only a syntactically valid IP address is accepted from the header.
pub fn client_ip<T>(req: &Request<T>) -> String {
    req.metadata()
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<IpAddr>().ok())
        .or_else(|| req.remote_addr().map(|a| a.ip()))
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

/// Remaining lock time in whole seconds (rounded up), if the key is locked.
pub async fn locked_for(pool: &PgPool, key: &AttemptKey) -> sqlx::Result<Option<i64>> {
    sqlx::query_scalar(
        "SELECT CEIL(EXTRACT(EPOCH FROM (locked_until - now())))::bigint
         FROM login_attempts
         WHERE email = $1 AND client_ip = $2 AND locked_until > now()",
    )
    .bind(&key.email)
    .bind(&key.client_ip)
    .fetch_optional(pool)
    .await
}

/// Atomically records a failed attempt. Returns `true` if this attempt triggered a lock.
pub async fn register_failure(
    pool: &PgPool,
    key: &AttemptKey,
    policy: &LoginPolicy,
) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "INSERT INTO login_attempts AS a (email, client_ip, failed_count, last_failed_at, locked_until)
         VALUES ($1, $2, 1, now(), CASE WHEN 1 >= $3 THEN now() + make_interval(secs => $4) END)
         ON CONFLICT (email, client_ip) DO UPDATE SET
           failed_count = CASE
               WHEN a.locked_until IS NOT NULL OR a.last_failed_at < now() - make_interval(secs => $5)
               THEN 1 ELSE a.failed_count + 1 END,
           last_failed_at = now(),
           locked_until = CASE
               WHEN (CASE
                       WHEN a.locked_until IS NOT NULL OR a.last_failed_at < now() - make_interval(secs => $5)
                       THEN 1 ELSE a.failed_count + 1 END) >= $3
               THEN now() + make_interval(secs => $4)
               ELSE NULL END
         RETURNING locked_until IS NOT NULL",
    )
    .bind(&key.email)
    .bind(&key.client_ip)
    .bind(policy.max_failures)
    .bind(policy.lock_duration.as_secs_f64())
    .bind(policy.failure_window.as_secs_f64())
    .fetch_one(pool)
    .await
}

/// Successful login clears the failure counter of this key.
pub async fn reset(pool: &PgPool, key: &AttemptKey) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM login_attempts WHERE email = $1 AND client_ip = $2")
        .bind(&key.email)
        .bind(&key.client_ip)
        .execute(pool)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_ip_prefers_valid_header_then_peer() {
        let mut req = Request::new(());
        assert_eq!(client_ip(&req), "unknown");
        req.metadata_mut()
            .insert("x-real-ip", "203.0.113.7".parse().unwrap());
        assert_eq!(client_ip(&req), "203.0.113.7");
        req.metadata_mut()
            .insert("x-real-ip", "not-an-ip; drop table".parse().unwrap());
        assert_eq!(client_ip(&req), "unknown");
    }
}
