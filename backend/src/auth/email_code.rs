//! E-mail one-time codes that confirm a self-registration (proof of the mailbox). E-mail is
//! NOT used as a login factor (ASVS V6.3.6; NIST SP 800-63B-4): the second factor is TOTP,
//! see [`crate::auth::totp`]. The code follows the same rules as an authentication code
//! (ASVS V6.5.1–V6.5.5, V6.6.2, V6.6.3).
//!
//! * 6 decimal digits from the OS CSPRNG (rejection sampling, uniform);
//! * only an Argon2id hash with a random salt is stored (V6.5.2: < 112 bits of entropy);
//! * valid for [`CODE_TTL`], consumed on first successful use;
//! * [`MAX_ATTEMPTS`] wrong guesses kill the code; at most [`MAX_CODES_PER_WINDOW`] codes per
//!   e-mail and purpose in [`CODE_WINDOW`] (so at most 15 guesses per 15 minutes,
//!   probability of guessing ~1.5e-5);
//! * a new code for the same e-mail and purpose invalidates the previous one.

use crate::security::password;
use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

pub const CODE_TTL: chrono::Duration = chrono::Duration::minutes(10);
pub const MAX_ATTEMPTS: i32 = 5;
pub const MAX_CODES_PER_WINDOW: i64 = 3;
pub const CODE_WINDOW: chrono::Duration = chrono::Duration::minutes(15);
pub const CODE_LEN: usize = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    Register,
}

impl Purpose {
    pub fn as_str(self) -> &'static str {
        match self {
            Purpose::Register => "register",
        }
    }
}

/// Uniform 6-digit code from the OS CSPRNG.
pub fn generate_code() -> anyhow::Result<String> {
    const RANGE: u32 = 1_000_000;
    let limit = u32::MAX - (u32::MAX % RANGE); // reject the biased tail
    loop {
        let mut buf = [0u8; 4];
        getrandom::fill(&mut buf).map_err(|e| anyhow::anyhow!("CSPRNG unavailable: {e}"))?;
        let n = u32::from_le_bytes(buf);
        if n < limit {
            return Ok(format!("{:06}", n % RANGE));
        }
    }
}

fn well_formed(code: &str) -> bool {
    code.len() == CODE_LEN && code.bytes().all(|b| b.is_ascii_digit())
}

/// `a***@example.com`: lets the user recognise the mailbox without disclosing it in full.
pub fn mask_email(email: &str) -> String {
    match email.split_once('@') {
        Some((local, domain)) => {
            let first: String = local.chars().take(1).collect();
            format!("{first}***@{domain}")
        }
        None => "***".to_string(),
    }
}

/// True if [`MAX_CODES_PER_WINDOW`] codes were already issued for this e-mail and purpose.
pub async fn rate_limited(pool: &PgPool, email: &str, purpose: Purpose) -> sqlx::Result<bool> {
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM email_codes
         WHERE email = $1 AND purpose = $2 AND created_at > now() - $3::interval",
    )
    .bind(email)
    .bind(purpose.as_str())
    .bind(format!("{} seconds", CODE_WINDOW.num_seconds()))
    .fetch_one(pool)
    .await?;
    Ok(n >= MAX_CODES_PER_WINDOW)
}

pub struct Issued {
    pub id: Uuid,
    pub code: String,
    pub expires_at: DateTime<Utc>,
}

/// Stores a new code (invalidating earlier unused ones for the same e-mail and purpose) and
/// returns it in clear text exactly once, for the e-mail.
pub async fn issue(
    pool: &PgPool,
    purpose: Purpose,
    user_id: Option<Uuid>,
    email: &str,
    payload: Option<Value>,
) -> anyhow::Result<Issued> {
    let id = Uuid::new_v4();
    let code = generate_code()?;
    let expires_at = Utc::now() + CODE_TTL;
    let to_hash = code.clone();
    let code_hash =
        tokio::task::spawn_blocking(move || password::hash_password(&to_hash)).await??;
    let mut tx = pool.begin().await?;
    // Earlier unused codes die; rows are kept for the rate limit window, then removed.
    sqlx::query(
        "UPDATE email_codes SET consumed_at = now(), payload = NULL
         WHERE email = $1 AND purpose = $2 AND consumed_at IS NULL",
    )
    .bind(email)
    .bind(purpose.as_str())
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM email_codes WHERE created_at < now() - interval '1 day'")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO email_codes (id, purpose, user_id, email, code_hash, payload, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(id)
    .bind(purpose.as_str())
    .bind(user_id)
    .bind(email)
    .bind(code_hash)
    .bind(payload)
    .bind(expires_at)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Issued {
        id,
        code,
        expires_at,
    })
}

#[derive(Debug)]
pub enum Verified {
    Ok {
        user_id: Option<Uuid>,
        email: String,
        payload: Option<Value>,
    },
    /// Unknown, expired, consumed or wrong code. `user_id` is set when the code row exists
    /// (for the audit log); `exhausted` when this guess used up the last attempt.
    Invalid {
        user_id: Option<Uuid>,
        exhausted: bool,
    },
}

type CodeRow = (Option<Uuid>, String, String, Option<Value>, i32);

/// Checks a code atomically (row lock): a code can succeed only once, and every wrong
/// guess is counted even under concurrent requests. `owner`: for codes of a signed-in user,
/// the request must come from that user (a foreign caller neither consumes nor counts it).
pub async fn verify(
    pool: &PgPool,
    id: Uuid,
    purpose: Purpose,
    owner: Option<Uuid>,
    code: &str,
) -> sqlx::Result<Verified> {
    let mut tx = pool.begin().await?;
    let row: Option<CodeRow> = sqlx::query_as(
        "SELECT user_id, email, code_hash, payload, attempts FROM email_codes
         WHERE id = $1 AND purpose = $2 AND consumed_at IS NULL AND expires_at > now()
           AND ($3::uuid IS NULL OR user_id = $3)
         FOR UPDATE",
    )
    .bind(id)
    .bind(purpose.as_str())
    .bind(owner)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((user_id, email, stored, payload, attempts)) = row else {
        return Ok(Verified::Invalid {
            user_id: None,
            exhausted: false,
        });
    };
    let matches = well_formed(code) && {
        let candidate = code.to_string();
        tokio::task::spawn_blocking(move || password::verify_password(&candidate, &stored))
            .await
            .unwrap_or(false)
    };
    if matches {
        sqlx::query("UPDATE email_codes SET consumed_at = now(), payload = NULL WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        return Ok(Verified::Ok {
            user_id,
            email,
            payload,
        });
    }
    let exhausted = attempts + 1 >= MAX_ATTEMPTS;
    sqlx::query(
        "UPDATE email_codes SET attempts = attempts + 1,
                consumed_at = CASE WHEN $2 THEN now() END,
                payload = CASE WHEN $2 THEN NULL ELSE payload END
         WHERE id = $1",
    )
    .bind(id)
    .bind(exhausted)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Verified::Invalid { user_id, exhausted })
}

/// Message body for a code e-mail.
pub fn code_mail(code: &str, what: &str) -> String {
    format!(
        "Your IFMS verification code: {code}\n\n\
         Use it to {what}. The code is valid for {} minutes and can be used once.\n\
         If you did not request it, ignore this message and consider changing your password.\n",
        CODE_TTL.num_minutes()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_six_digits() {
        for _ in 0..200 {
            let c = generate_code().unwrap();
            assert!(well_formed(&c), "{c}");
        }
    }

    #[test]
    fn masks_email() {
        assert_eq!(mask_email("alice@example.com"), "a***@example.com");
        assert_eq!(mask_email("broken"), "***");
    }

    #[test]
    fn rejects_malformed_codes() {
        assert!(!well_formed("12345"));
        assert!(!well_formed("1234567"));
        assert!(!well_formed("12a456"));
        assert!(!well_formed("١٢٣٤٥٦")); // non-ASCII digits
    }
}
