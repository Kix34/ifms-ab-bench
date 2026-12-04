//! Database side of the TOTP second factor: login challenges, verification of a TOTP or
//! recovery code, enrolment and removal. Crypto primitives are in [`crate::auth::totp`].

use crate::auth::totp::{self, SecretBox};
use crate::security::password;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

/// Lifetime of the second login step.
pub const CHALLENGE_TTL: chrono::Duration = chrono::Duration::minutes(5);
/// Wrong codes per login challenge.
pub const MAX_ATTEMPTS: i32 = 5;
/// Wrong codes per user across all challenges in [`FAILURE_WINDOW`] (brute force over many
/// logins with a stolen password): beyond this, new challenges and checks are refused.
pub const MAX_FAILURES_PER_WINDOW: i64 = 10;
pub const FAILURE_WINDOW: chrono::Duration = chrono::Duration::minutes(15);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Totp,
    Recovery,
}

impl Method {
    pub fn as_str(self) -> &'static str {
        match self {
            Method::Totp => "totp",
            Method::Recovery => "recovery_code",
        }
    }
}

/// True when the user exceeded [`MAX_FAILURES_PER_WINDOW`] wrong codes.
pub async fn too_many_failures(pool: &PgPool, user_id: Uuid) -> sqlx::Result<bool> {
    let n: i64 = sqlx::query_scalar(
        "SELECT COALESCE(sum(attempts), 0)::bigint FROM login_challenges
         WHERE user_id = $1 AND created_at > now() - $2::interval",
    )
    .bind(user_id)
    .bind(format!("{} seconds", FAILURE_WINDOW.num_seconds()))
    .fetch_one(pool)
    .await?;
    Ok(n >= MAX_FAILURES_PER_WINDOW)
}

/// Opens the second step of a login after a correct password.
pub async fn create_challenge(pool: &PgPool, user_id: Uuid) -> sqlx::Result<Uuid> {
    let id = Uuid::new_v4();
    sqlx::query("DELETE FROM login_challenges WHERE created_at < now() - interval '1 day'")
        .execute(pool)
        .await?;
    sqlx::query(
        "INSERT INTO login_challenges (id, user_id, expires_at) VALUES ($1, $2, now() + $3::interval)",
    )
    .bind(id)
    .bind(user_id)
    .bind(format!("{} seconds", CHALLENGE_TTL.num_seconds()))
    .execute(pool)
    .await?;
    Ok(id)
}

/// Checks `code` as a TOTP code (6 digits) or as an unused recovery code of the user,
/// inside `tx` with the user row locked. On success the TOTP step is recorded (no reuse) or
/// the recovery code is marked used.
async fn check_code(
    tx: &mut PgConnection,
    secrets: &SecretBox,
    user_id: Uuid,
    code: &str,
) -> anyhow::Result<Option<Method>> {
    let row: Option<(Option<Vec<u8>>, Option<i64>)> = sqlx::query_as(
        "SELECT totp_secret, totp_last_step FROM users
         WHERE id = $1 AND is_active AND mfa_enabled FOR UPDATE",
    )
    .bind(user_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((Some(sealed), last_step)) = row else {
        return Ok(None);
    };
    let code = code.trim();
    if code.len() == totp::DIGITS {
        // A secret that does not decrypt (wrong key, row copied to another account) fails
        // like a wrong code instead of an internal error.
        let Ok(secret) = secrets.open(user_id, &sealed) else {
            tracing::error!(%user_id, "TOTP secret cannot be decrypted");
            return Ok(None);
        };
        // Production: ±1 step and no reuse. The lab may widen the window or allow reuse.
        let (skew, refuse_reuse) = secrets.check_policy();
        let last_step = if refuse_reuse { last_step } else { None };
        if let Some(step) = totp::verify_with_skew(&secret, code, totp::now_step(), last_step, skew)
        {
            sqlx::query("UPDATE users SET totp_last_step = $2 WHERE id = $1")
                .bind(user_id)
                .bind(step)
                .execute(&mut *tx)
                .await?;
            return Ok(Some(Method::Totp));
        }
        return Ok(None);
    }
    let Some(candidate) = totp::normalize_recovery_code(code) else {
        return Ok(None);
    };
    let unused: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT id, code_hash FROM recovery_codes WHERE user_id = $1 AND used_at IS NULL",
    )
    .bind(user_id)
    .fetch_all(&mut *tx)
    .await?;
    let matched = tokio::task::spawn_blocking(move || {
        unused
            .into_iter()
            .find(|(_, h)| password::verify_password(&candidate, h))
            .map(|(id, _)| id)
    })
    .await?;
    if let Some(id) = matched {
        sqlx::query("UPDATE recovery_codes SET used_at = now() WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        return Ok(Some(Method::Recovery));
    }
    Ok(None)
}

#[derive(Debug)]
pub enum LoginStep {
    Ok {
        user_id: Uuid,
        method: Method,
    },
    /// `user_id` when the challenge exists (audit); `exhausted` when this was the last attempt.
    Invalid {
        user_id: Option<Uuid>,
        exhausted: bool,
    },
}

/// Second login step. The challenge row is locked, so a challenge succeeds at most once and
/// every wrong attempt is counted.
pub async fn verify_login(
    pool: &PgPool,
    secrets: &SecretBox,
    challenge_id: Uuid,
    code: &str,
) -> anyhow::Result<LoginStep> {
    let mut tx = pool.begin().await?;
    let row: Option<(Uuid, i32)> = sqlx::query_as(
        "SELECT user_id, attempts FROM login_challenges
         WHERE id = $1 AND consumed_at IS NULL AND expires_at > now() FOR UPDATE",
    )
    .bind(challenge_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((user_id, attempts)) = row else {
        return Ok(LoginStep::Invalid {
            user_id: None,
            exhausted: false,
        });
    };
    if let Some(method) = check_code(&mut tx, secrets, user_id, code).await? {
        sqlx::query("UPDATE login_challenges SET consumed_at = now() WHERE id = $1")
            .bind(challenge_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        return Ok(LoginStep::Ok { user_id, method });
    }
    let exhausted = attempts + 1 >= MAX_ATTEMPTS;
    sqlx::query(
        "UPDATE login_challenges SET attempts = attempts + 1,
                consumed_at = CASE WHEN $2 THEN now() END
         WHERE id = $1",
    )
    .bind(challenge_id)
    .bind(exhausted)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(LoginStep::Invalid {
        user_id: Some(user_id),
        exhausted,
    })
}

/// Verifies a code for a signed-in user (used to switch TOTP off).
pub async fn verify_for_user(
    pool: &PgPool,
    secrets: &SecretBox,
    user_id: Uuid,
    code: &str,
) -> anyhow::Result<Option<Method>> {
    let mut tx = pool.begin().await?;
    let m = check_code(&mut tx, secrets, user_id, code).await?;
    tx.commit().await?;
    Ok(m)
}

/// Starts enrolment: a new secret is kept sealed in `totp_pending` (an active factor is not
/// touched). Returns the secret for the QR code.
pub async fn start_enrollment(
    pool: &PgPool,
    secrets: &SecretBox,
    user_id: Uuid,
) -> anyhow::Result<[u8; totp::SECRET_LEN]> {
    let secret = totp::generate_secret()?;
    sqlx::query("UPDATE users SET totp_pending = $2, updated_at = now() WHERE id = $1")
        .bind(user_id)
        .bind(secrets.seal(user_id, &secret)?)
        .execute(pool)
        .await?;
    Ok(secret)
}

/// Completes enrolment if `code` is valid for the pending secret: activates TOTP and replaces
/// the recovery codes. Returns the recovery codes in clear text (shown once) or `None`.
pub async fn confirm_enrollment(
    pool: &PgPool,
    secrets: &SecretBox,
    user_id: Uuid,
    code: &str,
) -> anyhow::Result<Option<Vec<String>>> {
    let mut codes = Vec::with_capacity(totp::RECOVERY_CODES);
    for _ in 0..totp::RECOVERY_CODES {
        codes.push(totp::generate_recovery_code()?);
    }
    let for_hash = codes.clone();
    let hashes = tokio::task::spawn_blocking(move || {
        for_hash
            .iter()
            .map(|c| password::hash_password(c))
            .collect::<anyhow::Result<Vec<_>>>()
    })
    .await??;

    let mut tx = pool.begin().await?;
    let pending: Option<Option<Vec<u8>>> =
        sqlx::query_scalar("SELECT totp_pending FROM users WHERE id = $1 AND is_active FOR UPDATE")
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some(Some(sealed)) = pending else {
        return Ok(None);
    };
    let secret = secrets.open(user_id, &sealed)?;
    let Some(step) = totp::verify(&secret, code.trim(), totp::now_step(), None) else {
        return Ok(None);
    };
    sqlx::query(
        "UPDATE users SET totp_secret = totp_pending, totp_pending = NULL, totp_last_step = $2,
                mfa_enabled = true, updated_at = now()
         WHERE id = $1",
    )
    .bind(user_id)
    .bind(step)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM recovery_codes WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    for h in &hashes {
        sqlx::query("INSERT INTO recovery_codes (user_id, code_hash) VALUES ($1, $2)")
            .bind(user_id)
            .bind(h)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(Some(codes))
}

/// Removes the second factor (secret, pending secret, recovery codes). `organization_id`
/// scopes an administrator reset to the own tenant. Returns `false` if no such user.
pub async fn remove(
    exec: &mut PgConnection,
    organization_id: Uuid,
    user_id: Uuid,
) -> sqlx::Result<bool> {
    let res = sqlx::query(
        "UPDATE users SET mfa_enabled = false, totp_secret = NULL, totp_pending = NULL,
                totp_last_step = NULL, updated_at = now()
         WHERE id = $1 AND organization_id = $2",
    )
    .bind(user_id)
    .bind(organization_id)
    .execute(&mut *exec)
    .await?;
    sqlx::query("DELETE FROM recovery_codes WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *exec)
        .await?;
    Ok(res.rows_affected() == 1)
}

/// Unused recovery codes left (shown after a recovery-code login).
pub async fn recovery_codes_left(pool: &PgPool, user_id: Uuid) -> sqlx::Result<i64> {
    sqlx::query_scalar("SELECT count(*) FROM recovery_codes WHERE user_id = $1 AND used_at IS NULL")
        .bind(user_id)
        .fetch_one(pool)
        .await
}
