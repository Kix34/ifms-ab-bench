//! Users: credential lookup for login, loading of the CURRENT principal (role +
//! organization + session state) from PostgreSQL, and account management queries.
//! Every management query is scoped by `organization_id` (tenant isolation).

pub mod service;

use crate::security::{Principal, Role};
use chrono::{DateTime, Utc};
use sqlx::{PgExecutor, PgPool};
use uuid::Uuid;

pub use service::UserApi;

pub struct UserCredentials {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub password_hash: String,
    pub is_active: bool,
    /// Expiry of an administrator-issued initial password (`None` for user-set passwords).
    pub password_expires_at: Option<DateTime<Utc>>,
    /// A correct password must be followed by an e-mailed one-time code.
    pub mfa_enabled: bool,
}

impl UserCredentials {
    pub fn initial_password_expired(&self, now: DateTime<Utc>) -> bool {
        self.password_expires_at.is_some_and(|t| t <= now)
    }
}

type CredentialsRow = (Uuid, Uuid, String, bool, Option<DateTime<Utc>>, bool);

pub async fn find_credentials(pool: &PgPool, email: &str) -> sqlx::Result<Option<UserCredentials>> {
    let row: Option<CredentialsRow> = sqlx::query_as(
        "SELECT id, organization_id, password_hash, is_active, password_expires_at, mfa_enabled
         FROM users WHERE email = $1",
    )
    .bind(email)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(
        |(id, organization_id, password_hash, is_active, password_expires_at, mfa_enabled)| {
            UserCredentials {
                id,
                organization_id,
                password_hash,
                is_active,
                password_expires_at,
                mfa_enabled,
            }
        },
    ))
}

type PrincipalRow = (
    Uuid,
    String,
    String,
    Uuid,
    String,
    String,
    bool,
    Option<DateTime<Utc>>,
    bool,
);

/// Loads an ACTIVE user's current role, organization and session state. `None` if the user
/// does not exist, is inactive (disabled accounts lose access immediately) or has an
/// unknown role.
pub async fn load_principal(pool: &PgPool, user_id: Uuid) -> sqlx::Result<Option<Principal>> {
    let row: Option<PrincipalRow> = sqlx::query_as(
        "SELECT u.id, u.email, u.display_name, o.id, o.name, r.code,
                u.must_change_password, u.sessions_valid_after, u.mfa_enabled
         FROM users u
         JOIN organizations o ON o.id = u.organization_id
         JOIN roles r ON r.id = u.role_id
         WHERE u.id = $1 AND u.is_active",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.and_then(
        |(
            user_id,
            email,
            display_name,
            organization_id,
            organization_name,
            role,
            must_change_password,
            sessions_valid_after,
            mfa_enabled,
        )| {
            Some(Principal {
                user_id,
                email,
                display_name,
                organization_id,
                organization_name,
                role: Role::from_code(&role)?,
                must_change_password,
                sessions_valid_after: sessions_valid_after.map(|t| t.timestamp()),
                mfa_enabled,
            })
        },
    ))
}

#[derive(Debug, sqlx::FromRow)]
pub struct UserRow {
    pub id: Uuid,
    pub email: String,
    pub display_name: String,
    pub role: String,
    pub is_active: bool,
    pub must_change_password: bool,
    pub created_at: DateTime<Utc>,
    pub mfa_enabled: bool,
}

pub async fn list(pool: &PgPool, organization_id: Uuid) -> sqlx::Result<Vec<UserRow>> {
    sqlx::query_as::<_, UserRow>(
        "SELECT u.id, u.email, u.display_name, r.code AS role, u.is_active,
                u.must_change_password, u.created_at, u.mfa_enabled
         FROM users u JOIN roles r ON r.id = u.role_id
         WHERE u.organization_id = $1
         ORDER BY u.email",
    )
    .bind(organization_id)
    .fetch_all(pool)
    .await
}

/// Inserts an account with an initial password that must be changed at first login.
/// Returns `None` when the e-mail is already taken.
pub async fn create(
    exec: impl PgExecutor<'_>,
    organization_id: Uuid,
    email: &str,
    display_name: &str,
    role: Role,
    password_hash: &str,
    initial_password_expires_at: DateTime<Utc>,
) -> sqlx::Result<Option<UserRow>> {
    sqlx::query_as::<_, UserRow>(
        "INSERT INTO users (organization_id, role_id, email, password_hash, display_name,
                            must_change_password, password_expires_at)
         SELECT $1, r.id, $2, $3, $4, true, $5 FROM roles r WHERE r.code = $6
         ON CONFLICT (email) DO NOTHING
         RETURNING id, email, display_name, $6::text AS role, is_active,
                   must_change_password, created_at, mfa_enabled",
    )
    .bind(organization_id)
    .bind(email)
    .bind(password_hash)
    .bind(display_name)
    .bind(initial_password_expires_at)
    .bind(role.code())
    .fetch_optional(exec)
    .await
}

/// Enables/disables an account of the same organization. Returns `false` if not found.
pub async fn set_active(
    exec: impl PgExecutor<'_>,
    organization_id: Uuid,
    user_id: Uuid,
    active: bool,
) -> sqlx::Result<bool> {
    let res = sqlx::query(
        "UPDATE users SET is_active = $3, updated_at = now()
         WHERE id = $2 AND organization_id = $1",
    )
    .bind(organization_id)
    .bind(user_id)
    .bind(active)
    .execute(exec)
    .await?;
    Ok(res.rows_affected() == 1)
}

/// Argon2id hashes of the current password and of the one it replaced (if any).
pub struct PasswordHashes {
    pub current: String,
    pub previous: Option<String>,
}

pub async fn password_hashes(pool: &PgPool, user_id: Uuid) -> sqlx::Result<Option<PasswordHashes>> {
    let row: Option<(String, Option<String>)> = sqlx::query_as(
        "SELECT password_hash, previous_password_hash FROM users WHERE id = $1 AND is_active",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|(current, previous)| PasswordHashes { current, previous }))
}

/// Stores a new user-chosen password (the replaced hash becomes `previous_password_hash`),
/// clears the initial-password state and invalidates every session issued before now
/// (`sessions_valid_after`).
pub async fn update_password(
    exec: impl PgExecutor<'_>,
    user_id: Uuid,
    password_hash: &str,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE users SET previous_password_hash = password_hash,
                password_hash = $2, must_change_password = false,
                password_expires_at = NULL, password_changed_at = now(),
                sessions_valid_after = now(), updated_at = now()
         WHERE id = $1",
    )
    .bind(user_id)
    .bind(password_hash)
    .execute(exec)
    .await?;
    Ok(())
}

/// Switches the e-mail second factor of an account on or off.
pub async fn set_mfa(exec: impl PgExecutor<'_>, user_id: Uuid, enabled: bool) -> sqlx::Result<()> {
    sqlx::query("UPDATE users SET mfa_enabled = $2, updated_at = now() WHERE id = $1")
        .bind(user_id)
        .bind(enabled)
        .execute(exec)
        .await?;
    Ok(())
}

/// Self-registration: a new organization with its first administrator (user-chosen password,
/// e-mail proven by the confirmation code). `Ok(None)` when the organization name or the
/// e-mail is already taken (the caller rolls back).
pub async fn register_organization(
    tx: &mut sqlx::PgConnection,
    organization_name: &str,
    email: &str,
    display_name: &str,
    password_hash: &str,
) -> sqlx::Result<Option<(Uuid, Uuid)>> {
    let org: Option<Uuid> = sqlx::query_scalar(
        "INSERT INTO organizations (name) VALUES ($1) ON CONFLICT (name) DO NOTHING RETURNING id",
    )
    .bind(organization_name)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(org) = org else { return Ok(None) };
    let user: Option<Uuid> = sqlx::query_scalar(
        "INSERT INTO users (organization_id, role_id, email, password_hash, display_name,
                            password_changed_at)
         SELECT $1, r.id, $2, $3, $4, now() FROM roles r WHERE r.code = 'ADMIN'
         ON CONFLICT (email) DO NOTHING RETURNING id",
    )
    .bind(org)
    .bind(email)
    .bind(password_hash)
    .bind(display_name)
    .fetch_optional(&mut *tx)
    .await?;
    Ok(user.map(|u| (org, u)))
}

/// Case-insensitive check whether an organization name is taken.
pub async fn organization_name_taken(pool: &PgPool, name: &str) -> sqlx::Result<bool> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM organizations WHERE lower(name) = lower($1))")
        .bind(name)
        .fetch_one(pool)
        .await
}

/// Whether an account with this (normalised) e-mail exists.
pub async fn email_taken(pool: &PgPool, email: &str) -> sqlx::Result<bool> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM users WHERE email = $1)")
        .bind(email)
        .fetch_one(pool)
        .await
}
