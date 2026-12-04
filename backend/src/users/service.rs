//! UserService: account management for administrators (own organization only) and
//! password change for every authenticated user.

use crate::audit::{self, AuditEvent, actions};
use crate::auth::lockout;
use crate::auth::revocation;
use crate::auth::second_factor;
use crate::auth::totp::{self, SecretBox};
use crate::common::{db_error, parse_id, required_text, ts};
use crate::mail::Mailer;
use crate::proto::v1::{
    self as pb, ChangePasswordRequest, ChangePasswordResponse, ConfirmTotpEnrollmentRequest,
    ConfirmTotpEnrollmentResponse, CreateUserRequest, CreateUserResponse, DisableTotpRequest,
    DisableTotpResponse, ListUsersRequest, ListUsersResponse, ResetUserMfaRequest,
    ResetUserMfaResponse, SetUserActiveRequest, SetUserActiveResponse, StartTotpEnrollmentRequest,
    StartTotpEnrollmentResponse,
    user_service_server::{UserService, UserServiceServer},
};
use crate::security::{
    Permission, Role, auth_context, authorize, password, password_policy,
    password_policy::PolicyError,
};
use crate::users::{self, UserRow};
use chrono::{Duration, Utc};
use serde_json::json;
use sqlx::PgPool;
use std::sync::Arc;
use tonic::{Request, Response, Status};

/// Lifetime of an administrator-issued initial password.
pub const INITIAL_PASSWORD_TTL: Duration = Duration::hours(24);
const MAX_EMAIL_LEN: usize = 254;
/// Bounds Argon2 work for the current-password check.
const MAX_PASSWORD_INPUT: usize = 1024;

pub struct UserApi {
    pool: PgPool,
    policy: lockout::LoginPolicy,
    mailer: Option<Arc<dyn Mailer>>,
    totp: Option<SecretBox>,
    // Lab switch ("passwd", feature "vuln-lab"): ChangePassword skips the current-password
    // check. Defaults to false; only the lab build ever sets it.
    #[cfg(feature = "vuln-lab")]
    lab_skip_current_password: bool,
    // Lab switch ("pwreuse"): ChangePassword accepts the current/previous password again.
    #[cfg(feature = "vuln-lab")]
    lab_allow_password_reuse: bool,
}

impl UserApi {
    pub fn new(pool: PgPool, policy: lockout::LoginPolicy) -> Self {
        Self {
            pool,
            policy,
            mailer: None,
            totp: None,
            #[cfg(feature = "vuln-lab")]
            lab_skip_current_password: false,
            #[cfg(feature = "vuln-lab")]
            lab_allow_password_reuse: false,
        }
    }

    /// Lab only: accept a password change without verifying the current password.
    #[cfg(feature = "vuln-lab")]
    pub fn enable_lab_skip_current_password(mut self) -> Self {
        self.lab_skip_current_password = true;
        self
    }

    /// Lab only: accept the current or previous password as the new one.
    #[cfg(feature = "vuln-lab")]
    pub fn enable_lab_allow_password_reuse(mut self) -> Self {
        self.lab_allow_password_reuse = true;
        self
    }

    fn reuse_allowed(&self) -> bool {
        #[cfg(feature = "vuln-lab")]
        return self.lab_allow_password_reuse;
        #[cfg(not(feature = "vuln-lab"))]
        false
    }

    pub fn into_server(self) -> UserServiceServer<Self> {
        UserServiceServer::new(self)
    }

    pub fn with_mailer(mut self, mailer: Option<Arc<dyn Mailer>>) -> Self {
        self.mailer = mailer;
        self
    }

    pub fn with_totp(mut self, totp: Option<SecretBox>) -> Self {
        self.totp = totp;
        self
    }

    fn totp(&self) -> Result<&SecretBox, Status> {
        self.totp
            .as_ref()
            .ok_or_else(|| Status::unavailable("two-step verification is not configured"))
    }

    /// Security notice to the account mailbox (best effort; never contains a code).
    async fn notify(&self, to: &str, subject: &str, body: &str) {
        if let Some(m) = &self.mailer
            && let Err(e) = m.send(to, subject, body.to_string()).await
        {
            tracing::warn!(error = %e, "security notice not sent");
        }
    }

    /// Re-authentication for security-relevant account changes (MFA on/off): the current
    /// password, throttled by the same lockout as login.
    async fn require_current_password(
        &self,
        user_id: uuid::Uuid,
        lock_key: &lockout::AttemptKey,
        current: &str,
    ) -> Result<(), Status> {
        if current.is_empty() || current.len() > MAX_PASSWORD_INPUT {
            return Err(Status::invalid_argument("current password is incorrect"));
        }
        if let Some(secs) = lockout::locked_for(&self.pool, lock_key)
            .await
            .map_err(internal)?
        {
            return Err(Status::resource_exhausted(format!(
                "too many failed attempts; try again in {} seconds",
                secs.max(1)
            )));
        }
        let stored = users::password_hashes(&self.pool, user_id)
            .await
            .map_err(db_error)?
            .ok_or_else(|| Status::unauthenticated("authentication required"))?
            .current;
        let candidate = current.to_string();
        let ok =
            tokio::task::spawn_blocking(move || password::verify_password(&candidate, &stored))
                .await
                .map_err(internal)?;
        if !ok {
            lockout::register_failure(&self.pool, lock_key, &self.policy)
                .await
                .map_err(internal)?;
            return Err(Status::invalid_argument("current password is incorrect"));
        }
        lockout::reset(&self.pool, lock_key)
            .await
            .map_err(internal)?;
        Ok(())
    }
}

fn internal(e: impl std::fmt::Display) -> Status {
    tracing::error!(error = %e, "internal error");
    Status::internal("internal error")
}

fn role_from_proto(value: i32) -> Result<Role, Status> {
    match pb::Role::try_from(value) {
        Ok(pb::Role::Admin) => Ok(Role::Admin),
        Ok(pb::Role::Operator) => Ok(Role::Operator),
        Ok(pb::Role::Viewer) => Ok(Role::Viewer),
        _ => Err(Status::invalid_argument("role is required")),
    }
}

fn to_proto(r: UserRow) -> pb::User {
    pb::User {
        id: r.id.to_string(),
        email: r.email,
        display_name: r.display_name,
        role: Role::from_code(&r.role).map_or(pb::Role::Unspecified, Role::to_proto) as i32,
        is_active: r.is_active,
        must_change_password: r.must_change_password,
        created_at: ts(r.created_at),
        mfa_enabled: r.mfa_enabled,
    }
}

/// Normalised e-mail (trimmed, lower-case) with a basic shape check.
fn email(value: &str) -> Result<String, Status> {
    let v = value.trim().to_lowercase();
    let valid = (3..=MAX_EMAIL_LEN).contains(&v.len())
        && v.split_once('@')
            .is_some_and(|(local, domain)| !local.is_empty() && domain.contains('.'))
        && !v.chars().any(|c| c.is_whitespace() || c.is_control());
    if valid {
        Ok(v)
    } else {
        Err(Status::invalid_argument("email is not a valid address"))
    }
}

#[tonic::async_trait]
impl UserService for UserApi {
    async fn list_users(
        &self,
        req: Request<ListUsersRequest>,
    ) -> Result<Response<ListUsersResponse>, Status> {
        let p = authorize(&req, Permission::UsersManage)?;
        let rows = users::list(&self.pool, p.organization_id)
            .await
            .map_err(db_error)?;
        Ok(Response::new(ListUsersResponse {
            users: rows.into_iter().map(to_proto).collect(),
        }))
    }

    async fn create_user(
        &self,
        req: Request<CreateUserRequest>,
    ) -> Result<Response<CreateUserResponse>, Status> {
        let p = authorize(&req, Permission::UsersManage)?.clone();
        let r = req.into_inner();
        let email = email(&r.email)?;
        let display_name = required_text(&r.display_name, "display_name", 200)?;
        let role = role_from_proto(r.role)?;

        let initial = password_policy::generate_initial().map_err(internal)?;
        let to_hash = initial.clone();
        let hash = tokio::task::spawn_blocking(move || password::hash_password(&to_hash))
            .await
            .map_err(internal)?
            .map_err(internal)?;
        let expires_at = Utc::now() + INITIAL_PASSWORD_TTL;

        let mut tx = self.pool.begin().await.map_err(db_error)?;
        let row = users::create(
            &mut *tx,
            p.organization_id,
            &email,
            &display_name,
            role,
            &hash,
            expires_at,
        )
        .await
        .map_err(db_error)?
        .ok_or_else(|| Status::already_exists("a user with this email already exists"))?;
        audit::record(
            &mut *tx,
            AuditEvent {
                organization_id: Some(p.organization_id),
                user_id: Some(p.user_id),
                action: actions::USER_CREATED,
                resource_type: "user",
                resource_id: Some(row.id),
                details: json!({ "role": role.code() }),
            },
        )
        .await
        .map_err(db_error)?;
        tx.commit().await.map_err(db_error)?;

        Ok(Response::new(CreateUserResponse {
            user: Some(to_proto(row)),
            initial_password: initial,
            initial_password_expires_at: expires_at.timestamp(),
        }))
    }

    async fn set_user_active(
        &self,
        req: Request<SetUserActiveRequest>,
    ) -> Result<Response<SetUserActiveResponse>, Status> {
        let p = authorize(&req, Permission::UsersManage)?.clone();
        let r = req.into_inner();
        let user_id = parse_id(&r.user_id, "user_id")?;
        if user_id == p.user_id {
            return Err(Status::failed_precondition(
                "you cannot change the status of your own account",
            ));
        }
        let mut tx = self.pool.begin().await.map_err(db_error)?;
        if !users::set_active(&mut *tx, p.organization_id, user_id, r.active)
            .await
            .map_err(db_error)?
        {
            return Err(crate::common::not_found());
        }
        audit::record(
            &mut *tx,
            AuditEvent {
                organization_id: Some(p.organization_id),
                user_id: Some(p.user_id),
                action: if r.active {
                    actions::USER_ACTIVATED
                } else {
                    actions::USER_DEACTIVATED
                },
                resource_type: "user",
                resource_id: Some(user_id),
                details: json!({}),
            },
        )
        .await
        .map_err(db_error)?;
        tx.commit().await.map_err(db_error)?;
        Ok(Response::new(SetUserActiveResponse {}))
    }

    async fn change_password(
        &self,
        req: Request<ChangePasswordRequest>,
    ) -> Result<Response<ChangePasswordResponse>, Status> {
        let ctx = auth_context(&req)?.clone();
        let p = &ctx.principal;
        let lock_key = self.policy.attempt_key(&p.email, lockout::client_ip(&req));
        let r = req.into_inner();
        if r.current_password.len() > MAX_PASSWORD_INPUT {
            return Err(Status::invalid_argument("current password is incorrect"));
        }
        password_policy::validate(&r.new_password).map_err(|e| match e {
            PolicyError::TooShort | PolicyError::TooLong | PolicyError::Common => {
                Status::invalid_argument(e.to_string())
            }
        })?;

        // VULNERABLE (lab flag "passwd", feature "vuln-lab"): the lab may skip this check.
        #[cfg(feature = "vuln-lab")]
        let check_current = !self.lab_skip_current_password;
        #[cfg(not(feature = "vuln-lab"))]
        let check_current = true;

        let hashes = users::password_hashes(&self.pool, p.user_id)
            .await
            .map_err(db_error)?
            .ok_or_else(|| Status::unauthenticated("authentication required"))?;

        if check_current {
            // Guessing the current password is throttled by the same lockout as login.
            if let Some(secs) = lockout::locked_for(&self.pool, &lock_key)
                .await
                .map_err(internal)?
            {
                return Err(Status::resource_exhausted(format!(
                    "too many failed attempts; try again in {} seconds",
                    secs.max(1)
                )));
            }
            let stored = hashes.current.clone();
            let current = r.current_password.clone();
            let ok =
                tokio::task::spawn_blocking(move || password::verify_password(&current, &stored))
                    .await
                    .map_err(internal)?;
            if !ok {
                lockout::register_failure(&self.pool, &lock_key, &self.policy)
                    .await
                    .map_err(internal)?;
                return Err(Status::invalid_argument("current password is incorrect"));
            }
            lockout::reset(&self.pool, &lock_key)
                .await
                .map_err(internal)?;
        } else {
            tracing::warn!(target: "vuln_lab", "lab flag passwd: password changed without verifying the current password");
        }

        // V6.4.1: neither the current password (incl. an administrator-issued initial one)
        // nor the one before it may be reused, so an initial secret never becomes long-term.
        // VULNERABLE (lab flag "pwreuse", feature "vuln-lab"): the lab may skip this check.
        let reused = if self.reuse_allowed() {
            tracing::warn!(target: "vuln_lab", "lab flag pwreuse: password reuse check skipped");
            false
        } else {
            let candidate = r.new_password.clone();
            tokio::task::spawn_blocking(move || {
                std::iter::once(&hashes.current)
                    .chain(hashes.previous.as_ref())
                    .any(|h| password::verify_password(&candidate, h))
            })
            .await
            .map_err(internal)?
        };
        if reused {
            return Err(Status::invalid_argument(
                "new password must differ from the current and the previous password",
            ));
        }

        let new_password = r.new_password;
        let hash = tokio::task::spawn_blocking(move || password::hash_password(&new_password))
            .await
            .map_err(internal)?
            .map_err(internal)?;
        let mut tx = self.pool.begin().await.map_err(db_error)?;
        users::update_password(&mut *tx, p.user_id, &hash)
            .await
            .map_err(db_error)?;
        audit::record(
            &mut *tx,
            AuditEvent {
                organization_id: Some(p.organization_id),
                user_id: Some(p.user_id),
                action: actions::PASSWORD_CHANGED,
                resource_type: "user",
                resource_id: Some(p.user_id),
                details: json!({}),
            },
        )
        .await
        .map_err(db_error)?;
        tx.commit().await.map_err(db_error)?;
        // Earlier sessions are rejected via sessions_valid_after; the current token is also
        // revoked explicitly (covers tokens issued within the same second).
        revocation::revoke(&self.pool, ctx.jti, ctx.token_expires_at)
            .await
            .map_err(internal)?;
        Ok(Response::new(ChangePasswordResponse {}))
    }

    async fn start_totp_enrollment(
        &self,
        req: Request<StartTotpEnrollmentRequest>,
    ) -> Result<Response<StartTotpEnrollmentResponse>, Status> {
        let p = auth_context(&req)?.principal.clone();
        let lock_key = self.policy.attempt_key(&p.email, lockout::client_ip(&req));
        let r = req.into_inner();
        if p.mfa_enabled {
            return Err(Status::failed_precondition(
                "two-step verification is already enabled",
            ));
        }
        let secrets = self.totp()?;
        self.require_current_password(p.user_id, &lock_key, &r.current_password)
            .await?;
        let secret = second_factor::start_enrollment(&self.pool, secrets, p.user_id)
            .await
            .map_err(internal)?;
        let secret_base32 = totp::base32(&secret);
        let otpauth_uri = totp::otpauth_uri(&p.email, &secret_base32);
        let qr_svg = totp::qr_svg(&otpauth_uri).map_err(internal)?;
        Ok(Response::new(StartTotpEnrollmentResponse {
            otpauth_uri,
            secret_base32,
            qr_svg,
        }))
    }

    async fn confirm_totp_enrollment(
        &self,
        req: Request<ConfirmTotpEnrollmentRequest>,
    ) -> Result<Response<ConfirmTotpEnrollmentResponse>, Status> {
        let p = auth_context(&req)?.principal.clone();
        let lock_key = self.policy.attempt_key(&p.email, lockout::client_ip(&req));
        let r = req.into_inner();
        let secrets = self.totp()?;
        // Guessing codes for a pending secret is throttled like password guessing.
        if let Some(secs) = lockout::locked_for(&self.pool, &lock_key)
            .await
            .map_err(internal)?
        {
            return Err(Status::resource_exhausted(format!(
                "too many failed attempts; try again in {} seconds",
                secs.max(1)
            )));
        }
        let Some(codes) =
            second_factor::confirm_enrollment(&self.pool, secrets, p.user_id, &r.code)
                .await
                .map_err(internal)?
        else {
            lockout::register_failure(&self.pool, &lock_key, &self.policy)
                .await
                .map_err(internal)?;
            return Err(Status::invalid_argument(
                "the code is not valid; check the time on your phone and try again",
            ));
        };
        audit::record_best_effort(
            &self.pool,
            AuditEvent {
                organization_id: Some(p.organization_id),
                user_id: Some(p.user_id),
                action: actions::MFA_ENABLED,
                resource_type: "user",
                resource_id: Some(p.user_id),
                details: json!({ "method": "totp", "recovery_codes": codes.len() }),
            },
        )
        .await;
        self.notify(
            &p.email,
            "IFMS: two-step verification turned on",
            "Two-step verification with an authenticator app has been turned on for your IFMS \
             account. If you did not do this, contact your administrator.\n",
        )
        .await;
        Ok(Response::new(ConfirmTotpEnrollmentResponse {
            recovery_codes: codes,
        }))
    }

    async fn disable_totp(
        &self,
        req: Request<DisableTotpRequest>,
    ) -> Result<Response<DisableTotpResponse>, Status> {
        let p = auth_context(&req)?.principal.clone();
        let lock_key = self.policy.attempt_key(&p.email, lockout::client_ip(&req));
        let r = req.into_inner();
        if !p.mfa_enabled {
            return Err(Status::failed_precondition(
                "two-step verification is not enabled",
            ));
        }
        let secrets = self.totp()?;
        self.require_current_password(p.user_id, &lock_key, &r.current_password)
            .await?;
        // A stolen session plus the password is not enough: the second factor is needed too.
        if r.code.len() > 32
            || second_factor::verify_for_user(&self.pool, secrets, p.user_id, &r.code)
                .await
                .map_err(internal)?
                .is_none()
        {
            lockout::register_failure(&self.pool, &lock_key, &self.policy)
                .await
                .map_err(internal)?;
            return Err(Status::invalid_argument(
                "the code from the app or a recovery code is required",
            ));
        }
        let mut tx = self.pool.begin().await.map_err(db_error)?;
        second_factor::remove(&mut tx, p.organization_id, p.user_id)
            .await
            .map_err(db_error)?;
        audit::record(
            &mut *tx,
            AuditEvent {
                organization_id: Some(p.organization_id),
                user_id: Some(p.user_id),
                action: actions::MFA_DISABLED,
                resource_type: "user",
                resource_id: Some(p.user_id),
                details: json!({ "by": "self" }),
            },
        )
        .await
        .map_err(db_error)?;
        tx.commit().await.map_err(db_error)?;
        self.notify(
            &p.email,
            "IFMS: two-step verification turned off",
            "Two-step verification has been turned off for your IFMS account. If you did not \
             do this, change your password and contact your administrator.\n",
        )
        .await;
        Ok(Response::new(DisableTotpResponse {}))
    }

    async fn reset_user_mfa(
        &self,
        req: Request<ResetUserMfaRequest>,
    ) -> Result<Response<ResetUserMfaResponse>, Status> {
        let admin = authorize(&req, Permission::UsersManage)?.clone();
        let user_id = parse_id(&req.get_ref().user_id, "user_id")?;
        let mut tx = self.pool.begin().await.map_err(db_error)?;
        // Scoped to the administrator's organization: another tenant's id is "not found".
        if !second_factor::remove(&mut tx, admin.organization_id, user_id)
            .await
            .map_err(db_error)?
        {
            return Err(Status::not_found("user not found"));
        }
        audit::record(
            &mut *tx,
            AuditEvent {
                organization_id: Some(admin.organization_id),
                user_id: Some(admin.user_id),
                action: actions::MFA_DISABLED,
                resource_type: "user",
                resource_id: Some(user_id),
                details: json!({ "by": "admin_reset" }),
            },
        )
        .await
        .map_err(db_error)?;
        tx.commit().await.map_err(db_error)?;
        if let Ok(Some(target)) = users::load_principal(&self.pool, user_id).await {
            self.notify(
                &target.email,
                "IFMS: two-step verification reset by an administrator",
                "An administrator of your organization removed two-step verification from your \
                 IFMS account. Turn it on again in the account settings.\n",
            )
            .await;
        }
        Ok(Response::new(ResetUserMfaResponse {}))
    }
}
