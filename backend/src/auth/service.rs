//! AuthService RPCs: Login, VerifyLoginCode, Register, ConfirmRegistration (public) and
//! Logout, WhoAmI (protected by the middleware).

use crate::audit::{self, AuditEvent, actions};
use crate::auth::cookie::CookieStyle;
use crate::auth::email_code::{self, Purpose, Verified};
use crate::auth::lockout::{self, LoginPolicy};
use crate::auth::second_factor;
use crate::auth::totp::SecretBox;
use crate::auth::{middleware, revocation};
use crate::mail::Mailer;
use crate::proto::v1::{
    ConfirmRegistrationRequest, ConfirmRegistrationResponse, LoginRequest, LoginResponse,
    LogoutRequest, LogoutResponse, RegisterRequest, RegisterResponse, VerifyLoginCodeRequest,
    WhoAmIRequest, WhoAmIResponse,
    auth_service_server::{AuthService, AuthServiceServer},
};
use crate::security::{auth_context, jwt::JwtService, password, password_policy};
use crate::users;
use serde_json::json;
use sqlx::PgPool;
use std::sync::{Arc, OnceLock};
use tonic::metadata::{Ascii, MetadataValue};
use tonic::{Request, Response, Status};
use uuid::Uuid;

const MAX_EMAIL_LEN: usize = 254;
/// Bounds Argon2 work per request (very long inputs are rejected before hashing).
const MAX_PASSWORD_LEN: usize = 1024;
const INVALID_CREDENTIALS: &str = "invalid email or password";
const INVALID_CODE: &str = "invalid or expired code";
const MAX_NAME_LEN: usize = 100;

pub struct AuthApi {
    pool: PgPool,
    jwt: Arc<JwtService>,
    policy: LoginPolicy,
    cookie: CookieStyle,
    /// E-mail for one-time codes; `None` = mail disabled (MFA logins and registration
    /// fail closed).
    mailer: Option<Arc<dyn Mailer>>,
    self_registration: bool,
    /// Key for the sealed TOTP secrets; `None` = TOTP not configured (logins of accounts
    /// with two-step verification fail closed).
    totp: Option<SecretBox>,
}

impl AuthApi {
    pub fn new(pool: PgPool, jwt: Arc<JwtService>, policy: LoginPolicy) -> Self {
        Self {
            pool,
            jwt,
            policy,
            cookie: CookieStyle::Hardened,
            mailer: None,
            self_registration: false,
            totp: None,
        }
    }

    pub fn with_mail(mut self, mailer: Option<Arc<dyn Mailer>>, self_registration: bool) -> Self {
        self.mailer = mailer;
        self.self_registration = self_registration;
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

    /// VULNERABLE lab switch "cookie" (feature "vuln-lab"): issue the session in a cookie
    /// without `Secure` and without the `__Host-` prefix.
    #[cfg(feature = "vuln-lab")]
    pub fn enable_lab_insecure_cookie(mut self) -> Self {
        self.cookie = CookieStyle::LabInsecure;
        self
    }

    pub fn into_server(self) -> AuthServiceServer<Self> {
        AuthServiceServer::new(self)
    }

    fn mailer(&self) -> Result<&Arc<dyn Mailer>, Status> {
        self.mailer
            .as_ref()
            .ok_or_else(|| Status::unavailable("e-mail delivery is not configured"))
    }

    /// Issues the session after all required factors: token in the HttpOnly cookie only,
    /// the browser's previous session revoked (V7.2.4), login audited.
    async fn start_session(
        &self,
        user_id: Uuid,
        previous_token: Option<&str>,
        mfa: Option<second_factor::Method>,
    ) -> Result<Response<LoginResponse>, Status> {
        let principal = users::load_principal(&self.pool, user_id)
            .await
            .map_err(internal)?
            .ok_or_else(|| Status::unauthenticated(INVALID_CREDENTIALS))?;
        let issued = self.jwt.issue(user_id).map_err(internal)?;
        if let Some(previous) = previous_token {
            // Only a token that verifies is revoked; anything else is ignored.
            if let Ok(v) = self.jwt.verify(previous) {
                revocation::revoke(&self.pool, v.jti, v.expires_at)
                    .await
                    .map_err(internal)?;
            }
        }

        audit::record_best_effort(
            &self.pool,
            AuditEvent {
                organization_id: Some(principal.organization_id),
                user_id: Some(principal.user_id),
                action: actions::LOGIN_SUCCEEDED,
                resource_type: "session",
                resource_id: Some(issued.jti),
                details: json!({ "mfa": mfa.map(second_factor::Method::as_str) }),
            },
        )
        .await;

        // The token travels only in the HttpOnly cookie, never in the response body.
        let mut res = Response::new(LoginResponse {
            expires_at: issued.expires_at as i64,
            expires_in_seconds: self.jwt.ttl().as_secs() as i64,
            user: Some(principal.to_proto()),
            ..Default::default()
        });
        set_cookie(&mut res, &self.cookie.set(&issued.token, self.jwt.ttl()))?;
        Ok(res)
    }

    /// Audits a wrong / expired code (no code, e-mail or password in the details).
    async fn code_failed(&self, user_id: Option<Uuid>, what: &str, exhausted: bool) {
        let organization_id = match user_id {
            Some(id) => users::load_principal(&self.pool, id)
                .await
                .ok()
                .flatten()
                .map(|p| p.organization_id),
            None => None,
        };
        audit::record_best_effort(
            &self.pool,
            AuditEvent {
                organization_id,
                user_id,
                action: actions::MFA_CODE_FAILED,
                resource_type: "session",
                resource_id: None,
                details: json!({ "purpose": what, "code_invalidated": exhausted }),
            },
        )
        .await;
    }
}

impl AuthApi {
    /// A recovery code was used: tell the mailbox how many are left (best effort).
    async fn recovery_code_notice(&self, user_id: Uuid) {
        let (Some(m), Ok(Some(p))) = (
            &self.mailer,
            users::load_principal(&self.pool, user_id).await,
        ) else {
            return;
        };
        let left = second_factor::recovery_codes_left(&self.pool, user_id)
            .await
            .unwrap_or(0);
        let body = format!(
            "A recovery code was used to sign in to your IFMS account. {left} recovery codes are left.
             If it was not you, change your password and contact your administrator.
"
        );
        if let Err(e) = m.send(&p.email, "IFMS: recovery code used", body).await {
            tracing::warn!(error = %e, "recovery-code notice not sent");
        }
    }
}

fn mail_error(e: anyhow::Error) -> Status {
    tracing::error!(error = %e, "sending e-mail failed");
    Status::unavailable("the code could not be sent; try again later")
}

/// Trimmed text of `min..=MAX_NAME_LEN` characters without control characters.
fn bounded_text(value: &str, min: usize, what: &str) -> Result<String, Status> {
    let v = value.trim();
    let n = v.chars().count();
    if n < min || n > MAX_NAME_LEN || v.chars().any(char::is_control) {
        return Err(Status::invalid_argument(format!(
            "{what} must be {min}..{MAX_NAME_LEN} characters"
        )));
    }
    Ok(v.to_string())
}

/// Normalised e-mail (trimmed, lower-case) with a basic shape check.
fn normalized_email(value: &str) -> Result<String, Status> {
    let v = value.trim().to_lowercase();
    let valid = (3..=MAX_EMAIL_LEN).contains(&v.len())
        && !v.chars().any(|c| c.is_whitespace() || c.is_control())
        && v.split_once('@').is_some_and(|(l, d)| {
            !l.is_empty() && d.contains('.') && !d.starts_with('.') && !d.ends_with('.')
        });
    if !valid {
        return Err(Status::invalid_argument(
            "a valid e-mail address is required",
        ));
    }
    Ok(v)
}

/// Hash used when the e-mail is unknown, so that the response time does not reveal
/// whether an account exists (user enumeration).
fn dummy_hash() -> &'static str {
    static DUMMY: OnceLock<String> = OnceLock::new();
    DUMMY.get_or_init(|| {
        password::hash_password("ifms-dummy-password-for-timing").expect("argon2 available")
    })
}

/// RESOURCE_EXHAUSTED with the remaining wait time (same response for existing and
/// unknown e-mails, so it does not reveal account existence).
fn locked_status(secs: i64) -> Status {
    Status::resource_exhausted(format!(
        "too many failed login attempts; try again in {} seconds",
        secs.max(1)
    ))
}

fn internal(e: impl std::fmt::Display) -> Status {
    tracing::error!(error = %e, "internal error");
    Status::internal("internal error")
}

/// Adds a `set-cookie` response header (tonic metadata becomes an HTTP header; gRPC-Web
/// passes it to the browser unchanged).
fn set_cookie<T>(res: &mut Response<T>, value: &str) -> Result<(), Status> {
    let value: MetadataValue<Ascii> = value.parse().map_err(internal)?;
    res.metadata_mut().insert("set-cookie", value);
    Ok(())
}

#[tonic::async_trait]
impl AuthService for AuthApi {
    async fn login(&self, req: Request<LoginRequest>) -> Result<Response<LoginResponse>, Status> {
        // Token of the session this browser/client currently holds (if any): it is terminated
        // once the new one is issued (V7.2.4, re-authentication).
        let previous_token = middleware::request_token_named(
            &req.metadata().clone().into_headers(),
            self.cookie.name(),
        )
        .ok()
        .map(str::to_owned);
        let client_ip = lockout::client_ip(&req);
        let LoginRequest { email, password } = req.into_inner();
        let email = email.trim().to_lowercase();
        if email.is_empty() || password.is_empty() {
            return Err(Status::invalid_argument("email and password are required"));
        }
        if email.len() > MAX_EMAIL_LEN || password.len() > MAX_PASSWORD_LEN {
            return Err(Status::unauthenticated(INVALID_CREDENTIALS));
        }

        // Brute-force protection: refuse before any password verification while locked.
        let lock_key = self.policy.attempt_key(&email, client_ip);
        if let Some(secs) = lockout::locked_for(&self.pool, &lock_key)
            .await
            .map_err(internal)?
        {
            audit::record_best_effort(
                &self.pool,
                AuditEvent {
                    organization_id: None,
                    user_id: None,
                    action: actions::LOGIN_BLOCKED,
                    resource_type: "session",
                    resource_id: None,
                    details: json!({ "reason": "account_temporarily_locked" }),
                },
            )
            .await;
            return Err(locked_status(secs));
        }

        let user = users::find_credentials(&self.pool, &email)
            .await
            .map_err(internal)?;
        let stored_hash = user
            .as_ref()
            .map(|u| u.password_hash.clone())
            .unwrap_or_else(|| dummy_hash().to_string());

        // Argon2 is CPU-bound: keep it off the async worker threads.
        let password_ok =
            tokio::task::spawn_blocking(move || password::verify_password(&password, &stored_hash))
                .await
                .map_err(internal)?;

        let user = match user {
            // An expired administrator-issued initial password is treated as a wrong one.
            Some(u)
                if password_ok
                    && u.is_active
                    && !u.initial_password_expired(chrono::Utc::now()) =>
            {
                u
            }
            other => {
                let now_locked = lockout::register_failure(&self.pool, &lock_key, &self.policy)
                    .await
                    .map_err(internal)?;
                if now_locked {
                    audit::record_best_effort(
                        &self.pool,
                        AuditEvent {
                            organization_id: other.as_ref().map(|u| u.organization_id),
                            user_id: other.as_ref().map(|u| u.id),
                            action: actions::LOGIN_LOCKED,
                            resource_type: "session",
                            resource_id: None,
                            details: json!({
                                "max_failures": self.policy.max_failures,
                                "lock_seconds": self.policy.lock_duration.as_secs(),
                            }),
                        },
                    )
                    .await;
                }
                // Never log the e-mail/password: only the internal user id when it exists.
                audit::record_best_effort(
                    &self.pool,
                    AuditEvent {
                        organization_id: other.as_ref().map(|u| u.organization_id),
                        user_id: other.as_ref().map(|u| u.id),
                        action: actions::LOGIN_FAILED,
                        resource_type: "session",
                        resource_id: None,
                        details: json!({ "reason": "invalid_credentials" }),
                    },
                )
                .await;
                return Err(Status::unauthenticated(INVALID_CREDENTIALS));
            }
        };

        lockout::reset(&self.pool, &lock_key)
            .await
            .map_err(internal)?;

        if user.mfa_enabled {
            // Password is only the first factor: open a second step bound to this login.
            self.totp()?;
            if second_factor::too_many_failures(&self.pool, user.id)
                .await
                .map_err(internal)?
            {
                return Err(Status::resource_exhausted(
                    "too many wrong codes; try again later",
                ));
            }
            let challenge = second_factor::create_challenge(&self.pool, user.id)
                .await
                .map_err(internal)?;
            return Ok(Response::new(LoginResponse {
                mfa_required: true,
                mfa_challenge_id: challenge.to_string(),
                ..Default::default()
            }));
        }

        self.start_session(user.id, previous_token.as_deref(), None)
            .await
    }

    async fn verify_login_code(
        &self,
        req: Request<VerifyLoginCodeRequest>,
    ) -> Result<Response<LoginResponse>, Status> {
        let previous_token = middleware::request_token_named(
            &req.metadata().clone().into_headers(),
            self.cookie.name(),
        )
        .ok()
        .map(str::to_owned);
        let secrets = self.totp()?.clone();
        let r = req.into_inner();
        let id =
            Uuid::parse_str(&r.challenge_id).map_err(|_| Status::unauthenticated(INVALID_CODE))?;
        if r.code.len() > 32 {
            return Err(Status::unauthenticated(INVALID_CODE));
        }
        match second_factor::verify_login(&self.pool, &secrets, id, &r.code)
            .await
            .map_err(internal)?
        {
            second_factor::LoginStep::Ok { user_id, method } => {
                let res = self
                    .start_session(user_id, previous_token.as_deref(), Some(method))
                    .await?;
                if method == second_factor::Method::Recovery {
                    self.recovery_code_notice(user_id).await;
                }
                Ok(res)
            }
            second_factor::LoginStep::Invalid { user_id, exhausted } => {
                self.code_failed(user_id, "login", exhausted).await;
                Err(Status::unauthenticated(INVALID_CODE))
            }
        }
    }

    async fn register(
        &self,
        req: Request<RegisterRequest>,
    ) -> Result<Response<RegisterResponse>, Status> {
        if !self.self_registration {
            return Err(Status::failed_precondition("self-registration is disabled"));
        }
        let mailer = self.mailer()?;
        let r = req.into_inner();
        let organization_name = bounded_text(&r.organization_name, 2, "organization name")?;
        let display_name = bounded_text(&r.display_name, 1, "display name")?;
        let email = normalized_email(&r.email)?;
        password_policy::validate(&r.password)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        if users::organization_name_taken(&self.pool, &organization_name)
            .await
            .map_err(internal)?
        {
            // Organization names are shown to their members and are not secret.
            return Err(Status::already_exists("organization name is already taken"));
        }
        if email_code::rate_limited(&self.pool, &email, Purpose::Register)
            .await
            .map_err(internal)?
        {
            return Err(Status::resource_exhausted(
                "too many codes requested; try again later",
            ));
        }
        // Hash in every case, so existing and new e-mails take the same time.
        let pw = r.password;
        let password_hash = tokio::task::spawn_blocking(move || password::hash_password(&pw))
            .await
            .map_err(internal)?
            .map_err(internal)?;
        let existing = users::email_taken(&self.pool, &email)
            .await
            .map_err(internal)?;
        // An existing account gets a decoy challenge (never confirmable) and a notice
        // instead of a code: the response is identical, so it does not reveal the account.
        let payload = if existing {
            json!({ "existing_account": true })
        } else {
            json!({
                "organization_name": organization_name,
                "display_name": display_name,
                "password_hash": password_hash,
            })
        };
        let issued = email_code::issue(&self.pool, Purpose::Register, None, &email, Some(payload))
            .await
            .map_err(internal)?;
        let (subject, body) = if existing {
            (
                "IFMS registration attempt",
                "Someone tried to register a new IFMS organization with this e-mail address, \
                 but an account with it already exists. If it was you, sign in instead. \
                 Otherwise no action is needed.\n"
                    .to_string(),
            )
        } else {
            (
                "IFMS registration code",
                email_code::code_mail(
                    &issued.code,
                    "confirm the registration of your organization",
                ),
            )
        };
        mailer
            .send(&email, subject, body)
            .await
            .map_err(mail_error)?;
        Ok(Response::new(RegisterResponse {
            challenge_id: issued.id.to_string(),
            masked_email: email_code::mask_email(&email),
        }))
    }

    async fn confirm_registration(
        &self,
        req: Request<ConfirmRegistrationRequest>,
    ) -> Result<Response<ConfirmRegistrationResponse>, Status> {
        if !self.self_registration {
            return Err(Status::failed_precondition("self-registration is disabled"));
        }
        let r = req.into_inner();
        let id =
            Uuid::parse_str(&r.challenge_id).map_err(|_| Status::unauthenticated(INVALID_CODE))?;
        let (email, payload) =
            match email_code::verify(&self.pool, id, Purpose::Register, None, r.code.trim())
                .await
                .map_err(internal)?
            {
                Verified::Ok {
                    email,
                    payload: Some(p),
                    ..
                } if p.get("existing_account").is_none() => (email, p),
                Verified::Ok { .. } => return Err(Status::unauthenticated(INVALID_CODE)),
                Verified::Invalid { exhausted, .. } => {
                    self.code_failed(None, "register", exhausted).await;
                    return Err(Status::unauthenticated(INVALID_CODE));
                }
            };
        let field = |k: &str| payload.get(k).and_then(|v| v.as_str()).unwrap_or_default();
        let mut tx = self.pool.begin().await.map_err(internal)?;
        let Some((org, user)) = users::register_organization(
            &mut tx,
            field("organization_name"),
            &email,
            field("display_name"),
            field("password_hash"),
        )
        .await
        .map_err(internal)?
        else {
            return Err(Status::already_exists(
                "the organization name or the e-mail was taken meanwhile; register again",
            ));
        };
        audit::record(
            &mut *tx,
            AuditEvent {
                organization_id: Some(org),
                user_id: Some(user),
                action: actions::ORGANIZATION_REGISTERED,
                resource_type: "organization",
                resource_id: Some(org),
                details: json!({ "email_verified": true }),
            },
        )
        .await
        .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        Ok(Response::new(ConfirmRegistrationResponse {}))
    }

    async fn logout(
        &self,
        req: Request<LogoutRequest>,
    ) -> Result<Response<LogoutResponse>, Status> {
        let ctx = auth_context(&req)?;
        revocation::revoke(&self.pool, ctx.jti, ctx.token_expires_at)
            .await
            .map_err(internal)?;
        audit::record_best_effort(
            &self.pool,
            AuditEvent {
                organization_id: Some(ctx.principal.organization_id),
                user_id: Some(ctx.principal.user_id),
                action: actions::LOGOUT,
                resource_type: "session",
                resource_id: Some(ctx.jti),
                details: json!({}),
            },
        )
        .await;
        let mut res = Response::new(LogoutResponse {});
        set_cookie(&mut res, &self.cookie.clear())?;
        Ok(res)
    }

    async fn who_am_i(
        &self,
        req: Request<WhoAmIRequest>,
    ) -> Result<Response<WhoAmIResponse>, Status> {
        let ctx = auth_context(&req)?;
        Ok(Response::new(WhoAmIResponse {
            user: Some(ctx.principal.to_proto()),
            expires_at: ctx.token_expires_at as i64,
        }))
    }
}
