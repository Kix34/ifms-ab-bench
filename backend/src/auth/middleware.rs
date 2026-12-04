//! Tower middleware that authenticates every gRPC / gRPC-Web request except an explicit
//! allow-list of public methods (deny by default, including unknown paths).
//!
//! Steps for protected requests:
//! 1. Take the token from `authorization: Bearer <token>` (API clients) or, when that header
//!    is absent, from the `HttpOnly` session cookie (browser, [`crate::auth::cookie`]).
//! 2. Verify signature, algorithm (HS256 only), iss, aud, exp, nbf and claims
//!    ([`JwtService::verify`]).
//! 3. Reject a revoked `jti`.
//! 4. Identify the user (`sub`) and load the CURRENT role + organization from PostgreSQL
//!    (active users only).
//! 5. Attach [`AuthContext`] to the request extensions.
//!
//! Async (database) checks are why this is a tower layer rather than a sync tonic interceptor.

use crate::auth::{cookie, revocation};
use crate::security::jwt::{JwtService, TokenError};
use crate::security::{AuthContext, Principal};
use crate::users;
use http::{HeaderMap, Request, Response};
use sqlx::PgPool;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tonic::Status;
use tower::{Layer, Service};

/// Methods reachable without a token.
pub const PUBLIC_METHODS: &[&str] = &[
    "/ifms.v1.HealthService/Check",
    "/ifms.v1.AuthService/Login",
    "/ifms.v1.AuthService/VerifyLoginCode",
    "/ifms.v1.AuthService/Register",
    "/ifms.v1.AuthService/ConfirmRegistration",
];

/// The only methods an account that must replace its initial password may call.
pub const PASSWORD_CHANGE_METHODS: &[&str] = &[
    "/ifms.v1.AuthService/WhoAmI",
    "/ifms.v1.AuthService/Logout",
    "/ifms.v1.UserService/ChangePassword",
];

const MAX_TOKEN_LEN: usize = 4096;

pub struct AuthState {
    pub pool: PgPool,
    pub jwt: Arc<JwtService>,
    // Lab switches (feature-gated, all off by default; only the lab build sets them).
    #[cfg(feature = "vuln-lab")]
    pub lab: LabAuth,
}

/// Lab switches handled by the authentication layer.
#[cfg(feature = "vuln-lab")]
#[derive(Debug, Clone, Copy, Default)]
pub struct LabAuth {
    /// EXP-06 "revocation": the revoked-`jti` check is skipped.
    pub skip_revocation: bool,
    /// "cookie": the session is read from the insecure `ifms_session` cookie.
    pub insecure_cookie: bool,
}

impl AuthState {
    /// Name of the session cookie this stand issues and accepts.
    pub fn cookie_name(&self) -> &'static str {
        #[cfg(feature = "vuln-lab")]
        if self.lab.insecure_cookie {
            return cookie::LAB_INSECURE_COOKIE;
        }
        cookie::SESSION_COOKIE
    }
}

#[derive(Clone)]
pub struct AuthLayer {
    state: Arc<AuthState>,
}

impl AuthLayer {
    pub fn new(pool: PgPool, jwt: Arc<JwtService>) -> Self {
        Self {
            state: Arc::new(AuthState {
                pool,
                jwt,
                #[cfg(feature = "vuln-lab")]
                lab: LabAuth::default(),
            }),
        }
    }

    /// Lab only: authentication with the given lab switches. Feature-gated; used
    /// exclusively by the vulnerable lab stand.
    #[cfg(feature = "vuln-lab")]
    pub fn new_lab(pool: PgPool, jwt: Arc<JwtService>, lab: LabAuth) -> Self {
        Self {
            state: Arc::new(AuthState { pool, jwt, lab }),
        }
    }
}

impl<S> Layer<S> for AuthLayer {
    type Service = AuthMiddleware<S>;
    fn layer(&self, inner: S) -> Self::Service {
        AuthMiddleware {
            inner,
            state: self.state.clone(),
        }
    }
}

#[derive(Clone)]
pub struct AuthMiddleware<S> {
    inner: S,
    state: Arc<AuthState>,
}

impl<S, ReqBody, ResBody> Service<Request<ReqBody>> for AuthMiddleware<S>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    ReqBody: Send + 'static,
    ResBody: Default + Send + 'static,
{
    type Response = Response<ResBody>;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: Request<ReqBody>) -> Self::Future {
        // Take the service that was polled ready; leave a fresh clone in its place.
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        let state = self.state.clone();

        Box::pin(async move {
            if PUBLIC_METHODS.contains(&req.uri().path()) {
                return inner.call(req).await;
            }
            match authenticate(&state, req.headers()).await {
                Ok(ctx)
                    if ctx.principal.must_change_password
                        && !PASSWORD_CHANGE_METHODS.contains(&req.uri().path()) =>
                {
                    Ok(Status::permission_denied("password change required").into_http())
                }
                Ok(ctx) => {
                    req.extensions_mut().insert(ctx);
                    inner.call(req).await
                }
                // Trailers-only gRPC error response; tonic-web translates it for gRPC-Web.
                Err(status) => Ok(status.into_http()),
            }
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum AuthFailure {
    MissingCredentials,
    MalformedHeader,
    InvalidToken(TokenError),
    Revoked,
    UnknownOrInactiveUser,
    SessionInvalidated,
    Internal,
}

impl AuthFailure {
    /// Generic client-facing status: the specific reason is only logged server-side.
    pub fn to_status(&self) -> Status {
        match self {
            AuthFailure::MissingCredentials => Status::unauthenticated("authentication required"),
            AuthFailure::Internal => Status::unavailable("authentication temporarily unavailable"),
            _ => Status::unauthenticated("invalid or expired token"),
        }
    }
}

async fn authenticate(state: &AuthState, headers: &HeaderMap) -> Result<AuthContext, Status> {
    authenticate_inner(state, headers).await.map_err(|f| {
        match &f {
            AuthFailure::Internal => tracing::error!(reason = ?f, "authentication failed"),
            _ => tracing::info!(reason = ?f, "authentication rejected"),
        }
        f.to_status()
    })
}

pub async fn authenticate_inner(
    state: &AuthState,
    headers: &HeaderMap,
) -> Result<AuthContext, AuthFailure> {
    let token = request_token_named(headers, state.cookie_name())?;
    let verified = state.jwt.verify(token).map_err(AuthFailure::InvalidToken)?;

    // VULNERABLE (EXP-06 "revocation", feature "vuln-lab"): the lab may skip this check.
    #[cfg(feature = "vuln-lab")]
    let check_revocation = !state.lab.skip_revocation;
    #[cfg(not(feature = "vuln-lab"))]
    let check_revocation = verified.jti.is_nil();

    if check_revocation {
        let revoked = revocation::is_revoked(&state.pool, verified.jti)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "revocation lookup failed");
                AuthFailure::Internal
            })?;
        if revoked {
            return Err(AuthFailure::Revoked);
        }
    } else {
        tracing::warn!(target: "vuln_lab", "EXP-06 revocation check skipped: a revoked token would be accepted");
    }

    let principal: Principal = users::load_principal(&state.pool, verified.user_id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "principal lookup failed");
            AuthFailure::Internal
        })?
        .ok_or(AuthFailure::UnknownOrInactiveUser)?;

    // Sessions issued before the last password change are no longer valid.
    if principal
        .sessions_valid_after
        .is_some_and(|after| (verified.issued_at as i64) < after)
    {
        return Err(AuthFailure::SessionInvalidated);
    }

    Ok(AuthContext {
        principal,
        jti: verified.jti,
        token_expires_at: verified.expires_at,
    })
}

/// Token source: the `authorization` header when present (it must then be a valid Bearer
/// header — no silent fallback), otherwise the session cookie.
pub fn request_token(headers: &HeaderMap) -> Result<&str, AuthFailure> {
    request_token_named(headers, cookie::SESSION_COOKIE)
}

/// Same as [`request_token`] with the given session cookie name.
pub fn request_token_named<'a>(
    headers: &'a HeaderMap,
    cookie_name: &str,
) -> Result<&'a str, AuthFailure> {
    if headers.contains_key(http::header::AUTHORIZATION) {
        return bearer_token(headers);
    }
    cookie::session_token_named(headers, cookie_name)?.ok_or(AuthFailure::MissingCredentials)
}

/// Extracts the token from `authorization: Bearer <token>` (scheme is case-insensitive).
pub fn bearer_token(headers: &HeaderMap) -> Result<&str, AuthFailure> {
    let mut values = headers.get_all(http::header::AUTHORIZATION).iter();
    let value = values.next().ok_or(AuthFailure::MissingCredentials)?;
    if values.next().is_some() {
        return Err(AuthFailure::MalformedHeader); // ambiguous: multiple Authorization headers
    }
    let value = value.to_str().map_err(|_| AuthFailure::MalformedHeader)?;
    let (scheme, token) = value.split_once(' ').ok_or(AuthFailure::MalformedHeader)?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Err(AuthFailure::MalformedHeader);
    }
    let token = token.trim();
    if token.is_empty() || token.len() > MAX_TOKEN_LEN || token.contains(' ') {
        return Err(AuthFailure::MalformedHeader);
    }
    Ok(token)
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    fn headers(values: &[&str]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for v in values {
            h.append(
                http::header::AUTHORIZATION,
                HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    #[test]
    fn extracts_bearer_token() {
        assert_eq!(
            bearer_token(&headers(&["Bearer abc.def.ghi"])),
            Ok("abc.def.ghi")
        );
        assert_eq!(bearer_token(&headers(&["bearer abc"])), Ok("abc"));
    }

    #[test]
    fn rejects_missing_or_malformed_header() {
        assert_eq!(
            bearer_token(&HeaderMap::new()),
            Err(AuthFailure::MissingCredentials)
        );
        for v in [
            "Basic dXNlcjpwYXNz",
            "Bearer",
            "Bearer ",
            "abc.def.ghi",
            "Bearer a b",
        ] {
            assert_eq!(
                bearer_token(&headers(&[v])),
                Err(AuthFailure::MalformedHeader),
                "{v:?}"
            );
        }
        assert_eq!(
            bearer_token(&headers(&["Bearer a", "Bearer b"])),
            Err(AuthFailure::MalformedHeader)
        );
        let long = format!("Bearer {}", "a".repeat(MAX_TOKEN_LEN + 1));
        assert_eq!(
            bearer_token(&headers(&[&long])),
            Err(AuthFailure::MalformedHeader)
        );
    }

    #[test]
    fn token_source_prefers_header_then_cookie() {
        let mut h = HeaderMap::new();
        h.append(
            http::header::COOKIE,
            HeaderValue::from_static("__Host-ifms_session=from.cookie.x"),
        );
        assert_eq!(request_token(&h), Ok("from.cookie.x"));
        h.append(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer from.header.x"),
        );
        assert_eq!(request_token(&h), Ok("from.header.x"));
        // A present but malformed Authorization header never falls back to the cookie.
        let mut bad = HeaderMap::new();
        bad.append(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("Basic x"),
        );
        bad.append(
            http::header::COOKIE,
            HeaderValue::from_static("__Host-ifms_session=from.cookie.x"),
        );
        assert_eq!(request_token(&bad), Err(AuthFailure::MalformedHeader));
        assert_eq!(
            request_token(&HeaderMap::new()),
            Err(AuthFailure::MissingCredentials)
        );
    }

    #[test]
    fn public_methods_are_explicit() {
        assert!(PUBLIC_METHODS.contains(&"/ifms.v1.AuthService/Login"));
        assert!(!PUBLIC_METHODS.contains(&"/ifms.v1.AuthService/Logout"));
        assert!(!PUBLIC_METHODS.contains(&"/ifms.v1.AuthService/WhoAmI"));
    }
}
