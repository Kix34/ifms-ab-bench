//! Authenticated principal attached to each protected request by the auth middleware.

use crate::proto::v1 as pb;
use crate::security::rbac::{Permission, Role};
use tonic::{Request, Status};
use uuid::Uuid;

/// Identity + CURRENT authorization data loaded from PostgreSQL (not from the token).
#[derive(Debug, Clone)]
pub struct Principal {
    pub user_id: Uuid,
    pub email: String,
    pub display_name: String,
    pub organization_id: Uuid,
    pub organization_name: String,
    pub role: Role,
    /// Account created with an initial password that must be replaced before any other use.
    pub must_change_password: bool,
    /// Tokens issued before this moment (Unix seconds) are no longer accepted
    /// (set on password change).
    pub sessions_valid_after: Option<i64>,
    /// Login requires an e-mailed one-time code after the password.
    pub mfa_enabled: bool,
}

impl Principal {
    /// Backend RBAC check. Returns PERMISSION_DENIED without revealing details.
    pub fn require(&self, permission: Permission) -> Result<(), Status> {
        if self.role.allows(permission) {
            Ok(())
        } else {
            tracing::info!(
                user_id = %self.user_id,
                role = self.role.code(),
                permission = permission.code(),
                "permission denied"
            );
            Err(Status::permission_denied("permission denied"))
        }
    }

    pub fn to_proto(&self) -> pb::CurrentUser {
        pb::CurrentUser {
            user_id: self.user_id.to_string(),
            email: self.email.clone(),
            display_name: self.display_name.clone(),
            role: self.role.to_proto() as i32,
            organization_id: self.organization_id.to_string(),
            organization_name: self.organization_name.clone(),
            permissions: self
                .role
                .permissions()
                .iter()
                .map(|p| p.code().to_string())
                .collect(),
            must_change_password: self.must_change_password,
            mfa_enabled: self.mfa_enabled,
        }
    }
}

/// Request-scoped authentication context.
#[derive(Debug, Clone)]
pub struct AuthContext {
    pub principal: Principal,
    pub jti: Uuid,
    pub token_expires_at: u64,
}

/// Retrieves the authentication context inserted by the middleware.
/// Fails closed (UNAUTHENTICATED) if the middleware did not run for this request.
pub fn auth_context<T>(req: &Request<T>) -> Result<&AuthContext, Status> {
    req.extensions()
        .get::<AuthContext>()
        .ok_or_else(|| Status::unauthenticated("authentication required"))
}

/// Authentication + RBAC in one step for protected handlers:
/// returns the principal if it holds `permission`, otherwise PERMISSION_DENIED.
pub fn authorize<T>(req: &Request<T>, permission: Permission) -> Result<&Principal, Status> {
    let ctx = auth_context(req)?;
    ctx.principal.require(permission)?;
    Ok(&ctx.principal)
}
