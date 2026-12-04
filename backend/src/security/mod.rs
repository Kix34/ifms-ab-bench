//! Cross-cutting security primitives: secrets, password hashing, JWT, RBAC, principal.

pub mod jwt;
pub mod password;
pub mod password_policy;
pub mod principal;
pub mod rbac;
pub mod secret;

pub use principal::{AuthContext, Principal, auth_context, authorize};
pub use rbac::{Permission, Role};
pub use secret::Secret;
