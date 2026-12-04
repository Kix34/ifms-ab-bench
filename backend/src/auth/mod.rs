//! Authentication: login (Argon2id), JWT issuance, Tonic/tower auth middleware,
//! logout with `jti` revocation.

pub mod cookie;
pub mod email_code;
pub mod lockout;
pub mod middleware;
pub mod revocation;
pub mod second_factor;
pub mod service;
pub mod totp;

pub use middleware::AuthLayer;
pub use service::AuthApi;
