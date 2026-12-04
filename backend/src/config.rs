//! Configuration loaded from environment variables only (no secrets in source code).

use crate::security::Secret;
use crate::security::jwt::{DEFAULT_AUDIENCE, DEFAULT_ISSUER, JwtConfig};
use std::net::SocketAddr;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct Config {
    pub database_url: Secret<String>,
    pub listen_addr: SocketAddr,
    pub db_max_connections: u32,
    /// Directory for uploaded files (`IFMS_UPLOAD_DIR`, default `/data/uploads`): a
    /// dedicated volume outside any web root, never served by nginx.
    pub upload_dir: PathBuf,
    /// `IFMS_SELF_REGISTRATION=true`: anyone may register a new organization (needs mail).
    pub self_registration: bool,
}

impl Config {
    pub fn from_env() -> anyhow::Result<Self> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    /// Testable constructor: `lookup` returns the value of a variable.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> anyhow::Result<Self> {
        let database_url = lookup("DATABASE_URL")
            .filter(|v| !v.trim().is_empty())
            .ok_or_else(|| anyhow::anyhow!("DATABASE_URL is not set"))?;

        let listen_addr = lookup("IFMS_LISTEN_ADDR")
            .unwrap_or_else(|| "0.0.0.0:50051".to_string())
            .parse()
            .map_err(|e| anyhow::anyhow!("IFMS_LISTEN_ADDR is invalid: {e}"))?;

        let db_max_connections = match lookup("IFMS_DB_MAX_CONNECTIONS") {
            Some(v) => v
                .parse::<u32>()
                .ok()
                .filter(|n| (1..=100).contains(n))
                .ok_or_else(|| anyhow::anyhow!("IFMS_DB_MAX_CONNECTIONS must be 1..=100"))?,
            None => 10,
        };

        let upload_dir = PathBuf::from(
            lookup("IFMS_UPLOAD_DIR")
                .filter(|v| !v.trim().is_empty())
                .unwrap_or_else(|| "/data/uploads".to_string()),
        );

        let self_registration = match lookup("IFMS_SELF_REGISTRATION").as_deref() {
            None | Some("") | Some("false") => false,
            Some("true") => true,
            Some(_) => anyhow::bail!("IFMS_SELF_REGISTRATION must be true or false"),
        };

        Ok(Self {
            self_registration,
            database_url: Secret::new(database_url),
            listen_addr,
            db_max_connections,
            upload_dir,
        })
    }
}

/// JWT settings: `JWT_SECRET` (required, base64, >= 256 bits), `JWT_ISSUER`, `JWT_AUDIENCE`.
pub fn jwt_config_from_lookup(
    lookup: impl Fn(&str) -> Option<String>,
) -> anyhow::Result<JwtConfig> {
    let secret = lookup("JWT_SECRET")
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| anyhow::anyhow!("JWT_SECRET is not set (run scripts/gen-env)"))?;
    let issuer = lookup("JWT_ISSUER").unwrap_or_else(|| DEFAULT_ISSUER.to_string());
    let audience = lookup("JWT_AUDIENCE").unwrap_or_else(|| DEFAULT_AUDIENCE.to_string());
    JwtConfig::from_base64_secret(&secret, &issuer, &audience)
}

pub fn jwt_config_from_env() -> anyhow::Result<JwtConfig> {
    jwt_config_from_lookup(|k| std::env::var(k).ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn lookup(vars: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |k| map.get(k).cloned()
    }

    fn cfg(vars: &[(&str, &str)]) -> anyhow::Result<Config> {
        Config::from_lookup(lookup(vars))
    }

    #[test]
    fn requires_database_url() {
        assert!(cfg(&[]).is_err());
        assert!(cfg(&[("DATABASE_URL", "  ")]).is_err());
    }

    #[test]
    fn applies_defaults() {
        let c = cfg(&[("DATABASE_URL", "postgres://u:p@h/db")]).unwrap();
        assert_eq!(c.listen_addr.to_string(), "0.0.0.0:50051");
        assert_eq!(c.db_max_connections, 10);
    }

    #[test]
    fn rejects_invalid_values() {
        assert!(cfg(&[("DATABASE_URL", "x"), ("IFMS_LISTEN_ADDR", "nope")]).is_err());
        assert!(cfg(&[("DATABASE_URL", "x"), ("IFMS_DB_MAX_CONNECTIONS", "0")]).is_err());
    }

    #[test]
    fn debug_output_does_not_leak_database_password() {
        let c = cfg(&[("DATABASE_URL", "postgres://u:hunter2@h/db")]).unwrap();
        assert!(!format!("{c:?}").contains("hunter2"));
    }

    #[test]
    fn jwt_secret_is_required_and_validated() {
        assert!(jwt_config_from_lookup(lookup(&[])).is_err());
        assert!(jwt_config_from_lookup(lookup(&[("JWT_SECRET", "__generated__")])).is_err());
        // 32 zero bytes, base64 — length check only (test value, not a real key)
        let ok = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let c = jwt_config_from_lookup(lookup(&[("JWT_SECRET", ok)])).unwrap();
        assert_eq!(c.issuer, DEFAULT_ISSUER);
        assert_eq!(c.audience, DEFAULT_AUDIENCE);
        assert!(!format!("{c:?}").contains("AAAA"));
    }
}
