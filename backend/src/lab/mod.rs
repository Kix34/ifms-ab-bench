//! Intentionally insecure demonstration code. Compiled ONLY under the `vuln-lab` feature
//! (off by default); never part of the production image or the main-branch CI build.
//!
//! Purpose: reproduce controlled defects as LIVE behaviour on an isolated local stand
//! (docker-compose.lab.yml, 127.0.0.1:8081 / 8443), so each can be demonstrated and compared
//! with the fixed production behaviour on 127.0.0.1:8080. Where each switch lives:
//! "sqli" / "bola" — `lab::products` / `lab::orders`; "jwt" — `security::jwt`;
//! "revocation" and "cookie" — `auth::middleware` / `auth::cookie`; "lockout" —
//! `auth::lockout`; "passwd" and "pwreuse" — `users::service`; "upload" and "rbac" —
//! `files`; "cors" — `lab::cors`; "mfa-replay" and "mfa-window" — `auth::second_factor`
//! (policy carried by `auth::totp::SecretBox`). See security/lab/README.md.
//!
//! WARNING: this code is deliberately vulnerable. Do not enable the feature in production
//! and do not expose the lab stand beyond localhost.

pub mod cors;
pub mod json_api;
pub mod orders;
pub mod products;

/// A demonstration vulnerability that can be toggled at runtime via `IFMS_LAB_VULNS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Vuln {
    /// EXP-01: product search builds SQL by string interpolation.
    Sqli,
    /// EXP-05: order/product lookup omits the organization_id filter.
    Bola,
    /// EXP-06: JWT verification accepts unsigned / forged tokens.
    Jwt,
    /// EXP-06: the revoked-`jti` check is skipped, so a token keeps working after logout
    /// (and after a new login, which revokes the previous token).
    Revocation,
    /// File upload accepts any extension/content and builds the storage path from the
    /// client-supplied file name (path traversal within the upload volume).
    Upload,
    /// Password change does not verify the current password.
    Passwd,
    /// Password change accepts the current/previous password again, so an initial
    /// password can become the long-term one (ASVS V6.4.1).
    PwReuse,
    /// Brute-force lockout keyed by e-mail only (not e-mail + client IP), so anyone can
    /// lock a user out from anywhere — deviates from the documented control (V6.3.1).
    Lockout,
    /// DeleteFile checks only the read permission: VIEWER/OPERATOR can delete documents
    /// (broken function-level authorization, V8.2.1).
    Rbac,
    /// The backend reflects any `Origin` in `Access-Control-Allow-Origin` with credentials
    /// (V3.4.2).
    Cors,
    /// Session cookie without `Secure` and without the `__Host-` prefix (V3.3.1).
    Cookie,
    /// A TOTP code (time step) that was already used is accepted again (V6.5.1, L2).
    MfaReplay,
    /// TOTP codes are accepted ±10 steps (±5 min) instead of ±1 step, so a code lives far
    /// longer than 30 seconds (V6.5.5, L2).
    MfaWindow,
}

impl Vuln {
    /// Every switch, in display order.
    pub const ALL: [Vuln; 13] = [
        Vuln::Sqli,
        Vuln::Bola,
        Vuln::Jwt,
        Vuln::Revocation,
        Vuln::Upload,
        Vuln::Passwd,
        Vuln::PwReuse,
        Vuln::Lockout,
        Vuln::Rbac,
        Vuln::Cors,
        Vuln::Cookie,
        Vuln::MfaReplay,
        Vuln::MfaWindow,
    ];

    pub fn code(self) -> &'static str {
        match self {
            Vuln::Sqli => "sqli",
            Vuln::Bola => "bola",
            Vuln::Jwt => "jwt",
            Vuln::Revocation => "revocation",
            Vuln::Upload => "upload",
            Vuln::Passwd => "passwd",
            Vuln::PwReuse => "pwreuse",
            Vuln::Lockout => "lockout",
            Vuln::Rbac => "rbac",
            Vuln::Cors => "cors",
            Vuln::Cookie => "cookie",
            Vuln::MfaReplay => "mfa-replay",
            Vuln::MfaWindow => "mfa-window",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "exp-01" | "exp01" => Some(Vuln::Sqli),
            "idor" | "exp-05" | "exp05" => Some(Vuln::Bola),
            "exp-06" | "exp06" => Some(Vuln::Jwt),
            "revoke" => Some(Vuln::Revocation),
            "password" => Some(Vuln::Passwd),
            other => Self::ALL.into_iter().find(|v| v.code() == other),
        }
    }
}

/// Set of active lab vulnerabilities, parsed from `IFMS_LAB_VULNS` (comma-separated),
/// e.g. `IFMS_LAB_VULNS=sqli,bola,jwt,revocation`. Unknown tokens are ignored with a warning.
#[derive(Debug, Clone, Default)]
pub struct LabFlags {
    active: Vec<Vuln>,
    /// `IFMS_LAB_JSON_API=1`: also serve the JSON transport (`lab::json_api`). A transport
    /// for the DAST experiment, not a defect, so it is not listed among the active codes.
    pub json_api: bool,
}

impl LabFlags {
    pub fn from_env() -> Self {
        let mut flags = Self::parse(&std::env::var("IFMS_LAB_VULNS").unwrap_or_default());
        flags.json_api = std::env::var("IFMS_LAB_JSON_API").is_ok_and(|v| v.trim() == "1");
        flags
    }

    pub fn parse(value: &str) -> Self {
        let mut active = Vec::new();
        for token in value.split(',').filter(|t| !t.trim().is_empty()) {
            match Vuln::parse(token) {
                Some(v) if !active.contains(&v) => active.push(v),
                Some(_) => {}
                None => tracing::warn!(token, "IFMS_LAB_VULNS: unknown vulnerability, ignored"),
            }
        }
        Self {
            active,
            json_api: false,
        }
    }

    pub fn enabled(&self, v: Vuln) -> bool {
        self.active.contains(&v)
    }

    pub fn any(&self) -> bool {
        !self.active.is_empty()
    }

    /// Active vulnerabilities as codes (in `Vuln::ALL` order), for the health response /
    /// UI banner.
    pub fn active_codes(&self) -> Vec<String> {
        Vuln::ALL
            .into_iter()
            .filter(|v| self.enabled(*v))
            .map(|v| v.code().to_string())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_known_tokens_and_ignores_unknown() {
        let f = LabFlags::parse("sqli, bola ,nonsense,jwt");
        assert!(f.enabled(Vuln::Sqli) && f.enabled(Vuln::Bola) && f.enabled(Vuln::Jwt));
        assert_eq!(f.active_codes(), vec!["sqli", "bola", "jwt"]);
        assert!(!f.enabled(Vuln::Revocation));
    }

    #[test]
    fn parses_revocation_independently() {
        let f = LabFlags::parse("revocation");
        assert!(f.enabled(Vuln::Revocation) && f.any());
        assert!(!f.enabled(Vuln::Jwt));
        assert_eq!(f.active_codes(), vec!["revocation"]);
    }

    #[test]
    fn parses_upload_and_passwd() {
        let f = LabFlags::parse("upload,passwd");
        assert!(f.enabled(Vuln::Upload) && f.enabled(Vuln::Passwd) && f.any());
        assert!(!f.enabled(Vuln::Sqli));
        assert_eq!(f.active_codes(), vec!["upload", "passwd"]);
    }

    #[test]
    fn parses_every_code_and_aliases_once() {
        let all: Vec<&str> = Vuln::ALL.iter().map(|v| v.code()).collect();
        let f = LabFlags::parse(&format!("{},EXP-01,idor,password", all.join(",")));
        assert_eq!(f.active_codes(), all);
        let f = LabFlags::parse("cookie, CORS ,rbac");
        assert_eq!(f.active_codes(), vec!["rbac", "cors", "cookie"]);
    }

    #[test]
    fn empty_is_inert() {
        let f = LabFlags::parse("");
        assert!(!f.any());
        assert!(f.active_codes().is_empty());
    }
}
