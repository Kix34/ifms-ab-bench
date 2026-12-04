//! Session cookie for the browser client.
//!
//! The access token (JWT) is delivered ONLY as an `HttpOnly` cookie, so page JavaScript can
//! never read it (an XSS payload cannot exfiltrate the token). Attributes:
//! - `__Host-` prefix: the browser accepts the cookie only with `Secure`, `Path=/` and no
//!   `Domain`, so it is bound to this exact origin;
//! - `Secure`: never sent over plain HTTP (browsers treat `localhost` as a secure context);
//! - `HttpOnly`: not visible to `document.cookie`;
//! - `SameSite=Strict`: not attached to cross-site requests (CSRF defence, together with
//!   gRPC-Web being POST-only with a non-CORS-safelisted content type and no CORS policy);
//! - `Max-Age` equal to the token lifetime.
//!
//! Non-browser API clients (tests, scripts) may still send `authorization: Bearer`.

use crate::auth::middleware::AuthFailure;
use http::HeaderMap;
use std::time::Duration;

pub const SESSION_COOKIE: &str = "__Host-ifms_session";
/// Lab switch "cookie" (feature "vuln-lab"): name of the insecure variant (no prefix).
#[cfg(feature = "vuln-lab")]
pub const LAB_INSECURE_COOKIE: &str = "ifms_session";

/// How the session cookie is issued. Production always uses `Hardened`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CookieStyle {
    #[default]
    Hardened,
    /// VULNERABLE (lab flag "cookie"): no `Secure` attribute and no `__Host-` prefix, so the
    /// cookie is also sent over plain HTTP and can be set by a sibling (sub)domain (V3.3.1).
    #[cfg(feature = "vuln-lab")]
    LabInsecure,
}

impl CookieStyle {
    pub fn name(self) -> &'static str {
        match self {
            CookieStyle::Hardened => SESSION_COOKIE,
            #[cfg(feature = "vuln-lab")]
            CookieStyle::LabInsecure => LAB_INSECURE_COOKIE,
        }
    }

    /// `Set-Cookie` value that stores the session token.
    pub fn set(self, token: &str, ttl: Duration) -> String {
        match self {
            CookieStyle::Hardened => session_cookie(token, ttl),
            #[cfg(feature = "vuln-lab")]
            CookieStyle::LabInsecure => format!(
                "{LAB_INSECURE_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}",
                ttl.as_secs()
            ),
        }
    }

    /// `Set-Cookie` value that deletes the session cookie (logout).
    pub fn clear(self) -> String {
        match self {
            CookieStyle::Hardened => clear_session_cookie(),
            #[cfg(feature = "vuln-lab")]
            CookieStyle::LabInsecure => {
                format!("{LAB_INSECURE_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0")
            }
        }
    }
}
const MAX_TOKEN_LEN: usize = 4096;

/// `Set-Cookie` value that stores the session token.
pub fn session_cookie(token: &str, ttl: Duration) -> String {
    format!(
        "{SESSION_COOKIE}={token}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={}",
        ttl.as_secs()
    )
}

/// `Set-Cookie` value that deletes the session cookie (logout).
pub fn clear_session_cookie() -> String {
    format!("{SESSION_COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0")
}

/// Session token from a `Set-Cookie` value (for non-browser clients and tests).
pub fn token_from_set_cookie(set_cookie: &str) -> Option<&str> {
    let first = set_cookie.split(';').next()?.trim();
    let (name, token) = first.split_once('=')?;
    #[cfg(feature = "vuln-lab")]
    let known = name == SESSION_COOKIE || name == LAB_INSECURE_COOKIE;
    #[cfg(not(feature = "vuln-lab"))]
    let known = name == SESSION_COOKIE;
    (known && !token.is_empty()).then_some(token)
}

/// Extracts the session token from `Cookie` header(s).
/// `Ok(None)` when no session cookie is present; an error when it is ambiguous or malformed.
pub fn session_token(headers: &HeaderMap) -> Result<Option<&str>, AuthFailure> {
    session_token_named(headers, SESSION_COOKIE)
}

/// Same as [`session_token`] for a given cookie name.
pub fn session_token_named<'a>(
    headers: &'a HeaderMap,
    cookie_name: &str,
) -> Result<Option<&'a str>, AuthFailure> {
    let mut found: Option<&str> = None;
    for value in headers.get_all(http::header::COOKIE).iter() {
        let value = value.to_str().map_err(|_| AuthFailure::MalformedHeader)?;
        for pair in value.split(';') {
            let Some((name, token)) = pair.trim().split_once('=') else {
                continue;
            };
            if name != cookie_name {
                continue;
            }
            if found.is_some() {
                return Err(AuthFailure::MalformedHeader); // ambiguous: duplicate session cookie
            }
            if token.is_empty()
                || token.len() > MAX_TOKEN_LEN
                || !token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            {
                return Err(AuthFailure::MalformedHeader);
            }
            found = Some(token);
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    fn cookies(values: &[&str]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for v in values {
            h.append(http::header::COOKIE, HeaderValue::from_str(v).unwrap());
        }
        h
    }

    #[test]
    fn cookie_has_hardened_attributes() {
        let c = session_cookie("a.b.c", Duration::from_secs(900));
        for attr in [
            "__Host-ifms_session=a.b.c",
            "Path=/",
            "Secure",
            "HttpOnly",
            "SameSite=Strict",
            "Max-Age=900",
        ] {
            assert!(c.contains(attr), "{c} lacks {attr}");
        }
        assert!(!c.contains("Domain"));
        assert_eq!(token_from_set_cookie(&c), Some("a.b.c"));
        assert!(clear_session_cookie().contains("Max-Age=0"));
        assert_eq!(token_from_set_cookie(&clear_session_cookie()), None);
    }

    #[test]
    fn extracts_session_token_among_other_cookies() {
        let h = cookies(&["theme=dark; __Host-ifms_session=aa.bb.cc; x=1"]);
        assert_eq!(session_token(&h), Ok(Some("aa.bb.cc")));
        let h = cookies(&["theme=dark", "__Host-ifms_session=aa.bb.cc"]);
        assert_eq!(session_token(&h), Ok(Some("aa.bb.cc")));
        assert_eq!(session_token(&HeaderMap::new()), Ok(None));
        assert_eq!(session_token(&cookies(&["ifms_session=x"])), Ok(None));
    }

    #[test]
    fn rejects_duplicate_or_malformed_session_cookie() {
        for v in [
            "__Host-ifms_session=a; __Host-ifms_session=b",
            "__Host-ifms_session=",
            "__Host-ifms_session=a b",
            "__Host-ifms_session=a\"b",
        ] {
            assert_eq!(
                session_token(&cookies(&[v])),
                Err(AuthFailure::MalformedHeader),
                "{v:?}"
            );
        }
        let long = format!("__Host-ifms_session={}", "a".repeat(MAX_TOKEN_LEN + 1));
        assert_eq!(
            session_token(&cookies(&[&long])),
            Err(AuthFailure::MalformedHeader)
        );
    }
}
