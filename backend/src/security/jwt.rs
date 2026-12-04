//! JWT access tokens: HS256 only, 15-minute lifetime, claims sub/iss/aud/exp/iat/jti (+ nbf).
//!
//! Library: `jsonwebtoken` 12 (`rust_crypto` backend). Verified behaviour of the library:
//! - the header `alg` is checked against `Validation::algorithms` BEFORE signature verification;
//! - `alg: "none"` is not a member of `Algorithm`, so such headers fail to parse;
//! - `required_spec_claims` only understands exp/nbf/aud/iss/sub, therefore `iat` and `jti`
//!   are made mandatory by strict deserialization into [`Claims`] (non-optional fields).
//!
//! Tokens carry identity only (`sub` = user id). Role and organization are NOT in the token:
//! they are loaded from PostgreSQL on every request.

use crate::security::Secret;
use base64::{Engine, engine::general_purpose::STANDARD};
use jsonwebtoken::{
    Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode, errors::ErrorKind,
};
use serde::{Deserialize, Serialize};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

pub const ALGORITHM: Algorithm = Algorithm::HS256;
pub const ACCESS_TOKEN_TTL: Duration = Duration::from_secs(15 * 60);
pub const DEFAULT_ISSUER: &str = "ifms-backend";
pub const DEFAULT_AUDIENCE: &str = "ifms-web";
/// Minimum HS256 key size: 256 bits.
pub const MIN_SECRET_BYTES: usize = 32;
/// Clock-skew tolerance. Issuer and verifier are the same process, so it is kept small.
const LEEWAY_SECS: u64 = 5;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String,
    pub iss: String,
    pub aud: String,
    pub exp: u64,
    pub iat: u64,
    pub jti: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nbf: Option<u64>,
}

/// Successfully verified token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedToken {
    pub user_id: Uuid,
    pub jti: Uuid,
    pub expires_at: u64,
    /// `iat`, used to invalidate sessions issued before a password change.
    pub issued_at: u64,
}

#[derive(Debug, Clone)]
pub struct IssuedToken {
    pub token: String,
    pub jti: Uuid,
    pub expires_at: u64,
}

/// Reason a token was rejected. Logged server-side; clients only get a generic error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TokenError {
    #[error("malformed token")]
    Malformed,
    #[error("unsupported or disallowed algorithm")]
    UnsupportedAlgorithm,
    #[error("invalid signature")]
    InvalidSignature,
    #[error("token expired")]
    Expired,
    #[error("token not yet valid (nbf)")]
    NotYetValid,
    #[error("invalid issuer")]
    InvalidIssuer,
    #[error("invalid audience")]
    InvalidAudience,
    #[error("missing or invalid claim: {0}")]
    InvalidClaim(String),
}

#[derive(Clone, Debug)]
pub struct JwtConfig {
    pub secret: Secret<Vec<u8>>,
    pub issuer: String,
    pub audience: String,
}

impl JwtConfig {
    /// Parses a base64-encoded secret and enforces the minimum key size.
    pub fn from_base64_secret(
        secret_b64: &str,
        issuer: &str,
        audience: &str,
    ) -> anyhow::Result<Self> {
        let secret = STANDARD
            .decode(secret_b64.trim())
            .map_err(|_| anyhow::anyhow!("JWT_SECRET must be valid base64"))?;
        anyhow::ensure!(
            secret.len() >= MIN_SECRET_BYTES,
            "JWT_SECRET must decode to at least {MIN_SECRET_BYTES} bytes (256 bits)"
        );
        anyhow::ensure!(
            !issuer.is_empty() && !audience.is_empty(),
            "JWT issuer/audience must be set"
        );
        Ok(Self {
            secret: Secret::new(secret),
            issuer: issuer.to_string(),
            audience: audience.to_string(),
        })
    }
}

pub struct JwtService {
    encoding: EncodingKey,
    decoding: DecodingKey,
    validation: Validation,
    issuer: String,
    audience: String,
    ttl: Duration,
    // EXP-06 lab switch: when true, `verify` accepts unsigned/forged tokens. Feature-gated,
    // defaults to false, and only the lab build (docker-compose.lab.yml) ever sets it.
    #[cfg(feature = "vuln-lab")]
    lab_weak: bool,
}

impl JwtService {
    pub fn new(config: &JwtConfig) -> anyhow::Result<Self> {
        let key = config.secret.expose();
        anyhow::ensure!(
            key.len() >= MIN_SECRET_BYTES,
            "JWT secret is shorter than 256 bits"
        );

        let mut validation = Validation::new(ALGORITHM); // algorithms = [HS256] only
        validation.algorithms = vec![ALGORITHM];
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        validation.set_issuer(&[&config.issuer]);
        validation.set_audience(&[&config.audience]);
        validation.validate_exp = false;
        validation.validate_nbf = true; // checked when the claim is present
        validation.validate_aud = true;
        validation.leeway = LEEWAY_SECS;

        Ok(Self {
            encoding: EncodingKey::from_secret(key)?,
            decoding: DecodingKey::from_secret(key)?,
            validation,
            issuer: config.issuer.clone(),
            audience: config.audience.clone(),
            ttl: ACCESS_TOKEN_TTL,
            #[cfg(feature = "vuln-lab")]
            lab_weak: false,
        })
    }

    /// EXP-06 lab only: turn off signature/algorithm/claim checks so forged tokens are
    /// accepted. Feature-gated; used exclusively by the vulnerable lab stand.
    #[cfg(feature = "vuln-lab")]
    pub fn enable_lab_weak(&mut self) {
        self.lab_weak = true;
    }

    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    pub fn issue(&self, user_id: Uuid) -> anyhow::Result<IssuedToken> {
        let now = now_secs();
        let jti = Uuid::new_v4();
        let expires_at = now + self.ttl.as_secs();
        let claims = Claims {
            sub: user_id.to_string(),
            iss: self.issuer.clone(),
            aud: self.audience.clone(),
            exp: expires_at,
            iat: now,
            jti: jti.to_string(),
            nbf: Some(now),
        };
        let token = encode(&Header::new(ALGORITHM), &claims, &self.encoding)?;
        Ok(IssuedToken {
            token,
            jti,
            expires_at,
        })
    }

    /// Verifies signature, algorithm, iss, aud, exp, nbf and the presence/format of all claims.
    /// Revocation is checked separately (requires the database).
    pub fn verify(&self, token: &str) -> Result<VerifiedToken, TokenError> {
        #[cfg(feature = "vuln-lab")]
        if self.lab_weak {
            return verify_lab_weak(token);
        }
        check_header_algorithm(token)?;
        let data = decode::<Claims>(token, &self.decoding, &self.validation).map_err(map_error)?;
        let c = data.claims;
        if data.header.alg != ALGORITHM {
            return Err(TokenError::UnsupportedAlgorithm); // defence in depth
        }
        let user_id =
            Uuid::parse_str(&c.sub).map_err(|_| TokenError::InvalidClaim("sub".into()))?;
        let jti = Uuid::parse_str(&c.jti).map_err(|_| TokenError::InvalidClaim("jti".into()))?;
        let now = now_secs();
        if c.iat > now + LEEWAY_SECS {
            return Err(TokenError::InvalidClaim("iat".into()));
        }
        // A validly signed token must never live longer than the configured TTL.
        if c.exp < c.iat || c.exp - c.iat > self.ttl.as_secs() {
            return Err(TokenError::InvalidClaim("exp".into()));
        }
        Ok(VerifiedToken {
            user_id,
            jti,
            expires_at: c.exp,
            issued_at: c.iat,
        })
    }
}

// VULNERABLE (EXP-06, feature "vuln-lab"): reads claims from the token payload WITHOUT
// verifying the signature, algorithm, issuer, audience or expiry. Any token with a
// JSON payload carrying a UUID `sub` is accepted. Never used in the production build.
#[cfg(feature = "vuln-lab")]
fn verify_lab_weak(token: &str) -> Result<VerifiedToken, TokenError> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    tracing::warn!(target: "vuln_lab", "EXP-06 weakened JWT verification accepted a token without signature checks");
    let payload_b64 = token.split('.').nth(1).ok_or(TokenError::Malformed)?;
    let bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| TokenError::Malformed)?;
    let claims: Claims = serde_json::from_slice(&bytes).map_err(|_| TokenError::Malformed)?;
    let user_id =
        Uuid::parse_str(&claims.sub).map_err(|_| TokenError::InvalidClaim("sub".into()))?;
    let jti = Uuid::parse_str(&claims.jti).unwrap_or_else(|_| Uuid::new_v4());
    Ok(VerifiedToken {
        user_id,
        jti,
        expires_at: claims.exp,
        issued_at: claims.iat,
    })
}

/// Explicit allow-list check of the header `alg` before the library parses the token.
/// Gives a precise rejection reason for `none`, `RS256`, `HS512`, etc.
fn check_header_algorithm(token: &str) -> Result<(), TokenError> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let header_b64 = token.split('.').next().ok_or(TokenError::Malformed)?;
    let bytes = URL_SAFE_NO_PAD
        .decode(header_b64)
        .map_err(|_| TokenError::Malformed)?;
    let header: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| TokenError::Malformed)?;
    match header.get("alg").and_then(|a| a.as_str()) {
        Some("HS256") => Ok(()),
        Some(_) => Err(TokenError::UnsupportedAlgorithm),
        None => Err(TokenError::Malformed),
    }
}

fn map_error(e: jsonwebtoken::errors::Error) -> TokenError {
    match e.kind() {
        ErrorKind::InvalidSignature => TokenError::InvalidSignature,
        ErrorKind::ExpiredSignature => TokenError::Expired,
        ErrorKind::ImmatureSignature => TokenError::NotYetValid,
        ErrorKind::InvalidIssuer => TokenError::InvalidIssuer,
        ErrorKind::InvalidAudience => TokenError::InvalidAudience,
        ErrorKind::InvalidAlgorithm
        | ErrorKind::InvalidAlgorithmName
        | ErrorKind::UnsupportedAlgorithm => TokenError::UnsupportedAlgorithm,
        ErrorKind::MissingRequiredClaim(c) | ErrorKind::InvalidClaimFormat(c) => {
            TokenError::InvalidClaim(c.clone())
        }
        // Missing iat/jti or wrong claim types surface as JSON deserialization errors.
        ErrorKind::Json(_) => TokenError::InvalidClaim("claims".into()),
        _ => TokenError::Malformed,
    }
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde_json::{Value, json};

    const SECRET: &[u8] = b"unit-test-only-secret-0123456789abcdef!!"; // 40 bytes, not a real key

    fn service() -> JwtService {
        JwtService::new(&JwtConfig {
            secret: Secret::new(SECRET.to_vec()),
            issuer: DEFAULT_ISSUER.into(),
            audience: DEFAULT_AUDIENCE.into(),
        })
        .unwrap()
    }

    fn valid_claims() -> Value {
        let now = now_secs();
        json!({
            "sub": Uuid::new_v4().to_string(),
            "iss": DEFAULT_ISSUER,
            "aud": DEFAULT_AUDIENCE,
            "exp": now + 600,
            "iat": now,
            "jti": Uuid::new_v4().to_string(),
        })
    }

    fn sign(claims: &Value, alg: Algorithm, secret: &[u8]) -> String {
        encode(
            &Header::new(alg),
            claims,
            &EncodingKey::from_secret(secret).unwrap(),
        )
        .unwrap()
    }

    fn sign_hs256(claims: &Value) -> String {
        sign(claims, Algorithm::HS256, SECRET)
    }

    fn with(mut claims: Value, key: &str, value: Value) -> Value {
        claims[key] = value;
        claims
    }

    fn without(mut claims: Value, key: &str) -> Value {
        claims.as_object_mut().unwrap().remove(key);
        claims
    }

    #[test]
    fn issued_token_verifies_and_has_required_claims() {
        let svc = service();
        let user = Uuid::new_v4();
        let issued = svc.issue(user).unwrap();
        let v = svc.verify(&issued.token).unwrap();
        assert_eq!(v.user_id, user);
        assert_eq!(v.jti, issued.jti);
        assert_eq!(v.expires_at, issued.expires_at);

        // Inspect raw claims: exactly identity + standard claims, 15-minute lifetime.
        let payload = issued.token.split('.').nth(1).unwrap();
        let claims: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
        let keys: Vec<&str> = claims
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        for k in ["sub", "iss", "aud", "exp", "iat", "jti", "nbf"] {
            assert!(keys.contains(&k), "missing {k}");
        }
        assert_eq!(
            keys.len(),
            7,
            "no extra (e.g. role/org/password) claims: {keys:?}"
        );
        assert_eq!(
            claims["exp"].as_u64().unwrap() - claims["iat"].as_u64().unwrap(),
            900
        );
    }

    #[test]
    fn jti_is_unique_per_token() {
        let svc = service();
        let user = Uuid::new_v4();
        assert_ne!(svc.issue(user).unwrap().jti, svc.issue(user).unwrap().jti);
    }

    #[test]
    fn rejects_invalid_signature() {
        let token = sign(
            &valid_claims(),
            Algorithm::HS256,
            b"another-secret-of-sufficient-length-000",
        );
        assert_eq!(service().verify(&token), Err(TokenError::InvalidSignature));
    }

    #[test]
    fn rejects_tampered_payload() {
        let token = sign_hs256(&valid_claims());
        let mut parts: Vec<String> = token.split('.').map(String::from).collect();
        let forged = with(valid_claims(), "sub", json!(Uuid::new_v4().to_string()));
        parts[1] = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&forged).unwrap());
        assert_eq!(
            service().verify(&parts.join(".")),
            Err(TokenError::InvalidSignature)
        );
    }

    #[test]
    fn rejects_expired_token() {
        let now = now_secs();
        let claims = with(
            with(valid_claims(), "iat", json!(now - 1000)),
            "exp",
            json!(now - 100),
        );
        assert_eq!(
            service().verify(&sign_hs256(&claims)),
            Err(TokenError::Expired)
        );
    }

    #[test]
    fn rejects_wrong_issuer() {
        let claims = with(valid_claims(), "iss", json!("evil-issuer"));
        assert_eq!(
            service().verify(&sign_hs256(&claims)),
            Err(TokenError::InvalidIssuer)
        );
    }

    #[test]
    fn rejects_wrong_audience() {
        let claims = with(valid_claims(), "aud", json!("other-app"));
        assert_eq!(
            service().verify(&sign_hs256(&claims)),
            Err(TokenError::InvalidAudience)
        );
    }

    #[test]
    fn rejects_missing_claims() {
        for claim in ["sub", "iss", "aud", "exp", "iat", "jti"] {
            let token = sign_hs256(&without(valid_claims(), claim));
            let err = service().verify(&token).unwrap_err();
            assert!(
                matches!(err, TokenError::InvalidClaim(_)),
                "missing {claim} must be rejected as invalid claim, got {err:?}"
            );
        }
    }

    #[test]
    fn rejects_non_uuid_sub_and_jti() {
        let svc = service();
        let t1 = sign_hs256(&with(valid_claims(), "sub", json!("admin")));
        assert_eq!(svc.verify(&t1), Err(TokenError::InvalidClaim("sub".into())));
        let t2 = sign_hs256(&with(valid_claims(), "jti", json!("1")));
        assert_eq!(svc.verify(&t2), Err(TokenError::InvalidClaim("jti".into())));
    }

    #[test]
    fn rejects_alg_none() {
        // Unsigned token: header {"alg":"none","typ":"JWT"}, empty signature.
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#);
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&valid_claims()).unwrap());
        for token in [
            format!("{header}.{payload}."),
            format!("{header}.{payload}"),
        ] {
            let err = service().verify(&token).unwrap_err();
            assert!(
                err == TokenError::UnsupportedAlgorithm,
                "alg=none must be rejected, got {err:?}"
            );
        }
    }

    #[test]
    fn rejects_other_hmac_algorithms() {
        // Same secret, different (non-allowed) algorithm.
        let token = sign(&valid_claims(), Algorithm::HS512, SECRET);
        assert_eq!(
            service().verify(&token),
            Err(TokenError::UnsupportedAlgorithm)
        );
    }

    #[test]
    fn rejects_asymmetric_algorithm_header() {
        // Algorithm-confusion attempt: header claims RS256, signed with the HMAC secret.
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&valid_claims()).unwrap());
        let token = format!("{header}.{payload}.c2ln");
        assert_eq!(
            service().verify(&token),
            Err(TokenError::UnsupportedAlgorithm)
        );
    }

    #[test]
    fn validates_nbf_when_present() {
        let svc = service();
        let now = now_secs();
        let future = with(valid_claims(), "nbf", json!(now + 300));
        assert_eq!(
            svc.verify(&sign_hs256(&future)),
            Err(TokenError::NotYetValid)
        );
        let past = with(valid_claims(), "nbf", json!(now - 10));
        assert!(svc.verify(&sign_hs256(&past)).is_ok());
        // nbf absent is allowed
        assert!(svc.verify(&sign_hs256(&valid_claims())).is_ok());
    }

    #[test]
    fn rejects_lifetime_longer_than_ttl() {
        let now = now_secs();
        let claims = with(valid_claims(), "exp", json!(now + 86_400));
        assert_eq!(
            service().verify(&sign_hs256(&claims)),
            Err(TokenError::InvalidClaim("exp".into()))
        );
    }

    #[test]
    fn rejects_iat_in_future() {
        let now = now_secs();
        let claims = with(
            with(valid_claims(), "iat", json!(now + 300)),
            "exp",
            json!(now + 600),
        );
        assert_eq!(
            service().verify(&sign_hs256(&claims)),
            Err(TokenError::InvalidClaim("iat".into()))
        );
    }

    #[test]
    fn rejects_garbage() {
        for t in ["", "abc", "a.b.c", "....", "eyJ.eyJ.sig"] {
            assert!(service().verify(t).is_err(), "{t:?} must be rejected");
        }
    }

    #[test]
    fn secret_must_be_at_least_256_bits() {
        let short = STANDARD.encode([7u8; 31]);
        assert!(JwtConfig::from_base64_secret(&short, "i", "a").is_err());
        let ok = STANDARD.encode([7u8; 32]);
        assert!(JwtConfig::from_base64_secret(&ok, "i", "a").is_ok());
        assert!(JwtConfig::from_base64_secret("not base64 !!", "i", "a").is_err());
        assert!(JwtConfig::from_base64_secret("__generated__", "i", "a").is_err());
    }
}
