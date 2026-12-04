//! Time-based one-time passwords (RFC 6238; HOTP RFC 4226) for the second login factor, the
//! encrypted storage of TOTP secrets, and one-time recovery codes.
//!
//! * 160-bit secret from the OS CSPRNG (V6.5.3), HMAC-SHA1, 6 digits, 30 s step (V6.5.5),
//!   compatible with Google/Microsoft Authenticator, Aegis, 1Password;
//! * one step of clock skew either way; a step that was already used (or an earlier one) is
//!   refused, so a code works only once (V6.5.1);
//! * the server needs the secret itself, so it cannot be hashed: it is stored encrypted with
//!   AES-256-GCM under `IFMS_TOTP_KEY`, with the user id as associated data (a ciphertext
//!   copied to another account does not decrypt);
//! * recovery codes: 10 x 8 random characters (~41 bits), shown once, stored as Argon2id
//!   hashes (V6.5.2), each usable once.

use crate::security::Secret;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use uuid::Uuid;

pub const STEP_SECONDS: u64 = 30;
pub const DIGITS: usize = 6;
pub const SECRET_LEN: usize = 20;
/// Accepted clock skew in steps (either direction).
pub const SKEW: i64 = 1;
pub const ISSUER: &str = "IFMS";
pub const RECOVERY_CODES: usize = 10;
const RECOVERY_ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789"; // no 0/o, 1/l/i

fn random_bytes<const N: usize>() -> anyhow::Result<[u8; N]> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|e| anyhow::anyhow!("CSPRNG unavailable: {e}"))?;
    Ok(b)
}

pub fn generate_secret() -> anyhow::Result<[u8; SECRET_LEN]> {
    random_bytes()
}

/// RFC 4648 base32 without padding (the format authenticator apps expect).
pub fn base32(data: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    let (mut buffer, mut bits) = (0u32, 0u32);
    for &b in data {
        buffer = (buffer << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buffer >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// HOTP value for a counter (RFC 4226 dynamic truncation), `DIGITS` digits.
pub fn hotp(secret: &[u8], counter: u64) -> String {
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(&counter.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let offset = (h[h.len() - 1] & 0x0f) as usize;
    let bin = u32::from_be_bytes([
        h[offset] & 0x7f,
        h[offset + 1],
        h[offset + 2],
        h[offset + 3],
    ]);
    format!("{:0width$}", bin % 10u32.pow(DIGITS as u32), width = DIGITS)
}

pub fn step_at(unix_seconds: u64) -> i64 {
    (unix_seconds / STEP_SECONDS) as i64
}

pub fn now_step() -> i64 {
    step_at(chrono::Utc::now().timestamp().max(0) as u64)
}

/// Returns the matched step if `code` is valid at `now_step` ± [`SKEW`] and newer than
/// `last_used_step` (replay protection). Constant-time comparison per candidate.
pub fn verify(
    secret: &[u8],
    code: &str,
    now_step: i64,
    last_used_step: Option<i64>,
) -> Option<i64> {
    verify_with_skew(secret, code, now_step, last_used_step, SKEW)
}

/// [`verify`] with an explicit clock-skew allowance in steps. Production always uses
/// [`SKEW`]; only the lab build ("mfa-window") passes a wider value.
pub fn verify_with_skew(
    secret: &[u8],
    code: &str,
    now_step: i64,
    last_used_step: Option<i64>,
    skew: i64,
) -> Option<i64> {
    if code.len() != DIGITS || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut matched = None;
    for step in (now_step - skew)..=(now_step + skew) {
        if step < 0 || last_used_step.is_some_and(|last| step <= last) {
            continue;
        }
        let expected = hotp(secret, step as u64);
        let equal = expected
            .bytes()
            .zip(code.bytes())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0;
        if equal && matched.is_none() {
            matched = Some(step);
        }
    }
    matched
}

/// `otpauth://` URI for the QR code (Key Uri Format used by authenticator apps).
pub fn otpauth_uri(account: &str, secret_b32: &str) -> String {
    let enc = |s: &str| -> String {
        s.bytes()
            .map(|b| match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'@' => {
                    (b as char).to_string()
                }
                _ => format!("%{b:02X}"),
            })
            .collect()
    };
    format!(
        "otpauth://totp/{issuer}:{account}?secret={secret_b32}&issuer={issuer}&algorithm=SHA1&digits={DIGITS}&period={STEP_SECONDS}",
        issuer = enc(ISSUER),
        account = enc(account),
    )
}

/// The URI as an SVG QR code (rendered by the browser as a `data:` image; CSP allows it).
pub fn qr_svg(uri: &str) -> anyhow::Result<String> {
    let code = qrcode::QrCode::new(uri.as_bytes())?;
    Ok(code
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(200, 200)
        .quiet_zone(true)
        .build())
}

/// Recovery code `xxxx-xxxx` from the OS CSPRNG (rejection sampling, uniform).
pub fn generate_recovery_code() -> anyhow::Result<String> {
    let limit = 256 - (256 % RECOVERY_ALPHABET.len());
    let mut out = String::with_capacity(9);
    while out.len() < 9 {
        for b in random_bytes::<16>()? {
            if (b as usize) < limit && out.len() < 9 {
                if out.len() == 4 {
                    out.push('-');
                }
                out.push(RECOVERY_ALPHABET[b as usize % RECOVERY_ALPHABET.len()] as char);
            }
        }
    }
    Ok(out)
}

/// Normalises user input of a recovery code (case, spaces, optional dash).
pub fn normalize_recovery_code(input: &str) -> Option<String> {
    let s: String = input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect::<String>()
        .to_lowercase();
    (s.len() == 8 && s.bytes().all(|b| RECOVERY_ALPHABET.contains(&b)))
        .then(|| format!("{}-{}", &s[..4], &s[4..]))
}

/// AES-256-GCM encryption of TOTP secrets (`IFMS_TOTP_KEY`: 32 bytes, base64).
#[derive(Clone)]
pub struct SecretBox {
    key: Secret<[u8; 32]>,
    /// Lab-only weakening of TOTP checks ("mfa-replay", "mfa-window").
    #[cfg(feature = "vuln-lab")]
    lab: LabTotp,
}

/// Lab-only TOTP weakening. Defaults are the secure behaviour.
#[cfg(feature = "vuln-lab")]
#[derive(Clone, Copy, Debug, Default)]
pub struct LabTotp {
    /// Accept a time step that was already used (V6.5.1).
    pub allow_replay: bool,
    /// Accept ±10 steps instead of ±[`SKEW`] (V6.5.5).
    pub wide_window: bool,
}

/// Clock-skew allowance used by the lab "mfa-window" switch: ±10 steps = ±5 minutes.
#[cfg(feature = "vuln-lab")]
pub const LAB_WIDE_SKEW: i64 = 10;

impl std::fmt::Debug for SecretBox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretBox([REDACTED])")
    }
}

impl SecretBox {
    pub fn new(key: [u8; 32]) -> Self {
        Self {
            key: Secret::new(key),
            #[cfg(feature = "vuln-lab")]
            lab: LabTotp::default(),
        }
    }

    /// Lab build: weakens TOTP checks as selected by the lab switches.
    #[cfg(feature = "vuln-lab")]
    pub fn with_lab(mut self, lab: LabTotp) -> Self {
        self.lab = lab;
        self
    }

    /// Clock-skew allowance and replay protection actually applied:
    /// `(skew in steps, whether a used step is refused)`.
    pub fn check_policy(&self) -> (i64, bool) {
        #[cfg(feature = "vuln-lab")]
        {
            let skew = if self.lab.wide_window {
                LAB_WIDE_SKEW
            } else {
                SKEW
            };
            (skew, !self.lab.allow_replay)
        }
        #[cfg(not(feature = "vuln-lab"))]
        {
            (SKEW, true)
        }
    }

    pub fn from_base64(value: &str) -> anyhow::Result<Self> {
        let raw = base64::engine::general_purpose::STANDARD
            .decode(value.trim())
            .map_err(|_| anyhow::anyhow!("IFMS_TOTP_KEY must be base64"))?;
        let key: [u8; 32] = raw
            .try_into()
            .map_err(|_| anyhow::anyhow!("IFMS_TOTP_KEY must be exactly 32 bytes (256 bits)"))?;
        Ok(Self::new(key))
    }

    /// `Ok(None)` when IFMS_TOTP_KEY is not set (TOTP disabled, fail closed).
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> anyhow::Result<Option<Self>> {
        match lookup("IFMS_TOTP_KEY").filter(|v| !v.trim().is_empty()) {
            Some(v) => Self::from_base64(&v).map(Some),
            None => Ok(None),
        }
    }

    fn cipher(&self) -> Aes256Gcm {
        Aes256Gcm::new_from_slice(self.key.expose()).expect("32-byte key")
    }

    /// nonce (12 bytes) || ciphertext+tag; the user id is bound as associated data.
    pub fn seal(&self, user_id: Uuid, secret: &[u8]) -> anyhow::Result<Vec<u8>> {
        let nonce = random_bytes::<12>()?;
        let ct = self
            .cipher()
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: secret,
                    aad: user_id.as_bytes(),
                },
            )
            .map_err(|_| anyhow::anyhow!("encryption failed"))?;
        Ok([nonce.as_slice(), &ct].concat())
    }

    pub fn open(&self, user_id: Uuid, sealed: &[u8]) -> anyhow::Result<Vec<u8>> {
        anyhow::ensure!(sealed.len() > 12, "sealed secret too short");
        let (nonce, ct) = sealed.split_at(12);
        let nonce: [u8; 12] = nonce.try_into()?;
        self.cipher()
            .decrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: ct,
                    aad: user_id.as_bytes(),
                },
            )
            .map_err(|_| anyhow::anyhow!("TOTP secret cannot be decrypted"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238 Appendix B, SHA-1 seed; the 8-digit reference values truncated to 6 digits.
    const RFC_SECRET: &[u8] = b"12345678901234567890";

    #[test]
    fn rfc6238_test_vectors() {
        for (t, code) in [
            (59u64, "287082"),
            (1111111109, "081804"),
            (1111111111, "050471"),
            (1234567890, "005924"),
            (2000000000, "279037"),
        ] {
            assert_eq!(hotp(RFC_SECRET, t / STEP_SECONDS), code, "t={t}");
        }
    }

    #[test]
    fn base32_matches_rfc4648() {
        assert_eq!(base32(RFC_SECRET), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(base32(b"f"), "MY");
        assert_eq!(base32(b"foobar"), "MZXW6YTBOI");
    }

    #[test]
    fn verify_accepts_skew_and_refuses_replay() {
        let now = step_at(1111111109);
        let code = hotp(RFC_SECRET, now as u64);
        assert_eq!(verify(RFC_SECRET, &code, now, None), Some(now));
        assert_eq!(
            verify(RFC_SECRET, &code, now + 1, None),
            Some(now),
            "one step late"
        );
        assert_eq!(verify(RFC_SECRET, &code, now + 2, None), None, "too late");
        assert_eq!(
            verify(RFC_SECRET, &code, now, Some(now)),
            None,
            "replay of the same step"
        );
        assert_eq!(verify(RFC_SECRET, "12345", now, None), None);
        assert_eq!(verify(RFC_SECRET, "abcdef", now, None), None);
    }

    #[test]
    fn otpauth_uri_is_encoded() {
        let uri = otpauth_uri("a b@x.io", "ABC");
        assert!(uri.starts_with("otpauth://totp/IFMS:a%20b@x.io?secret=ABC&issuer=IFMS"));
        assert!(qr_svg(&uri).unwrap().contains("<svg"));
    }

    #[test]
    fn recovery_codes_format_and_normalisation() {
        let c = generate_recovery_code().unwrap();
        assert_eq!(c.len(), 9);
        assert_eq!(
            normalize_recovery_code(&c.to_uppercase().replace('-', " ")),
            Some(c)
        );
        assert_eq!(
            normalize_recovery_code("abcd-efg0"),
            None,
            "0 is not in the alphabet"
        );
        assert_eq!(normalize_recovery_code("123456"), None);
    }

    #[test]
    fn sealed_secret_is_bound_to_the_user() {
        let b = SecretBox::new([7u8; 32]);
        let (u1, u2) = (Uuid::new_v4(), Uuid::new_v4());
        let sealed = b.seal(u1, RFC_SECRET).unwrap();
        assert_eq!(b.open(u1, &sealed).unwrap(), RFC_SECRET);
        assert!(b.open(u2, &sealed).is_err());
        assert!(SecretBox::new([8u8; 32]).open(u1, &sealed).is_err());
        assert!(!format!("{b:?}").contains('7'));
    }

    #[test]
    fn key_must_be_256_bits() {
        assert!(SecretBox::from_base64("AAAA").is_err());
        let ok = base64::engine::general_purpose::STANDARD.encode([1u8; 32]);
        assert!(SecretBox::from_base64(&ok).is_ok());
    }
}
