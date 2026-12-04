//! Password policy for user-set passwords (password change) and generation of initial
//! passwords for accounts created by an administrator.
//!
//! Rules (OWASP ASVS 5.0.0, chapter V6.2):
//! - length 12..=128 characters (counted as Unicode scalar values); no composition rules;
//! - the password is used exactly as entered (no trimming, no case folding);
//! - rejected if it appears (case-insensitively) in a list of 10 000 common passwords that
//!   MATCH this policy (V6.2.4 requires at least the top 3000 such passwords; a generic
//!   top-10k list has almost no entries of 12+ characters).
//!   Source: SecLists `Passwords/Common-Credentials/Pwdb_top-1000000.txt` (MIT License,
//!   Daniel Miessler et al.), commit 12274c98 (2025-03-22), file SHA-256
//!   e9a88f67aafe65496682dc374559ee714e978bee50314767494c3e37a18c9fc8. Derived file: the
//!   first 10 000 distinct (lower-cased) printable-ASCII entries of 12..=128 characters, in
//!   the source's frequency order; SHA-256 of `common-passwords.txt`
//!   71cd73ea3e9c2980f40bffdc682f190dfb8e12776bcb7a3b9833f1722d963e1a.

use std::collections::HashSet;
use std::sync::OnceLock;

pub const MIN_LEN: usize = 12;
pub const MAX_LEN: usize = 128;
/// Length of generated initial passwords.
const INITIAL_LEN: usize = 20;
/// Unambiguous alphabet for initial passwords (no 0/O, 1/l/I).
const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    #[error("password must be at least {MIN_LEN} characters long")]
    TooShort,
    #[error("password must be at most {MAX_LEN} characters long")]
    TooLong,
    #[error("password is too common; choose a less predictable one")]
    Common,
}

fn common_passwords() -> &'static HashSet<String> {
    static SET: OnceLock<HashSet<String>> = OnceLock::new();
    SET.get_or_init(|| {
        include_str!("common-passwords.txt")
            .lines()
            .map(|l| l.trim().to_lowercase())
            .filter(|l| !l.is_empty())
            .collect()
    })
}

/// Validates a user-chosen password. The value is never modified.
pub fn validate(password: &str) -> Result<(), PolicyError> {
    let len = password.chars().count();
    if len < MIN_LEN {
        return Err(PolicyError::TooShort);
    }
    if len > MAX_LEN {
        return Err(PolicyError::TooLong);
    }
    if common_passwords().contains(&password.to_lowercase()) {
        return Err(PolicyError::Common);
    }
    Ok(())
}

/// Generates a random initial password with the operating-system CSPRNG
/// (rejection sampling, so every symbol is equally likely).
pub fn generate_initial() -> anyhow::Result<String> {
    let mut out = String::with_capacity(INITIAL_LEN);
    let limit = 256 - (256 % ALPHABET.len()); // largest multiple of the alphabet size
    while out.len() < INITIAL_LEN {
        let mut buf = [0u8; 32];
        getrandom::fill(&mut buf).map_err(|e| anyhow::anyhow!("CSPRNG unavailable: {e}"))?;
        for b in buf {
            if (b as usize) < limit && out.len() < INITIAL_LEN {
                out.push(ALPHABET[b as usize % ALPHABET.len()] as char);
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_bounds() {
        assert_eq!(validate("short-pass1"), Err(PolicyError::TooShort));
        assert_eq!(
            validate(&"x".repeat(MAX_LEN + 1)),
            Err(PolicyError::TooLong)
        );
        assert!(validate("a perfectly long passphrase").is_ok());
        // Unicode counts characters, not bytes; any composition is allowed.
        assert!(validate("пароль-довгий-1").is_ok());
        assert!(validate("            !!").is_ok());
    }

    #[test]
    fn common_passwords_are_rejected_case_insensitively() {
        // V6.2.4: at least 3000 entries that the length policy would otherwise accept.
        let matching = common_passwords()
            .iter()
            .filter(|p| (MIN_LEN..=MAX_LEN).contains(&p.chars().count()))
            .count();
        assert!(matching >= 3000, "only {matching} policy-matching entries");
        assert_eq!(validate("q1w2e3r4t5y6"), Err(PolicyError::Common));
        assert_eq!(validate("Q1W2E3R4T5Y6"), Err(PolicyError::Common));
    }

    #[test]
    fn initial_passwords_are_random_and_valid() {
        let a = generate_initial().unwrap();
        let b = generate_initial().unwrap();
        assert_eq!(a.len(), INITIAL_LEN);
        assert_ne!(a, b);
        assert!(a.bytes().all(|c| ALPHABET.contains(&c)));
        assert!(validate(&a).is_ok());
    }
}
