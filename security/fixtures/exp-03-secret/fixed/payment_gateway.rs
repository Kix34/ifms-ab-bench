// EXP-03 remediation (FIXED). Isolated fixture: NOT compiled into the IFMS backend.
//
// The credential is loaded from the environment (populated from a secret store / CI secret,
// e.g. PAYMENT_API_KEY in a git-ignored .env or a GitHub Actions secret), never from source.
// Removing the literal from the newest commit does NOT remove it from git history: a real
// leaked key must additionally be revoked/rotated (see security/fixtures/README.md).

pub struct PaymentGateway {
    api_key: String,
}

impl PaymentGateway {
    pub fn from_env() -> Result<Self, std::env::VarError> {
        Ok(Self { api_key: std::env::var("PAYMENT_API_KEY")? })
    }

    pub fn authorization_header(&self) -> String {
        format!("Bearer {}", self.api_key)
    }
}
