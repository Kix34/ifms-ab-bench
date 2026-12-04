// EXP-03 controlled defect (VULNERABLE). Isolated fixture: NOT compiled into the IFMS backend.
//
// Threat: Hardcoded secret (CWE-798; OWASP Top 10:2025 A04 Cryptographic Failures /
// A07 Authentication Failures). Anyone with read access to the repository or its history
// obtains the credential. The value below is a FAKE, randomly generated test key in an
// invented format ("ifms_live_" + 32 alphanumerics); it grants access to nothing.
// Expected detection: Gitleaks custom rule `ifms-live-api-key` (.gitleaks.toml).

pub struct PaymentGateway {
    api_key: String,
}

impl PaymentGateway {
    pub fn new() -> Self {
        Self { api_key: "ifms_live_tUchNnRLWktXOZUsXksgDL9kcghOFoo4".to_string() }
    }

    pub fn authorization_header(&self) -> String {
        format!("Bearer {}", self.api_key)
    }
}
