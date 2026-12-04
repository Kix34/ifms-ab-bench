// Semgrep rule test file (run: semgrep --test .semgrep/rules).
// `ruleid:` marks lines that MUST match, `ok:` marks lines that must NOT match.

fn weak(key: &[u8], iv: &[u8], rsa: &RsaPublicKey, rng: &mut Rng, data: &[u8]) {
    // ruleid: ifms-rust-insecure-block-mode-or-padding
    let enc = ecb::Encryptor::<aes::Aes128>::new(key.into());
    // ruleid: ifms-rust-insecure-block-mode-or-padding
    let enc2 = cbc::Encryptor::<aes::Aes256>::new(key.into(), iv.into());
    // ruleid: ifms-rust-insecure-block-mode-or-padding
    let ct = rsa.encrypt(rng, Pkcs1v15Encrypt, data);
    // ruleid: ifms-rust-insecure-block-mode-or-padding
    let c = openssl::symm::Cipher::aes_128_ecb();
    // ruleid: ifms-rust-insecure-block-mode-or-padding
    let d = openssl::symm::Cipher::des_ede3_cbc();
}

fn strong(key: &[u8], nonce: &[u8], data: &[u8], rsa: &RsaPublicKey, rng: &mut Rng) {
    // ok: ifms-rust-insecure-block-mode-or-padding
    let cipher = aes_gcm::Aes256Gcm::new(key.into());
    // ok: ifms-rust-insecure-block-mode-or-padding
    let ct = cipher.encrypt(nonce.into(), data);
    // ok: ifms-rust-insecure-block-mode-or-padding
    let oaep = rsa.encrypt(rng, Oaep::new::<sha2::Sha256>(), data);
    // ok: ifms-rust-insecure-block-mode-or-padding
    let c = openssl::symm::Cipher::aes_256_gcm();
}
