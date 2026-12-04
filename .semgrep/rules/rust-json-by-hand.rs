// Semgrep rule test file (run: semgrep --test .semgrep/rules).
// `ruleid:` marks lines that MUST match, `ok:` marks lines that must NOT match.
use serde_json::json;
use std::fmt::Write;

fn by_hand(name: &str, sku: &str) -> String {
    // ruleid: ifms-rust-json-built-with-format
    let a = format!("{{\"name\": \"{name}\"}}");
    // ruleid: ifms-rust-json-built-with-format
    let b = format!("[\"{}\", \"{}\"]", name, sku);
    let mut s = String::new();
    // ruleid: ifms-rust-json-built-with-format
    write!(s, "{{\"sku\":\"{}\"}}", sku).unwrap();
    a + &b + &s
}

fn safe(name: &str, sku: &str) -> String {
    // ok: ifms-rust-json-built-with-format
    let v = json!({ "name": name, "sku": sku });
    // ok: ifms-rust-json-built-with-format
    let msg = format!("product {name} ({sku}) created");
    // ok: ifms-rust-json-built-with-format
    let _ = format!("{} items", 3);
    v.to_string() + &msg
}
