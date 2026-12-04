//! Lab build only (`--features vuln-lab`): the JSON transport used by the DAST transport
//! experiment (`lab::json_api`). It must expose exactly the behaviour of the gRPC services —
//! the EXP-01 injection when "sqli" is on, the safe search when it is off — behind the same
//! authentication, and must not exist unless `IFMS_LAB_JSON_API=1`.
#![cfg(feature = "vuln-lab")]

mod common;

use common::{TestApp, start_lab, start_lab_json};
use sqlx::PgPool;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const LIST: &str = "/lab-json/ifms.v1.ProductService/ListProducts";
/// Closes the ILIKE group and adds a tautology outside the organization filter.
const INJECTION: &str = "') OR 1=1 --";

/// Minimal HTTP/1.1 POST (the test harness has no HTTP client dependency).
async fn post_json(app: &TestApp, path: &str, token: Option<&str>, body: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(app.addr).await.unwrap();
    let auth = token
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\n{auth}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        app.addr,
        body.len()
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .expect("HTTP status line");
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body)
}

fn search(term: &str) -> String {
    serde_json::json!({ "query": term }).to_string()
}

#[sqlx::test]
async fn json_transport_carries_the_exp01_injection(pool: PgPool) {
    let app = start_lab_json(pool, "sqli").await;
    let token = app.login("viewer_a@ifms.test").await;

    let (status, body) = post_json(&app, LIST, Some(&token), &search("STOCKED")).await;
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains("A-STOCKED") && !body.contains("B-STOCKED"),
        "{body}"
    );

    let (status, body) = post_json(&app, LIST, Some(&token), &search(INJECTION)).await;
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains("B-STOCKED"),
        "the injected term leaks the other organization's products: {body}"
    );
}

#[sqlx::test]
async fn json_transport_without_the_defect_is_safe(pool: PgPool) {
    let app = start_lab_json(pool, "").await;
    let token = app.login("viewer_a@ifms.test").await;
    let (status, body) = post_json(&app, LIST, Some(&token), &search(INJECTION)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body, r#"{"products":[]}"#);
}

#[sqlx::test]
async fn json_transport_requires_authentication(pool: PgPool) {
    let app = start_lab_json(pool, "sqli").await;
    let (status, body) = post_json(&app, LIST, None, &search("")).await;
    assert_ne!(status, 200, "{body}");
    assert!(!body.contains("STOCKED"), "{body}");
    let (status, _) = post_json(&app, LIST, Some("not-a-token"), &search("")).await;
    assert_ne!(status, 200);
}

#[sqlx::test]
async fn json_transport_is_absent_unless_enabled(pool: PgPool) {
    let app = start_lab(pool, "sqli").await;
    let token = app.login("viewer_a@ifms.test").await;
    let (status, body) = post_json(&app, LIST, Some(&token), &search(INJECTION)).await;
    assert_ne!(status, 200, "{body}");
    assert!(!body.contains("STOCKED"), "{body}");
}
