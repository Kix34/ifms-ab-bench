//! Brute-force protection: 5 failed logins -> 5-minute lock (even for the correct password).

mod common;

use common::{TEST_PASSWORD, TestApp, start};
use ifms_backend::proto::v1::LoginRequest;
use sqlx::PgPool;
use tonic::{Code, Status};

async fn try_login(app: &TestApp, email: &str, password: &str) -> Result<(), Status> {
    app.auth()
        .await
        .login(LoginRequest {
            email: email.into(),
            password: password.into(),
        })
        .await
        .map(|_| ())
}

async fn fail_n(app: &TestApp, email: &str, n: usize) {
    for i in 0..n {
        let err = try_login(app, email, "wrong-password").await.unwrap_err();
        assert_eq!(err.code(), Code::Unauthenticated, "attempt {}", i + 1);
    }
}

#[sqlx::test]
async fn five_failures_lock_the_account_for_five_minutes(pool: PgPool) {
    let app = start(pool).await;
    let email = "operator_a@ifms.test";
    fail_n(&app, email, 5).await;

    // Locked: even the correct password is refused without verification.
    let err = try_login(&app, email, TEST_PASSWORD).await.unwrap_err();
    assert_eq!(err.code(), Code::ResourceExhausted);
    assert!(
        err.message().starts_with("too many failed login attempts"),
        "{}",
        err.message()
    );

    let remaining: f64 = sqlx::query_scalar(
        "SELECT EXTRACT(EPOCH FROM (locked_until - now()))::float8 FROM login_attempts WHERE email = $1",
    )
    .bind(email)
    .fetch_one(&app.pool)
    .await
    .unwrap();
    assert!(
        (290.0..=300.0).contains(&remaining),
        "lock lasts 5 minutes, remaining={remaining}"
    );

    let (locked, blocked): (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*) FILTER (WHERE action = 'LOGIN_LOCKED'), COUNT(*) FILTER (WHERE action = 'LOGIN_BLOCKED')
         FROM audit_logs",
    )
    .fetch_one(&app.pool)
    .await
    .unwrap();
    assert_eq!((locked, blocked), (1, 1));
}

#[sqlx::test]
async fn login_works_again_after_lock_expires(pool: PgPool) {
    let app = start(pool).await;
    let email = "admin_a@ifms.test";
    fail_n(&app, email, 5).await;
    assert_eq!(
        try_login(&app, email, TEST_PASSWORD)
            .await
            .unwrap_err()
            .code(),
        Code::ResourceExhausted
    );

    // Simulate the passage of 5 minutes.
    sqlx::query(
        "UPDATE login_attempts SET locked_until = now() - interval '1 second' WHERE email = $1",
    )
    .bind(email)
    .execute(&app.pool)
    .await
    .unwrap();
    try_login(&app, email, TEST_PASSWORD).await.unwrap();
    let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM login_attempts WHERE email = $1")
        .bind(email)
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!(rows, 0, "successful login clears the counter");
}

#[sqlx::test]
async fn after_expiry_a_single_failure_does_not_relock(pool: PgPool) {
    let app = start(pool).await;
    let email = "admin_a@ifms.test";
    fail_n(&app, email, 5).await;
    sqlx::query(
        "UPDATE login_attempts SET locked_until = now() - interval '1 second' WHERE email = $1",
    )
    .bind(email)
    .execute(&app.pool)
    .await
    .unwrap();
    fail_n(&app, email, 1).await; // counter restarts at 1
    try_login(&app, email, TEST_PASSWORD).await.unwrap();
}

#[sqlx::test]
async fn successful_login_resets_the_counter(pool: PgPool) {
    let app = start(pool).await;
    let email = "viewer_a@ifms.test";
    fail_n(&app, email, 4).await;
    try_login(&app, email, TEST_PASSWORD).await.unwrap();
    fail_n(&app, email, 4).await;
    try_login(&app, email, TEST_PASSWORD).await.unwrap();
}

#[sqlx::test]
async fn lock_is_per_account(pool: PgPool) {
    let app = start(pool).await;
    fail_n(&app, "admin_a@ifms.test", 5).await;
    try_login(&app, "admin_b@ifms.test", TEST_PASSWORD)
        .await
        .unwrap();
    // E-mail normalization: a different case is the same account.
    assert_eq!(
        try_login(&app, "ADMIN_A@IFMS.TEST", TEST_PASSWORD)
            .await
            .unwrap_err()
            .code(),
        Code::ResourceExhausted
    );
}

#[sqlx::test]
async fn unknown_accounts_are_locked_identically(pool: PgPool) {
    let app = start(pool).await;
    fail_n(&app, "nobody@ifms.test", 5).await;
    let unknown = try_login(&app, "nobody@ifms.test", "whatever")
        .await
        .unwrap_err();
    fail_n(&app, "viewer_b@ifms.test", 5).await;
    let known = try_login(&app, "viewer_b@ifms.test", TEST_PASSWORD)
        .await
        .unwrap_err();
    assert_eq!(unknown.code(), known.code());
    assert_eq!(unknown.code(), Code::ResourceExhausted);
}

async fn try_login_from(
    app: &TestApp,
    email: &str,
    password: &str,
    ip: &str,
) -> Result<(), Status> {
    let mut req = tonic::Request::new(LoginRequest {
        email: email.into(),
        password: password.into(),
    });
    // What nginx sets from $remote_addr (see auth::lockout::client_ip).
    req.metadata_mut().insert("x-real-ip", ip.parse().unwrap());
    app.auth().await.login(req).await.map(|_| ())
}

#[sqlx::test]
async fn lock_applies_to_the_attacking_address_only(pool: PgPool) {
    // V6.1.1: failures from another address must not lock the owner out (malicious lockout).
    let app = start(pool).await;
    let email = "viewer_a@ifms.test";
    for _ in 0..5 {
        let err = try_login_from(&app, email, "wrong-password", "203.0.113.66")
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::Unauthenticated);
    }
    let err = try_login_from(&app, email, TEST_PASSWORD, "203.0.113.66")
        .await
        .unwrap_err();
    assert_eq!(
        err.code(),
        Code::ResourceExhausted,
        "attacker address is locked"
    );
    try_login_from(&app, email, TEST_PASSWORD, "198.51.100.7")
        .await
        .expect("owner logs in from another address");
}
