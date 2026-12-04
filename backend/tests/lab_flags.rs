//! Lab build only (`--features vuln-lab`): each controlled defect added for the ASVS
//! coverage study is really present when its `IFMS_LAB_VULNS` switch is on. The secure
//! behaviour of the same paths is covered by the production tests (lockout, users_api,
//! files_api, auth_api).
#![cfg(feature = "vuln-lab")]

mod common;

use common::{TEST_PASSWORD, TestApp, bearer, start_lab};
use ifms_backend::auth::totp;
use ifms_backend::proto::v1::{
    ChangePasswordRequest, ConfirmTotpEnrollmentRequest, CreateUserRequest, DeleteFileRequest,
    LoginRequest, Role as PbRole, StartTotpEnrollmentRequest, UploadFileRequest,
    VerifyLoginCodeRequest, WhoAmIRequest,
};
use sqlx::PgPool;
use tonic::{Code, Request};

async fn login_from(app: &TestApp, email: &str, password: &str, ip: &str) -> Result<(), Code> {
    let mut req = Request::new(LoginRequest {
        email: email.into(),
        password: password.into(),
    });
    req.metadata_mut().insert("x-real-ip", ip.parse().unwrap());
    app.auth()
        .await
        .login(req)
        .await
        .map(|_| ())
        .map_err(|s| s.code())
}

#[sqlx::test]
async fn pwreuse_lets_the_initial_password_become_permanent(pool: PgPool) {
    let app = start_lab(pool, "pwreuse").await;
    let admin = app.login("admin_a@ifms.test").await;
    let created = app
        .users()
        .await
        .create_user(bearer(
            CreateUserRequest {
                email: "reuse@ifms.test".into(),
                display_name: "Reuse".into(),
                role: PbRole::Viewer as i32,
            },
            &admin,
        ))
        .await
        .unwrap()
        .into_inner();
    let initial = created.initial_password;
    let token = app
        .try_login_with("reuse@ifms.test", &initial)
        .await
        .unwrap();
    app.users()
        .await
        .change_password(bearer(
            ChangePasswordRequest {
                current_password: initial.clone(),
                new_password: initial.clone(),
            },
            &token,
        ))
        .await
        .expect("lab accepts the initial password as the new one");
}

#[sqlx::test]
async fn lockout_keyed_by_email_lets_anyone_lock_the_owner_out(pool: PgPool) {
    let app = start_lab(pool, "lockout").await;
    let email = "viewer_a@ifms.test";
    for _ in 0..5 {
        assert_eq!(
            login_from(&app, email, "wrong-password", "203.0.113.66").await,
            Err(Code::Unauthenticated)
        );
    }
    assert_eq!(
        login_from(&app, email, TEST_PASSWORD, "198.51.100.7").await,
        Err(Code::ResourceExhausted),
        "owner is locked out from an unrelated address"
    );
}

#[sqlx::test]
async fn rbac_lets_a_viewer_delete_documents(pool: PgPool) {
    let app = start_lab(pool, "rbac").await;
    let admin = app.login("admin_a@ifms.test").await;
    let viewer = app.login("viewer_a@ifms.test").await;
    let id = app
        .files()
        .await
        .upload_file(bearer(
            UploadFileRequest {
                name: "lab.pdf".into(),
                content_type: String::new(),
                content: b"%PDF-1.7\n% lab\n".to_vec(),
            },
            &admin,
        ))
        .await
        .unwrap()
        .into_inner()
        .file
        .unwrap()
        .id;
    app.files()
        .await
        .delete_file(bearer(DeleteFileRequest { id }, &viewer))
        .await
        .expect("lab lets a VIEWER delete");
}

#[sqlx::test]
async fn cors_reflects_any_origin_with_credentials(pool: PgPool) {
    let app = start_lab(pool, "cors").await;
    let token = app.login("viewer_a@ifms.test").await;
    let mut req = bearer(WhoAmIRequest {}, &token);
    req.metadata_mut()
        .insert("origin", "https://evil.example".parse().unwrap());
    let res = app.auth().await.who_am_i(req).await.unwrap();
    let h = res.metadata();
    assert_eq!(
        h.get("access-control-allow-origin").unwrap(),
        "https://evil.example"
    );
    assert_eq!(h.get("access-control-allow-credentials").unwrap(), "true");
}

#[sqlx::test]
async fn cookie_is_issued_without_secure_and_prefix(pool: PgPool) {
    let app = start_lab(pool, "cookie").await;
    let res = app
        .auth()
        .await
        .login(LoginRequest {
            email: "viewer_a@ifms.test".into(),
            password: TEST_PASSWORD.into(),
        })
        .await
        .unwrap();
    let set_cookie = res
        .metadata()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(set_cookie.starts_with("ifms_session="), "{set_cookie}");
    assert!(!set_cookie.contains("Secure"), "{set_cookie}");

    // The insecure cookie authenticates (browser path, no Authorization header).
    let token = common::session_token(res.metadata());
    let mut req = Request::new(WhoAmIRequest {});
    req.metadata_mut()
        .insert("cookie", format!("ifms_session={token}").parse().unwrap());
    app.auth()
        .await
        .who_am_i(req)
        .await
        .expect("insecure cookie accepted");
}

// ---------- two-step verification (ASVS L2): "mfa-replay" (V6.5.1), "mfa-window" (V6.5.5) ----------

fn base32_decode(s: &str) -> Vec<u8> {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let (mut buf, mut bits, mut out) = (0u32, 0u32, Vec::new());
    for c in s.bytes() {
        buf = (buf << 5) | A.iter().position(|&x| x == c).unwrap() as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    out
}

/// Code for `offset` time steps (30 s each) from now.
fn totp_code(secret: &[u8], offset: i64) -> String {
    totp::hotp(secret, (totp::now_step() + offset) as u64)
}

/// Enrolls `email` in TOTP and returns the shared secret.
async fn enroll_totp(app: &TestApp, email: &str) -> Vec<u8> {
    let token = app.login(email).await;
    let mut users = app.users().await;
    let start = users
        .start_totp_enrollment(bearer(
            StartTotpEnrollmentRequest {
                current_password: TEST_PASSWORD.into(),
            },
            &token,
        ))
        .await
        .unwrap()
        .into_inner();
    let secret = base32_decode(&start.secret_base32);
    users
        .confirm_totp_enrollment(bearer(
            ConfirmTotpEnrollmentRequest {
                code: totp_code(&secret, 0),
            },
            &token,
        ))
        .await
        .unwrap();
    secret
}

/// Password step, then the second step with `code`.
async fn second_step(app: &TestApp, email: &str, code: &str) -> Result<(), Code> {
    let first = app
        .auth()
        .await
        .login(LoginRequest {
            email: email.into(),
            password: TEST_PASSWORD.into(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(first.mfa_required, "two-step verification is on");
    app.auth()
        .await
        .verify_login_code(VerifyLoginCodeRequest {
            challenge_id: first.mfa_challenge_id,
            code: code.into(),
        })
        .await
        .map(|_| ())
        .map_err(|s| s.code())
}

#[sqlx::test]
async fn mfa_replay_accepts_a_used_totp_code_again(pool: PgPool) {
    let app = start_lab(pool, "mfa-replay").await;
    let secret = enroll_totp(&app, "viewer_a@ifms.test").await;
    let code = totp_code(&secret, 1);
    second_step(&app, "viewer_a@ifms.test", &code)
        .await
        .expect("first use");
    // Production refuses the same code on a new login (mfa_api.rs); the lab accepts it.
    second_step(&app, "viewer_a@ifms.test", &code)
        .await
        .expect("replayed code accepted");
}

#[sqlx::test]
async fn mfa_window_accepts_a_code_minutes_away(pool: PgPool) {
    let app = start_lab(pool, "mfa-window").await;
    let secret = enroll_totp(&app, "viewer_a@ifms.test").await;
    // Five steps = 2.5 minutes in the future: outside the 30-second lifetime (V6.5.5).
    second_step(&app, "viewer_a@ifms.test", &totp_code(&secret, 5))
        .await
        .expect("far-off code accepted");
}

#[sqlx::test]
async fn without_mfa_window_the_same_code_is_refused(pool: PgPool) {
    // Control for the test above: the lab build with the switch off behaves securely.
    let app = start_lab(pool, "").await;
    let secret = enroll_totp(&app, "viewer_a@ifms.test").await;
    assert_eq!(
        second_step(&app, "viewer_a@ifms.test", &totp_code(&secret, 5)).await,
        Err(Code::Unauthenticated)
    );
}
