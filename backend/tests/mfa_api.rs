//! Two-step verification with an authenticator app (TOTP, RFC 6238) and recovery codes
//! (ASVS 5.0.0 V6.3.3, V6.5.1–V6.5.5, V6.6.2, V6.6.3): the password alone gives no session,
//! enrolment needs the password and a valid code, codes are single-use, challenges are bound
//! to their login and limited in time and attempts, secrets are stored sealed, recovery
//! codes work once, removal needs the second factor (or an administrator of the tenant).

mod common;

use common::{TEST_PASSWORD, TestApp, bearer, session_token, start, start_without_totp};
use ifms_backend::auth::totp;
use ifms_backend::proto::v1::{
    ConfirmTotpEnrollmentRequest, DisableTotpRequest, LoginRequest, LoginResponse,
    ResetUserMfaRequest, StartTotpEnrollmentRequest, VerifyLoginCodeRequest, WhoAmIRequest,
};
use sqlx::PgPool;
use tonic::{Code, Response};

const ADMIN_A: &str = "admin_a@ifms.test";
const VIEWER_A: &str = "viewer_a@ifms.test";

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

/// Code for `offset` steps from now (+1 is still accepted and newer than a code just used).
fn code(secret: &[u8], offset: i64) -> String {
    totp::hotp(secret, (totp::now_step() + offset) as u64)
}

struct Enrolled {
    token: String,
    secret: Vec<u8>,
    recovery: Vec<String>,
}

async fn enroll(app: &TestApp, email: &str) -> Enrolled {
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
    let recovery = users
        .confirm_totp_enrollment(bearer(
            ConfirmTotpEnrollmentRequest {
                code: code(&secret, 0),
            },
            &token,
        ))
        .await
        .unwrap()
        .into_inner()
        .recovery_codes;
    Enrolled {
        token,
        secret,
        recovery,
    }
}

async fn password_step(
    app: &TestApp,
    email: &str,
) -> Result<Response<LoginResponse>, tonic::Status> {
    app.auth()
        .await
        .login(LoginRequest {
            email: email.into(),
            password: TEST_PASSWORD.into(),
        })
        .await
}

async fn challenge(app: &TestApp, email: &str) -> String {
    let r = password_step(app, email).await.unwrap().into_inner();
    assert!(r.mfa_required);
    r.mfa_challenge_id
}

async fn verify(
    app: &TestApp,
    challenge: &str,
    code: &str,
) -> Result<Response<LoginResponse>, tonic::Status> {
    app.auth()
        .await
        .verify_login_code(VerifyLoginCodeRequest {
            challenge_id: challenge.into(),
            code: code.into(),
        })
        .await
}

fn wrong(c: &str) -> String {
    format!("{:06}", (c.parse::<u32>().unwrap() + 1) % 1_000_000)
}

#[sqlx::test]
async fn enrolment_needs_the_password_and_a_valid_code(pool: PgPool) {
    let app = start(pool).await;
    let token = app.login(VIEWER_A).await;
    let mut users = app.users().await;

    let bad = users
        .start_totp_enrollment(bearer(
            StartTotpEnrollmentRequest {
                current_password: "wrong-password-x".into(),
            },
            &token,
        ))
        .await
        .unwrap_err();
    assert_eq!(bad.code(), Code::InvalidArgument);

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
    assert!(
        start
            .otpauth_uri
            .starts_with("otpauth://totp/IFMS:viewer_a@ifms.test?secret=")
    );
    assert!(start.qr_svg.contains("<svg"));
    let secret = base32_decode(&start.secret_base32);
    assert_eq!(secret.len(), 20, "160-bit secret");

    let wrong_code = users
        .confirm_totp_enrollment(bearer(
            ConfirmTotpEnrollmentRequest {
                code: wrong(&code(&secret, 0)),
            },
            &token,
        ))
        .await
        .unwrap_err();
    assert_eq!(wrong_code.code(), Code::InvalidArgument);
    assert!(
        !password_step(&app, VIEWER_A)
            .await
            .unwrap()
            .into_inner()
            .mfa_required,
        "not active before a valid code"
    );

    let codes = users
        .confirm_totp_enrollment(bearer(
            ConfirmTotpEnrollmentRequest {
                code: code(&secret, 0),
            },
            &token,
        ))
        .await
        .unwrap()
        .into_inner()
        .recovery_codes;
    assert_eq!(codes.len(), 10);
    let mut unique = codes.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), 10);

    // Sealed at rest: neither the raw secret nor its base32 form is in the database.
    let (sealed, hashes): (Vec<u8>, Vec<String>) = (
        sqlx::query_scalar("SELECT totp_secret FROM users WHERE email = $1")
            .bind(VIEWER_A)
            .fetch_one(&app.pool)
            .await
            .unwrap(),
        sqlx::query_scalar("SELECT code_hash FROM recovery_codes")
            .fetch_all(&app.pool)
            .await
            .unwrap(),
    );
    assert!(!sealed.windows(secret.len()).any(|w| w == secret.as_slice()));
    assert!(!String::from_utf8_lossy(&sealed).contains(&start.secret_base32));
    assert!(hashes.iter().all(|h| h.starts_with("$argon2id$")));
    assert!(
        hashes
            .iter()
            .all(|h| codes.iter().all(|c| !h.contains(c.as_str())))
    );
}

#[sqlx::test]
async fn password_alone_gives_no_session_and_codes_work_once(pool: PgPool) {
    let app = start(pool).await;
    let e = enroll(&app, ADMIN_A).await;

    let res = password_step(&app, ADMIN_A).await.unwrap();
    assert!(
        res.metadata().get("set-cookie").is_none(),
        "no session before the second factor"
    );
    let body = res.into_inner();
    assert!(body.mfa_required && body.user.is_none());

    let next = code(&e.secret, 1);
    assert_eq!(
        verify(&app, &body.mfa_challenge_id, &wrong(&next))
            .await
            .unwrap_err()
            .code(),
        Code::Unauthenticated
    );
    let ok = verify(&app, &body.mfa_challenge_id, &next).await.unwrap();
    let token = session_token(ok.metadata());
    let me = app
        .auth()
        .await
        .who_am_i(bearer(WhoAmIRequest {}, &token))
        .await
        .unwrap()
        .into_inner();
    assert!(me.user.unwrap().mfa_enabled);

    // V6.5.1: the same code is refused on a new login (replay), and a used challenge is dead.
    let again = challenge(&app, ADMIN_A).await;
    assert_eq!(
        verify(&app, &again, &next).await.unwrap_err().code(),
        Code::Unauthenticated
    );
    assert_eq!(
        verify(&app, &body.mfa_challenge_id, &next)
            .await
            .unwrap_err()
            .code(),
        Code::Unauthenticated
    );
}

#[sqlx::test]
async fn challenge_dies_after_five_wrong_codes(pool: PgPool) {
    let app = start(pool).await;
    let e = enroll(&app, ADMIN_A).await;
    let c = challenge(&app, ADMIN_A).await;
    let valid = code(&e.secret, 1);
    for _ in 0..5 {
        verify(&app, &c, &wrong(&valid)).await.unwrap_err();
    }
    assert_eq!(
        verify(&app, &c, &valid).await.unwrap_err().code(),
        Code::Unauthenticated
    );
    // Control: the same code is valid on a fresh challenge.
    let fresh = challenge(&app, ADMIN_A).await;
    verify(&app, &fresh, &valid).await.unwrap();
}

#[sqlx::test]
async fn wrong_codes_are_limited_across_logins(pool: PgPool) {
    let app = start(pool).await;
    let e = enroll(&app, ADMIN_A).await;
    let bad = wrong(&code(&e.secret, 1));
    for _ in 0..2 {
        let c = challenge(&app, ADMIN_A).await;
        for _ in 0..5 {
            verify(&app, &c, &bad).await.unwrap_err();
        }
    }
    let err = password_step(&app, ADMIN_A).await.unwrap_err();
    assert_eq!(err.code(), Code::ResourceExhausted);
}

#[sqlx::test]
async fn expired_challenge_is_rejected(pool: PgPool) {
    let app = start(pool).await;
    let e = enroll(&app, ADMIN_A).await;
    let c = challenge(&app, ADMIN_A).await;
    sqlx::query("UPDATE login_challenges SET expires_at = now() - interval '1 second'")
        .execute(&app.pool)
        .await
        .unwrap();
    assert_eq!(
        verify(&app, &c, &code(&e.secret, 1))
            .await
            .unwrap_err()
            .code(),
        Code::Unauthenticated
    );
}

#[sqlx::test]
async fn recovery_code_works_once_and_notifies(pool: PgPool) {
    let app = start(pool).await;
    let e = enroll(&app, ADMIN_A).await;
    let rc = e.recovery[0].to_uppercase().replace('-', " "); // typed loosely by a user
    let c = challenge(&app, ADMIN_A).await;
    verify(&app, &c, &rc).await.unwrap();
    let notice = app.mail.sent().into_iter().last().unwrap();
    assert!(notice.subject.contains("recovery code"));
    assert!(notice.body.contains("9 recovery codes are left"));
    let c2 = challenge(&app, ADMIN_A).await;
    assert_eq!(
        verify(&app, &c2, &e.recovery[0]).await.unwrap_err().code(),
        Code::Unauthenticated
    );
    verify(&app, &c2, &e.recovery[1]).await.unwrap();
}

#[sqlx::test]
async fn sealed_secret_does_not_work_for_another_account(pool: PgPool) {
    let app = start(pool).await;
    let e = enroll(&app, VIEWER_A).await;
    // An attacker with database write access copies the viewer's sealed secret to the admin.
    sqlx::query(
        "UPDATE users SET totp_secret = (SELECT totp_secret FROM users WHERE email = $1),
                mfa_enabled = true WHERE email = $2",
    )
    .bind(VIEWER_A)
    .bind(ADMIN_A)
    .execute(&app.pool)
    .await
    .unwrap();
    let c = challenge(&app, ADMIN_A).await;
    assert_eq!(
        verify(&app, &c, &code(&e.secret, 1))
            .await
            .unwrap_err()
            .code(),
        Code::Unauthenticated
    );
}

#[sqlx::test]
async fn disabling_needs_the_password_and_the_second_factor(pool: PgPool) {
    let app = start(pool).await;
    let e = enroll(&app, VIEWER_A).await;
    let mut users = app.users().await;
    let no_code = users
        .disable_totp(bearer(
            DisableTotpRequest {
                current_password: TEST_PASSWORD.into(),
                code: String::new(),
            },
            &e.token,
        ))
        .await
        .unwrap_err();
    assert_eq!(no_code.code(), Code::InvalidArgument);
    let no_password = users
        .disable_totp(bearer(
            DisableTotpRequest {
                current_password: "wrong-password-x".into(),
                code: code(&e.secret, 1),
            },
            &e.token,
        ))
        .await
        .unwrap_err();
    assert_eq!(no_password.code(), Code::InvalidArgument);
    users
        .disable_totp(bearer(
            DisableTotpRequest {
                current_password: TEST_PASSWORD.into(),
                code: e.recovery[0].clone(),
            },
            &e.token,
        ))
        .await
        .unwrap();
    assert!(
        !password_step(&app, VIEWER_A)
            .await
            .unwrap()
            .into_inner()
            .mfa_required
    );
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM recovery_codes")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!(left, 0);
    assert!(
        app.mail
            .sent()
            .into_iter()
            .last()
            .unwrap()
            .subject
            .contains("turned off")
    );
}

#[sqlx::test]
async fn admin_reset_is_limited_to_the_own_organization(pool: PgPool) {
    let app = start(pool).await;
    enroll(&app, VIEWER_A).await;
    let viewer_id = app.a.viewer.to_string();
    let mut users = app.users().await;

    let foreign_admin = app.login("admin_b@ifms.test").await;
    let err = users
        .reset_user_mfa(bearer(
            ResetUserMfaRequest {
                user_id: viewer_id.clone(),
            },
            &foreign_admin,
        ))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::NotFound);

    let operator = app.login("operator_a@ifms.test").await;
    let err = users
        .reset_user_mfa(bearer(
            ResetUserMfaRequest {
                user_id: viewer_id.clone(),
            },
            &operator,
        ))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied);
    assert!(
        password_step(&app, VIEWER_A)
            .await
            .unwrap()
            .into_inner()
            .mfa_required
    );

    let admin = app.login(ADMIN_A).await;
    users
        .reset_user_mfa(bearer(ResetUserMfaRequest { user_id: viewer_id }, &admin))
        .await
        .unwrap();
    assert!(
        !password_step(&app, VIEWER_A)
            .await
            .unwrap()
            .into_inner()
            .mfa_required
    );
}

#[sqlx::test]
async fn totp_fails_closed_without_the_key(pool: PgPool) {
    let app = start_without_totp(pool).await;
    let token = app.login(VIEWER_A).await;
    let err = app
        .users()
        .await
        .start_totp_enrollment(bearer(
            StartTotpEnrollmentRequest {
                current_password: TEST_PASSWORD.into(),
            },
            &token,
        ))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::Unavailable);
    // An account that has the factor cannot log in with the password alone.
    sqlx::query("UPDATE users SET totp_secret = '\\x00', mfa_enabled = true WHERE email = $1")
        .bind(ADMIN_A)
        .execute(&app.pool)
        .await
        .unwrap();
    assert_eq!(
        password_step(&app, ADMIN_A).await.unwrap_err().code(),
        Code::Unavailable
    );
}
