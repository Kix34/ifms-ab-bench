//! Self-registration of a new organization confirmed by an e-mailed one-time code
//! (ASVS 5.0.0 V6.5.1–V6.5.5 for the code, V6.3.8: registration does not reveal existing
//! accounts). Nothing is created before the code is confirmed.

mod common;

use common::{bearer, start, start_without_mail};
use ifms_backend::proto::v1::{
    ConfirmRegistrationRequest, ListProductsRequest, RegisterRequest, WhoAmIRequest,
};
use sqlx::PgPool;
use tonic::Code;

const ADMIN_A: &str = "admin_a@ifms.test";

fn registration(org: &str, email: &str) -> RegisterRequest {
    RegisterRequest {
        organization_name: org.into(),
        display_name: "New Owner".into(),
        email: email.into(),
        password: "a brand new owner passphrase".into(),
    }
}

#[sqlx::test]
async fn self_registration_creates_an_isolated_organization(pool: PgPool) {
    let app = start(pool).await;
    let mut auth = app.auth().await;
    let r = auth
        .register(registration("Company C", "Owner@New.Example"))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(r.masked_email, "o***@new.example");
    // Nothing exists before the code is confirmed.
    assert!(
        app.try_login_with("owner@new.example", "a brand new owner passphrase")
            .await
            .is_err()
    );

    let code = app.last_code("owner@new.example");
    auth.confirm_registration(ConfirmRegistrationRequest {
        challenge_id: r.challenge_id.clone(),
        code: code.clone(),
    })
    .await
    .unwrap();
    // Single use.
    assert_eq!(
        auth.confirm_registration(ConfirmRegistrationRequest {
            challenge_id: r.challenge_id,
            code
        })
        .await
        .unwrap_err()
        .code(),
        Code::Unauthenticated
    );

    let token = app
        .try_login_with("owner@new.example", "a brand new owner passphrase")
        .await
        .unwrap();
    let me = auth
        .who_am_i(bearer(WhoAmIRequest {}, &token))
        .await
        .unwrap()
        .into_inner()
        .user
        .unwrap();
    assert_eq!(me.organization_name, "Company C");
    assert!(
        me.permissions.iter().any(|p| p == "users:manage"),
        "first user is the administrator"
    );
    assert!(!me.must_change_password);
    let products = app
        .products()
        .await
        .list_products(bearer(ListProductsRequest::default(), &token))
        .await
        .unwrap()
        .into_inner();
    assert!(
        products.products.is_empty(),
        "a new organization sees no foreign data"
    );
}

#[sqlx::test]
async fn registration_does_not_reveal_existing_accounts(pool: PgPool) {
    let app = start(pool).await;
    let mut auth = app.auth().await;
    let r = auth
        .register(registration("Company D", ADMIN_A))
        .await
        .expect("same response as for a new e-mail")
        .into_inner();
    assert_eq!(r.masked_email, "a***@ifms.test");
    let notice = app.mail.sent().into_iter().last().unwrap();
    assert_eq!(notice.to, ADMIN_A);
    assert!(
        !notice.body.contains("code: "),
        "the owner gets a notice, not a code"
    );
    // Guessing a code for the decoy request never creates anything.
    let err = auth
        .confirm_registration(ConfirmRegistrationRequest {
            challenge_id: r.challenge_id,
            code: "000000".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::Unauthenticated);
    let orgs: i64 =
        sqlx::query_scalar("SELECT count(*) FROM organizations WHERE name = 'Company D'")
            .fetch_one(&app.pool)
            .await
            .unwrap();
    assert_eq!(orgs, 0);
}

#[sqlx::test]
async fn registration_validates_input(pool: PgPool) {
    let app = start(pool).await;
    let mut auth = app.auth().await;
    let taken = auth
        .register(registration("company a", "x@new.example"))
        .await
        .unwrap_err();
    assert_eq!(taken.code(), Code::AlreadyExists);
    let mut weak = registration("Company E", "y@new.example");
    weak.password = "q1w2e3r4t5y6".into();
    assert_eq!(
        auth.register(weak).await.unwrap_err().code(),
        Code::InvalidArgument
    );
    let bad_mail = auth
        .register(registration("Company F", "not-an-email"))
        .await
        .unwrap_err();
    assert_eq!(bad_mail.code(), Code::InvalidArgument);
}

#[sqlx::test]
async fn registration_is_off_without_mail(pool: PgPool) {
    let app = start_without_mail(pool).await;
    let err = app
        .auth()
        .await
        .register(registration("Company G", "z@new.example"))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::Unavailable);
}
