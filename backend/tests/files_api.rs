//! Integration tests for document upload/download (FileService): type and content checks,
//! size limit, role permissions and tenant isolation.

mod common;

use common::{TestApp, bearer, start};
use ifms_backend::proto::v1::{
    DeleteFileRequest, DownloadFileRequest, ListFilesRequest, UploadFileRequest,
};
use sqlx::PgPool;
use tonic::Code;

const PDF: &[u8] = b"%PDF-1.7\n% test document\n";

async fn upload(app: &TestApp, token: &str, name: &str, content: &[u8]) -> Result<String, Code> {
    app.files()
        .await
        .upload_file(bearer(
            UploadFileRequest {
                name: name.into(),
                content_type: "application/octet-stream".into(),
                content: content.to_vec(),
            },
            token,
        ))
        .await
        .map(|r| r.into_inner().file.unwrap().id)
        .map_err(|s| s.code())
}

#[sqlx::test]
async fn upload_checks_name_type_content_and_size(pool: PgPool) {
    let app = start(pool).await;
    let operator = app.login("operator_a@ifms.test").await;

    let id = upload(&app, &operator, "invoice.PDF", PDF).await.unwrap();
    let down = app
        .files()
        .await
        .download_file(bearer(DownloadFileRequest { id }, &operator))
        .await
        .unwrap()
        .into_inner();
    let info = down.file.unwrap();
    assert_eq!(down.content, PDF);
    assert_eq!(info.name, "invoice.PDF");
    // The server derives the type; the client-supplied one is ignored.
    assert_eq!(info.content_type, "application/pdf");
    assert_eq!(info.sha256.len(), 64);
    assert_eq!(info.uploaded_by_email, "operator_a@ifms.test");

    for (name, content) in [
        ("tool.exe", PDF),                              // extension not allowed
        ("fake.pdf", b"MZ\x90\x00 not a pdf" as &[u8]), // content does not match
        ("../escape.pdf", PDF),                         // path in name
        (".hidden.pdf", PDF),
        ("empty.pdf", b"" as &[u8]),
    ] {
        assert_eq!(
            upload(&app, &operator, name, content).await.unwrap_err(),
            Code::InvalidArgument,
            "{name}"
        );
    }
    let mut big = PDF.to_vec();
    big.resize(5 * 1024 * 1024 + 1, b' ');
    assert_eq!(
        upload(&app, &operator, "big.pdf", &big).await.unwrap_err(),
        Code::InvalidArgument
    );
    // The content is stored under a random key, never under the client name.
    let keys: Vec<String> = sqlx::query_scalar("SELECT storage_key FROM files")
        .fetch_all(&app.pool)
        .await
        .unwrap();
    assert_eq!(keys.len(), 1);
    assert!(uuid::Uuid::parse_str(&keys[0]).is_ok());
}

#[sqlx::test]
async fn roles_and_tenants_are_enforced(pool: PgPool) {
    let app = start(pool).await;
    let operator_a = app.login("operator_a@ifms.test").await;
    let viewer_a = app.login("viewer_a@ifms.test").await;
    let admin_a = app.login("admin_a@ifms.test").await;
    let admin_b = app.login("admin_b@ifms.test").await;

    let id = upload(&app, &operator_a, "notes.txt", b"delivery at 10:00\n")
        .await
        .unwrap();
    assert_eq!(
        upload(&app, &viewer_a, "v.txt", b"x").await.unwrap_err(),
        Code::PermissionDenied
    );

    // Viewer of the same organization can list and download.
    let listed = app
        .files()
        .await
        .list_files(bearer(ListFilesRequest::default(), &viewer_a))
        .await
        .unwrap()
        .into_inner()
        .files;
    assert_eq!(listed.len(), 1);
    // Another organization sees nothing and gets NOT_FOUND for the id.
    let listed_b = app
        .files()
        .await
        .list_files(bearer(ListFilesRequest::default(), &admin_b))
        .await
        .unwrap()
        .into_inner()
        .files;
    assert!(listed_b.is_empty());
    let err = app
        .files()
        .await
        .download_file(bearer(DownloadFileRequest { id: id.clone() }, &admin_b))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::NotFound);

    // Only an admin of the owning organization may delete.
    let del = |token: String, id: String| {
        let app = &app;
        async move {
            app.files()
                .await
                .delete_file(bearer(DeleteFileRequest { id }, &token))
                .await
        }
    };
    assert_eq!(
        del(operator_a.clone(), id.clone())
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    assert_eq!(
        del(admin_b, id.clone()).await.unwrap_err().code(),
        Code::NotFound
    );
    del(admin_a, id.clone()).await.unwrap();
    let err = app
        .files()
        .await
        .download_file(bearer(DownloadFileRequest { id }, &viewer_a))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::NotFound);
}
