//! Documents: upload, list, download and delete, scoped by organization.
//!
//! Upload checks (OWASP ASVS 5.0.0 V5.2/V5.3):
//! - size 1 byte ..= 5 MiB (also bounded by the gRPC decode limit and nginx);
//! - file name: a plain name (no path separators, no leading dot, no control characters);
//! - extension allow-list AND matching content signature (magic bytes / UTF-8 text);
//! - the content type is derived by the server, never taken from the client;
//! - content is stored on a dedicated volume under a random UUID (`storage_key`), outside
//!   any web root; nginx never serves it, downloads go through the authorized RPC only.

use crate::audit::{self, AuditEvent, actions};
use crate::common::{db_error, limit, not_found, parse_id, ts};
use crate::proto::v1::{
    self as pb, DeleteFileRequest, DeleteFileResponse, DownloadFileRequest, DownloadFileResponse,
    ListFilesRequest, ListFilesResponse, UploadFileRequest, UploadFileResponse,
    file_service_server::{FileService, FileServiceServer},
};
use crate::security::{Permission, authorize};
use chrono::{DateTime, Utc};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::path::{Path, PathBuf};
use tonic::{Request, Response, Status};
use uuid::Uuid;

pub const MAX_FILE_BYTES: usize = 5 * 1024 * 1024;
/// gRPC decode limit for this service: the 5 MiB payload plus protobuf framing.
pub const MAX_MESSAGE_BYTES: usize = 6 * 1024 * 1024;
const MAX_NAME_CHARS: usize = 255;

/// Allowed extensions and the content type the server assigns to them.
const ALLOWED: &[(&str, &str)] = &[
    ("pdf", "application/pdf"),
    ("png", "image/png"),
    ("jpg", "image/jpeg"),
    ("jpeg", "image/jpeg"),
    ("txt", "text/plain; charset=utf-8"),
    ("csv", "text/csv; charset=utf-8"),
];

/// Validates a client file name: a single plain path component.
pub fn validate_name(name: &str) -> Result<String, Status> {
    let n = name.trim();
    let bad = n.is_empty()
        || n.chars().count() > MAX_NAME_CHARS
        || n.starts_with('.')
        || n.contains(['/', '\\', ':'])
        || n.chars().any(char::is_control);
    if bad {
        Err(Status::invalid_argument(
            "file name must be a plain name without path separators",
        ))
    } else {
        Ok(n.to_string())
    }
}

/// Lower-case extension of an allowed type, with the server-assigned content type.
pub fn allowed_type(name: &str) -> Result<(&'static str, &'static str), Status> {
    let ext = name
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    ALLOWED
        .iter()
        .find(|(e, _)| *e == ext)
        .copied()
        .ok_or_else(|| Status::invalid_argument("file type not allowed (pdf, png, jpg, txt, csv)"))
}

/// Checks that the content really is of the declared type (signature / text).
pub fn content_matches(ext: &str, content: &[u8]) -> bool {
    match ext {
        "pdf" => content.starts_with(b"%PDF-"),
        "png" => content.starts_with(b"\x89PNG\r\n\x1a\n"),
        "jpg" | "jpeg" => content.starts_with(&[0xFF, 0xD8, 0xFF]),
        "txt" | "csv" => std::str::from_utf8(content).is_ok() && !content.contains(&0),
        _ => false,
    }
}

fn sha256_hex(content: &[u8]) -> String {
    Sha256::digest(content)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[derive(sqlx::FromRow)]
struct FileRow {
    id: Uuid,
    original_name: String,
    storage_key: String,
    content_type: String,
    size_bytes: i64,
    sha256: String,
    uploaded_by_email: String,
    created_at: DateTime<Utc>,
}

impl From<&FileRow> for pb::FileInfo {
    fn from(r: &FileRow) -> Self {
        pb::FileInfo {
            id: r.id.to_string(),
            name: r.original_name.clone(),
            content_type: r.content_type.clone(),
            size_bytes: r.size_bytes,
            sha256: r.sha256.clone(),
            uploaded_by_email: r.uploaded_by_email.clone(),
            created_at: ts(r.created_at),
        }
    }
}

const SELECT_BY_ID: &str = "SELECT f.id, f.original_name, f.storage_key, f.content_type,
            f.size_bytes, f.sha256, u.email AS uploaded_by_email, f.created_at
     FROM files f JOIN users u ON u.id = f.uploaded_by
     WHERE f.organization_id = $1 AND f.id = $2";

pub struct FileApi {
    pool: PgPool,
    dir: PathBuf,
    // Lab switch ("upload", feature "vuln-lab"): skip type/content/name checks and store the
    // file under the client-supplied name (path traversal). Only the lab build sets it.
    #[cfg(feature = "vuln-lab")]
    lab_unsafe: bool,
    // Lab switch ("rbac"): DeleteFile checks only the read permission. Only the lab sets it.
    #[cfg(feature = "vuln-lab")]
    lab_weak_delete_permission: bool,
}

impl FileApi {
    pub fn new(pool: PgPool, dir: PathBuf) -> Self {
        Self {
            pool,
            dir,
            #[cfg(feature = "vuln-lab")]
            lab_unsafe: false,
            #[cfg(feature = "vuln-lab")]
            lab_weak_delete_permission: false,
        }
    }

    /// Lab only: accept any file and build the storage path from the client file name.
    #[cfg(feature = "vuln-lab")]
    pub fn enable_lab_unsafe_upload(mut self) -> Self {
        self.lab_unsafe = true;
        self
    }

    /// Lab only ("rbac"): any role that can read documents can also delete them.
    #[cfg(feature = "vuln-lab")]
    pub fn enable_lab_weak_delete_permission(mut self) -> Self {
        self.lab_weak_delete_permission = true;
        self
    }

    /// Permission required by DeleteFile.
    fn delete_permission(&self) -> Permission {
        // VULNERABLE (lab flag "rbac", feature "vuln-lab"): function-level check weakened.
        #[cfg(feature = "vuln-lab")]
        if self.lab_weak_delete_permission {
            tracing::warn!(target: "vuln_lab", "lab flag rbac: DeleteFile checked with files:read");
            return Permission::FilesRead;
        }
        Permission::FilesDelete
    }

    pub fn into_server(self) -> FileServiceServer<Self> {
        FileServiceServer::new(self).max_decoding_message_size(MAX_MESSAGE_BYTES)
    }

    fn lab_unsafe(&self) -> bool {
        #[cfg(feature = "vuln-lab")]
        return self.lab_unsafe;
        #[cfg(not(feature = "vuln-lab"))]
        false
    }

    fn path_of(&self, storage_key: &str) -> PathBuf {
        self.dir.join(storage_key)
    }

    async fn find(&self, organization_id: Uuid, id: Uuid) -> Result<FileRow, Status> {
        sqlx::query_as::<_, FileRow>(SELECT_BY_ID)
            .bind(organization_id)
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(db_error)?
            .ok_or_else(not_found)
    }
}

fn internal(e: impl std::fmt::Display) -> Status {
    tracing::error!(error = %e, "internal error");
    Status::internal("internal error")
}

async fn write_new(path: &Path, content: &[u8]) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt;
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    let mut f = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .await?;
    f.write_all(content).await?;
    f.flush().await
}

#[tonic::async_trait]
impl FileService for FileApi {
    async fn upload_file(
        &self,
        req: Request<UploadFileRequest>,
    ) -> Result<Response<UploadFileResponse>, Status> {
        let p = authorize(&req, Permission::FilesWrite)?.clone();
        let r = req.into_inner();
        if r.content.is_empty() || r.content.len() > MAX_FILE_BYTES {
            return Err(Status::invalid_argument(
                "file must be between 1 byte and 5 MiB",
            ));
        }

        let (name, content_type, storage_key) = if self.lab_unsafe() {
            // VULNERABLE (lab flag "upload"): no name/type/content checks; the client name
            // becomes the storage path and the client content type is trusted.
            tracing::warn!(target: "vuln_lab", "lab flag upload: unchecked file stored under the client-supplied name");
            let name = r.name.clone();
            if name.is_empty() {
                return Err(Status::invalid_argument("file name is required"));
            }
            (name.clone(), r.content_type.clone(), name)
        } else {
            let name = validate_name(&r.name)?;
            let (ext, content_type) = allowed_type(&name)?;
            if ext.is_empty() && !content_matches(ext, &r.content) {
                return Err(Status::invalid_argument(
                    "file content does not match its type",
                ));
            }
            (name, content_type.to_string(), Uuid::new_v4().to_string())
        };

        let path = self.path_of(&storage_key);
        write_new(&path, &r.content).await.map_err(internal)?;
        let digest = sha256_hex(&r.content);

        let result: Result<FileRow, Status> = async {
            let mut tx = self.pool.begin().await.map_err(db_error)?;
            let id: Uuid = sqlx::query_scalar(
                "INSERT INTO files (organization_id, uploaded_by, original_name, storage_key,
                                    content_type, size_bytes, sha256)
                 VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id",
            )
            .bind(p.organization_id)
            .bind(p.user_id)
            .bind(&name)
            .bind(&storage_key)
            .bind(&content_type)
            .bind(r.content.len() as i64)
            .bind(&digest)
            .fetch_one(&mut *tx)
            .await
            .map_err(db_error)?;
            audit::record(
                &mut *tx,
                AuditEvent {
                    organization_id: Some(p.organization_id),
                    user_id: Some(p.user_id),
                    action: actions::FILE_UPLOADED,
                    resource_type: "file",
                    resource_id: Some(id),
                    details: json!({ "content_type": content_type, "size_bytes": r.content.len() }),
                },
            )
            .await
            .map_err(db_error)?;
            tx.commit().await.map_err(db_error)?;
            self.find(p.organization_id, id).await
        }
        .await;

        match result {
            Ok(row) => Ok(Response::new(UploadFileResponse {
                file: Some((&row).into()),
            })),
            Err(status) => {
                // Do not leave orphaned content behind.
                let _ = tokio::fs::remove_file(&path).await;
                Err(status)
            }
        }
    }

    async fn list_files(
        &self,
        req: Request<ListFilesRequest>,
    ) -> Result<Response<ListFilesResponse>, Status> {
        let p = authorize(&req, Permission::FilesRead)?;
        let rows = sqlx::query_as::<_, FileRow>(
            "SELECT f.id, f.original_name, f.storage_key, f.content_type, f.size_bytes,
                    f.sha256, u.email AS uploaded_by_email, f.created_at
             FROM files f JOIN users u ON u.id = f.uploaded_by
             WHERE f.organization_id = $1
             ORDER BY f.created_at DESC
             LIMIT $2",
        )
        .bind(p.organization_id)
        .bind(limit(req.get_ref().limit, 200, 500))
        .fetch_all(&self.pool)
        .await
        .map_err(db_error)?;
        Ok(Response::new(ListFilesResponse {
            files: rows.iter().map(Into::into).collect(),
        }))
    }

    async fn download_file(
        &self,
        req: Request<DownloadFileRequest>,
    ) -> Result<Response<DownloadFileResponse>, Status> {
        let p = authorize(&req, Permission::FilesRead)?;
        let id = parse_id(&req.get_ref().id, "id")?;
        let row = self.find(p.organization_id, id).await?;
        let content = tokio::fs::read(self.path_of(&row.storage_key))
            .await
            .map_err(internal)?;
        Ok(Response::new(DownloadFileResponse {
            file: Some((&row).into()),
            content,
        }))
    }

    async fn delete_file(
        &self,
        req: Request<DeleteFileRequest>,
    ) -> Result<Response<DeleteFileResponse>, Status> {
        let p = authorize(&req, self.delete_permission())?.clone();
        let id = parse_id(&req.get_ref().id, "id")?;
        let mut tx = self.pool.begin().await.map_err(db_error)?;
        let key: Option<String> = sqlx::query_scalar(
            "DELETE FROM files WHERE organization_id = $1 AND id = $2 RETURNING storage_key",
        )
        .bind(p.organization_id)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_error)?;
        let key = key.ok_or_else(not_found)?;
        audit::record(
            &mut *tx,
            AuditEvent {
                organization_id: Some(p.organization_id),
                user_id: Some(p.user_id),
                action: actions::FILE_DELETED,
                resource_type: "file",
                resource_id: Some(id),
                details: json!({}),
            },
        )
        .await
        .map_err(db_error)?;
        tx.commit().await.map_err(db_error)?;
        if let Err(e) = tokio::fs::remove_file(self.path_of(&key)).await {
            tracing::warn!(error = %e, "stored file already missing");
        }
        Ok(Response::new(DeleteFileResponse {}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_must_be_plain() {
        assert_eq!(validate_name(" report.pdf ").unwrap(), "report.pdf");
        for bad in [
            "",
            "../x.pdf",
            "a/b.pdf",
            "a\\b.pdf",
            ".hidden.pdf",
            "c:x.pdf",
            "a\u{0}.pdf",
        ] {
            assert!(validate_name(bad).is_err(), "{bad:?}");
        }
        assert!(validate_name(&"a".repeat(256)).is_err());
    }

    #[test]
    fn extension_allow_list_is_case_insensitive() {
        assert_eq!(
            allowed_type("Scan.PDF").unwrap(),
            ("pdf", "application/pdf")
        );
        assert_eq!(allowed_type("photo.jpeg").unwrap().1, "image/jpeg");
        for bad in [
            "run.exe",
            "page.html",
            "image.svg",
            "noext",
            "archive.pdf.exe",
        ] {
            assert!(allowed_type(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn content_must_match_type() {
        assert!(content_matches("pdf", b"%PDF-1.7 ..."));
        assert!(!content_matches("pdf", b"MZ\x90\x00 executable"));
        assert!(content_matches("png", b"\x89PNG\r\n\x1a\n...."));
        assert!(content_matches("jpg", &[0xFF, 0xD8, 0xFF, 0xE0]));
        assert!(content_matches("csv", "sku;qty\nA-1;2\n".as_bytes()));
        assert!(!content_matches("txt", b"bin\x00ary"));
        assert!(!content_matches("txt", &[0xFF, 0xFE, 0x00]));
    }

    #[test]
    fn sha256_is_hex() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
