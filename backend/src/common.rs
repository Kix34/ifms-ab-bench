//! Shared helpers for RPC handlers: input validation and safe error mapping.

use chrono::{DateTime, SecondsFormat, Utc};
use tonic::Status;
use uuid::Uuid;

/// Single non-disclosing message for missing AND foreign (other tenant) resources.
pub const NOT_FOUND: &str = "resource not found";

pub fn not_found() -> Status {
    Status::not_found(NOT_FOUND)
}

/// Parses a UUID from a request field. Format errors are not existence information.
pub fn parse_id(value: &str, field: &str) -> Result<Uuid, Status> {
    Uuid::parse_str(value.trim())
        .map_err(|_| Status::invalid_argument(format!("{field} must be a UUID")))
}

/// Optional UUID filter: empty string means "no filter".
pub fn parse_optional_id(value: &str, field: &str) -> Result<Option<Uuid>, Status> {
    if value.trim().is_empty() {
        Ok(None)
    } else {
        parse_id(value, field).map(Some)
    }
}

/// Clamps a requested page size into `1..=max`, using `default` for 0/negative.
pub fn limit(requested: i32, default: i64, max: i64) -> i64 {
    if requested <= 0 {
        default
    } else {
        (requested as i64).min(max)
    }
}

/// Trims and validates a required text field length (in characters).
pub fn required_text(value: &str, field: &str, max_chars: usize) -> Result<String, Status> {
    let v = value.trim();
    if v.is_empty() {
        return Err(Status::invalid_argument(format!("{field} is required")));
    }
    optional_text(v, field, max_chars)
}

pub fn optional_text(value: &str, field: &str, max_chars: usize) -> Result<String, Status> {
    let v = value.trim();
    if v.chars().count() > max_chars {
        return Err(Status::invalid_argument(format!(
            "{field} must be at most {max_chars} characters"
        )));
    }
    if v.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
        return Err(Status::invalid_argument(format!(
            "{field} contains control characters"
        )));
    }
    Ok(v.to_string())
}

/// Codes such as SKU / warehouse code: letters, digits, '-', '_', '.'.
pub fn code_text(value: &str, field: &str, max_chars: usize) -> Result<String, Status> {
    let v = required_text(value, field, max_chars)?;
    if !v
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(Status::invalid_argument(format!(
            "{field} may contain only letters, digits, '-', '_' and '.'"
        )));
    }
    Ok(v.to_uppercase())
}

pub const MAX_QUANTITY: i32 = 1_000_000;

pub fn quantity(value: i32) -> Result<i32, Status> {
    if (1..=MAX_QUANTITY).contains(&value) {
        Ok(value)
    } else {
        Err(Status::invalid_argument(format!(
            "quantity must be between 1 and {MAX_QUANTITY}"
        )))
    }
}

pub fn ts(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// Maps database errors to gRPC statuses without leaking SQL, constraint names or values.
pub fn db_error(e: sqlx::Error) -> Status {
    if let sqlx::Error::Database(db) = &e {
        match db.code().as_deref() {
            Some("23505") => {
                return Status::already_exists(
                    "a resource with the same unique value already exists",
                );
            }
            Some("23503") => {
                return Status::failed_precondition("the resource is referenced by other records");
            }
            Some("23514") => {
                return Status::invalid_argument("the submitted values violate a validation rule");
            }
            Some("22003") => {
                return Status::failed_precondition("a numeric limit would be exceeded");
            }
            _ => {}
        }
    }
    tracing::error!(error = %e, "database error");
    Status::internal("internal error")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tonic::Code;

    #[test]
    fn limits_are_clamped() {
        assert_eq!(limit(0, 200, 500), 200);
        assert_eq!(limit(-5, 200, 500), 200);
        assert_eq!(limit(10, 200, 500), 10);
        assert_eq!(limit(10_000, 200, 500), 500);
    }

    #[test]
    fn text_validation() {
        assert_eq!(required_text("  abc ", "name", 10).unwrap(), "abc");
        assert_eq!(
            required_text("   ", "name", 10).unwrap_err().code(),
            Code::InvalidArgument
        );
        assert_eq!(
            required_text("abcdefghijk", "name", 10).unwrap_err().code(),
            Code::InvalidArgument
        );
        assert_eq!(
            required_text("a\u{0000}b", "name", 10).unwrap_err().code(),
            Code::InvalidArgument
        );
        assert_eq!(code_text("a-1_b.c", "sku", 64).unwrap(), "A-1_B.C");
        assert!(code_text("A'; DROP TABLE products;--", "sku", 64).is_err());
    }

    #[test]
    fn quantity_bounds() {
        assert!(quantity(0).is_err());
        assert!(quantity(-1).is_err());
        assert!(quantity(MAX_QUANTITY + 1).is_err());
        assert_eq!(quantity(5).unwrap(), 5);
    }

    #[test]
    fn ids() {
        assert_eq!(
            parse_id("x", "id").unwrap_err().code(),
            Code::InvalidArgument
        );
        assert_eq!(parse_optional_id("", "id").unwrap(), None);
    }
}
