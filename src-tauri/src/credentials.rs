//! Authenticated-testing credentials (PRD §6.5, §10.5, §12).
//!
//! Secrets live ONLY in the OS keychain (keyring crate: Secret Service on
//! Linux, Keychain on macOS, Credential Manager on Windows) under
//! service `app.theodolite.desktop`. SQLite stores metadata only (label,
//! kind, project). Secrets are never logged, never put in scan rows, and
//! are redacted from evidence via the literal-secret scrubber.

use serde_json::json;
use sqlx::{Row, SqlitePool};

use crate::error::{AppError, AppResult};
use crate::models::CredentialEntry;
use crate::services::{audit, get_project, new_id, now_iso};

pub const KEYCHAIN_SERVICE: &str = "app.theodolite.desktop";
pub const CREDENTIAL_KINDS: &[&str] = &["bearer_token", "basic_auth", "cookie", "api_key"];

fn entry_from_row(r: &sqlx::sqlite::SqliteRow) -> CredentialEntry {
    CredentialEntry {
        id: r.try_get("id").unwrap_or_default(),
        project_id: r.try_get("project_id").unwrap_or_default(),
        profile_id: r.try_get("profile_id").ok().flatten(),
        label: r.try_get("label").unwrap_or_default(),
        kind: r.try_get("kind").unwrap_or_else(|_| "bearer_token".into()),
        created_at: r.try_get("created_at").unwrap_or_default(),
        updated_at: r.try_get("updated_at").unwrap_or_default(),
    }
}

fn keychain_entry(account: &str) -> AppResult<keyring::Entry> {
    keyring::Entry::new(KEYCHAIN_SERVICE, account)
        .map_err(|e| AppError::Internal(format!("OS keychain unavailable: {e}")))
}

/// Store a new credential. The secret is written to the OS keychain and
/// ONLY metadata is persisted. Returns the metadata row (no secret).
pub async fn create_credential(
    pool: &SqlitePool,
    profile_id: &str,
    project_id: &str,
    label: &str,
    kind: &str,
    secret: &str,
) -> AppResult<CredentialEntry> {
    get_project(pool, profile_id, project_id).await?;
    let label = label.trim();
    if label.is_empty() || label.len() > 120 {
        return Err(AppError::Validation(
            "credential label must be 1-120 characters".into(),
        ));
    }
    if !CREDENTIAL_KINDS.contains(&kind) {
        return Err(AppError::Validation(format!(
            "invalid credential kind: {kind}"
        )));
    }
    let secret = validate_secret(secret, kind)?;
    let id = new_id();
    let account = format!("credential:{id}");

    // Keychain first; if it fails we persist nothing (fail closed).
    let entry = keychain_entry(&account)?;
    entry.set_password(&secret).map_err(|e| {
        AppError::Internal(format!("failed to store credential in OS keychain: {e}"))
    })?;

    let now = now_iso();
    sqlx::query(
        "INSERT INTO credential_entries (id, project_id, profile_id, label, kind, keychain_account, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(project_id)
    .bind(profile_id)
    .bind(label)
    .bind(kind)
    .bind(&account)
    .bind(&now)
    .bind(&now)
    .execute(pool)
    .await?;

    audit(
        pool,
        Some(profile_id),
        "credential.created",
        Some("credential"),
        Some(&id),
        json!({ "label": label, "kind": kind, "project_id": project_id }),
    )
    .await?;
    get_credential(pool, profile_id, &id).await
}

fn validate_secret(secret: &str, kind: &str) -> AppResult<String> {
    let s = secret.trim();
    if s.is_empty() {
        return Err(AppError::Validation(
            "credential secret must not be empty".into(),
        ));
    }
    if s.len() > 8192 {
        return Err(AppError::Validation("credential secret is too long".into()));
    }
    if s.chars().any(|c| c.is_control()) {
        return Err(AppError::Validation(
            "credential secret contains control characters".into(),
        ));
    }
    match kind {
        "bearer_token" => {
            if s.contains(char::is_whitespace) {
                return Err(AppError::Validation(
                    "bearer token must not contain whitespace".into(),
                ));
            }
        }
        "basic_auth" => {
            // Expected "username:password".
            if !s.contains(':') {
                return Err(AppError::Validation(
                    "basic auth credential must be in username:password form".into(),
                ));
            }
        }
        "cookie" if !s.contains('=') => {
            return Err(AppError::Validation(
                "cookie credential must contain name=value".into(),
            ));
        }
        "cookie" => {}
        _ => {}
    }
    Ok(s.to_string())
}

pub async fn get_credential(
    pool: &SqlitePool,
    profile_id: &str,
    id: &str,
) -> AppResult<CredentialEntry> {
    let row = sqlx::query(
        "SELECT c.* FROM credential_entries c JOIN projects p ON p.id = c.project_id \
         WHERE c.id = ? AND p.profile_id = ?",
    )
    .bind(id)
    .bind(profile_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound(format!("credential not found: {id}")))?;
    Ok(entry_from_row(&row))
}

pub async fn list_credentials(
    pool: &SqlitePool,
    profile_id: &str,
    project_id: &str,
) -> AppResult<Vec<CredentialEntry>> {
    get_project(pool, profile_id, project_id).await?;
    let rows = sqlx::query(
        "SELECT * FROM credential_entries WHERE project_id = ? ORDER BY created_at DESC",
    )
    .bind(project_id)
    .fetch_all(pool)
    .await?;
    Ok(rows.iter().map(entry_from_row).collect())
}

/// Resolve a credential into (header_name, header_value, literal_secret).
/// Used only inside the Rust core to build authenticated requests; the
/// value is never returned to the frontend.
pub async fn resolve_credential_header(
    pool: &SqlitePool,
    credential_id: &str,
) -> AppResult<(String, String, String)> {
    let row = sqlx::query("SELECT kind, keychain_account FROM credential_entries WHERE id = ?")
        .bind(credential_id)
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("credential not found: {credential_id}")))?;
    let kind: String = row.try_get("kind")?;
    let account: String = row.try_get("keychain_account")?;
    let entry = keychain_entry(&account)?;
    let secret = entry.get_password().map_err(|e| {
        AppError::Internal(format!("failed to read credential from OS keychain: {e}"))
    })?;
    let encoded = encode_credential(&kind, &secret)?;
    Ok((kind.clone(), encoded, secret))
}

/// Encode a credential value for transport as an `auth_label` the built-in
/// web engine understands: "bearer:<t>", "basic:<b64>", "cookie:<v>",
/// "api_key:<v>". Basic auth is base64-encoded; others pass through
/// (still secret — handled only in-process).
pub fn encode_credential(kind: &str, secret: &str) -> AppResult<String> {
    match kind {
        "bearer_token" => Ok(format!("bearer:{secret}")),
        "basic_auth" => {
            use base64::{engine::general_purpose::STANDARD, Engine as _};
            Ok(format!("basic:{}", STANDARD.encode(secret.as_bytes())))
        }
        "cookie" => Ok(format!("cookie:{secret}")),
        "api_key" => Ok(format!("api_key:{secret}")),
        other => Err(AppError::Validation(format!(
            "unknown credential kind: {other}"
        ))),
    }
}

/// Delete metadata + keychain secret.
pub async fn delete_credential(pool: &SqlitePool, profile_id: &str, id: &str) -> AppResult<()> {
    let row = sqlx::query(
        "SELECT c.keychain_account, c.label FROM credential_entries c \
         JOIN projects p ON p.id = c.project_id WHERE c.id = ? AND p.profile_id = ?",
    )
    .bind(id)
    .bind(profile_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound(format!("credential not found: {id}")))?;
    let account: String = row.try_get("keychain_account")?;
    let label: String = row.try_get("label").unwrap_or_default();
    // Best-effort keychain removal; metadata deletion is authoritative.
    if let Ok(entry) = keychain_entry(&account) {
        let _ = entry.delete_credential();
    }
    sqlx::query("DELETE FROM credential_entries WHERE id = ?")
        .bind(id)
        .execute(pool)
        .await?;
    audit(
        pool,
        Some(profile_id),
        "credential.deleted",
        Some("credential"),
        Some(id),
        json!({ "label": label }),
    )
    .await?;
    Ok(())
}

/// Literal secrets for redaction scrubbing (values only, in-process).
pub async fn credential_secrets(pool: &SqlitePool, credential_id: &str) -> Vec<String> {
    match resolve_credential_header(pool, credential_id).await {
        Ok((_, _, secret)) => vec![secret],
        Err(_) => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_encoding() {
        assert_eq!(
            encode_credential("bearer_token", "tok123").unwrap(),
            "bearer:tok123"
        );
        // basic: "user:pass" -> base64
        assert_eq!(
            encode_credential("basic_auth", "user:pass").unwrap(),
            "basic:dXNlcjpwYXNz"
        );
        assert_eq!(
            encode_credential("cookie", "sid=abc").unwrap(),
            "cookie:sid=abc"
        );
        assert_eq!(encode_credential("api_key", "k").unwrap(), "api_key:k");
    }

    #[test]
    fn secret_validation() {
        assert!(validate_secret("tok en", "bearer_token").is_err());
        assert!(validate_secret("userpass", "basic_auth").is_err());
        assert!(validate_secret("user:pass", "basic_auth").is_ok());
        assert!(validate_secret("", "bearer_token").is_err());
    }
}
