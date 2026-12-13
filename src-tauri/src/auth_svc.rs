//! Profile password protection (master password per local profile).
//!
//! * Passwords are hashed with Argon2id (OWASP-recommended parameters via
//!   the `argon2` crate defaults) and stored as PHC strings in
//!   `local_profiles.password_hash`. Plaintext is never persisted or logged.
//! * "Unlocked" state lives in `profile_sessions` (in-process trust for the
//!   running app instance). A profile with a password hash requires unlock
//!   before its data is served through commands (`require_unlocked`).
//! * Avatars: validated image bytes (PNG/JPEG/WebP magic), capped in size,
//!   stored as base64; the frontend downscales before upload. The initials
//!   fallback remains when no photo is set.
//!
//! Honest limitation (documented in UI copy): this is application-level
//! protection against casual access on a shared machine. Anyone with raw
//! disk/DB access as the OS user can bypass it — it is not disk encryption.

use argon2::password_hash::{
    rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString,
};
use argon2::Argon2;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use serde_json::json;
use sqlx::SqlitePool;

use crate::error::{AppError, AppResult};
use crate::services::{audit, now_iso};

pub const MAX_AVATAR_BYTES: usize = 512 * 1024;
pub const MIN_PASSWORD_LEN: usize = 8;
pub const MAX_PASSWORD_LEN: usize = 256;

fn hash_password(password: &str) -> AppResult<String> {
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| AppError::Internal(format!("password hashing failed: {e}")))?;
    Ok(hash.to_string())
}

fn verify(password: &str, stored_phc: &str) -> bool {
    let parsed = match PasswordHash::new(stored_phc) {
        Ok(p) => p,
        Err(_) => return false,
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

fn validate_password(password: &str) -> AppResult<()> {
    let len = password.chars().count();
    if len < MIN_PASSWORD_LEN {
        return Err(AppError::Validation(format!(
            "password must be at least {MIN_PASSWORD_LEN} characters"
        )));
    }
    if len > MAX_PASSWORD_LEN {
        return Err(AppError::Validation(format!(
            "password must be at most {MAX_PASSWORD_LEN} characters"
        )));
    }
    if password.chars().any(|c| c.is_control()) {
        return Err(AppError::Validation(
            "password must not contain control characters".into(),
        ));
    }
    Ok(())
}

async fn stored_hash(pool: &SqlitePool, profile_id: &str) -> AppResult<Option<String>> {
    let row: Option<Option<String>> =
        sqlx::query_scalar("SELECT password_hash FROM local_profiles WHERE id = ?")
            .bind(profile_id)
            .fetch_optional(pool)
            .await?;
    match row {
        Some(v) => Ok(v.filter(|s| !s.trim().is_empty())),
        None => Err(AppError::NotFound(format!(
            "profile not found: {profile_id}"
        ))),
    }
}

/// Whether the profile has a password set.
pub async fn has_password(pool: &SqlitePool, profile_id: &str) -> AppResult<bool> {
    Ok(stored_hash(pool, profile_id).await?.is_some())
}

/// Set (or replace) the profile password. If a password already exists,
/// `current_password` must verify first.
pub async fn set_password(
    pool: &SqlitePool,
    profile_id: &str,
    password: &str,
    current_password: Option<&str>,
) -> AppResult<()> {
    validate_password(password)?;
    if let Some(existing) = stored_hash(pool, profile_id).await? {
        let provided = current_password.unwrap_or("");
        if !verify(provided, &existing) {
            return Err(AppError::Forbidden("current password is incorrect".into()));
        }
    }
    let hash = hash_password(password)?;
    sqlx::query("UPDATE local_profiles SET password_hash = ?, updated_at = ? WHERE id = ?")
        .bind(&hash)
        .bind(now_iso())
        .bind(profile_id)
        .execute(pool)
        .await?;
    // Setting a password unlocks the profile for this session.
    mark_unlocked(pool, profile_id).await?;
    audit(
        pool,
        Some(profile_id),
        "profile.password_set",
        Some("local_profile"),
        Some(profile_id),
        json!({}),
    )
    .await?;
    Ok(())
}

/// Remove the password (requires verifying the current one).
pub async fn clear_password(
    pool: &SqlitePool,
    profile_id: &str,
    current_password: &str,
) -> AppResult<()> {
    let Some(existing) = stored_hash(pool, profile_id).await? else {
        return Ok(());
    };
    if !verify(current_password, &existing) {
        return Err(AppError::Forbidden("current password is incorrect".into()));
    }
    sqlx::query("UPDATE local_profiles SET password_hash = NULL, updated_at = ? WHERE id = ?")
        .bind(now_iso())
        .bind(profile_id)
        .execute(pool)
        .await?;
    sqlx::query("DELETE FROM profile_sessions WHERE profile_id = ?")
        .bind(profile_id)
        .execute(pool)
        .await?;
    audit(
        pool,
        Some(profile_id),
        "profile.password_cleared",
        Some("local_profile"),
        Some(profile_id),
        json!({}),
    )
    .await?;
    Ok(())
}

/// Full unlock flow used by commands: profile_id + password →
/// Ok(true) and session marked, Ok(false) on mismatch, Ok(true) when no
/// password is set (nothing to unlock).
pub async fn try_unlock(pool: &SqlitePool, profile_id: &str, password: &str) -> AppResult<bool> {
    let Some(existing) = stored_hash(pool, profile_id).await? else {
        return Ok(true);
    };
    if verify(password, &existing) {
        mark_unlocked(pool, profile_id).await?;
        audit(
            pool,
            Some(profile_id),
            "profile.unlocked",
            Some("local_profile"),
            Some(profile_id),
            json!({}),
        )
        .await?;
        Ok(true)
    } else {
        Ok(false)
    }
}

async fn mark_unlocked(pool: &SqlitePool, profile_id: &str) -> AppResult<()> {
    sqlx::query(
        "INSERT INTO profile_sessions (profile_id, unlocked_at) VALUES (?, ?) \
         ON CONFLICT(profile_id) DO UPDATE SET unlocked_at = excluded.unlocked_at",
    )
    .bind(profile_id)
    .bind(now_iso())
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn is_unlocked(pool: &SqlitePool, profile_id: &str) -> AppResult<bool> {
    // No password → always "unlocked".
    if stored_hash(pool, profile_id).await?.is_none() {
        return Ok(true);
    }
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM profile_sessions WHERE profile_id = ?")
            .bind(profile_id)
            .fetch_one(pool)
            .await?;
    Ok(count > 0)
}

/// Gate used by sensitive commands. Call BEFORE serving profile data.
pub async fn require_unlocked(pool: &SqlitePool, profile_id: &str) -> AppResult<()> {
    if is_unlocked(pool, profile_id).await? {
        Ok(())
    } else {
        Err(AppError::Forbidden(
            "profile is locked; unlock it with its password first".into(),
        ))
    }
}

pub async fn lock(pool: &SqlitePool, profile_id: &str) -> AppResult<()> {
    sqlx::query("DELETE FROM profile_sessions WHERE profile_id = ?")
        .bind(profile_id)
        .execute(pool)
        .await?;
    audit(
        pool,
        Some(profile_id),
        "profile.locked",
        Some("local_profile"),
        Some(profile_id),
        json!({}),
    )
    .await?;
    Ok(())
}

// ------------------------------------------------------------------ avatars

fn image_kind(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if bytes.starts_with(b"\xff\xd8\xff") {
        Some("image/jpeg")
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else if bytes.starts_with(b"GIF8") {
        Some("image/gif")
    } else {
        None
    }
}

/// Validate + store an avatar (base64 in DB, data URI out). Returns the URI.
pub async fn set_avatar(
    pool: &SqlitePool,
    profile_id: &str,
    base64_data: &str,
) -> AppResult<String> {
    // Accept raw base64 or a data URI.
    let raw_b64 = base64_data
        .strip_prefix("data:")
        .and_then(|rest| rest.split(',').nth(1))
        .unwrap_or(base64_data)
        .trim();
    let bytes = BASE64
        .decode(raw_b64)
        .map_err(|_| AppError::Validation("avatar is not valid base64".into()))?;
    if bytes.is_empty() {
        return Err(AppError::Validation("avatar image is empty".into()));
    }
    if bytes.len() > MAX_AVATAR_BYTES {
        return Err(AppError::Validation(format!(
            "avatar image is too large (max {} KiB after resizing)",
            MAX_AVATAR_BYTES / 1024
        )));
    }
    let mime = image_kind(&bytes).ok_or_else(|| {
        AppError::Validation("avatar must be a PNG, JPEG, WebP, or GIF image".into())
    })?;
    let stored = BASE64.encode(&bytes);
    sqlx::query("UPDATE local_profiles SET avatar_data = ?, updated_at = ? WHERE id = ?")
        .bind(&stored)
        .bind(now_iso())
        .bind(profile_id)
        .execute(pool)
        .await?;
    audit(
        pool,
        Some(profile_id),
        "profile.avatar_updated",
        Some("local_profile"),
        Some(profile_id),
        json!({ "bytes": bytes.len() }),
    )
    .await?;
    Ok(format!("data:{mime};base64,{stored}"))
}

pub async fn clear_avatar(pool: &SqlitePool, profile_id: &str) -> AppResult<()> {
    sqlx::query("UPDATE local_profiles SET avatar_data = NULL, updated_at = ? WHERE id = ?")
        .bind(now_iso())
        .bind(profile_id)
        .execute(pool)
        .await?;
    audit(
        pool,
        Some(profile_id),
        "profile.avatar_cleared",
        Some("local_profile"),
        Some(profile_id),
        json!({}),
    )
    .await?;
    Ok(())
}

/// Data URI for the stored avatar, if any.
pub async fn avatar_uri(pool: &SqlitePool, profile_id: &str) -> AppResult<Option<String>> {
    let row: Option<Option<String>> =
        sqlx::query_scalar("SELECT avatar_data FROM local_profiles WHERE id = ?")
            .bind(profile_id)
            .fetch_optional(pool)
            .await?;
    match row {
        Some(Some(stored)) if !stored.is_empty() => {
            let bytes = BASE64.decode(&stored).unwrap_or_default();
            let mime = image_kind(&bytes).unwrap_or("image/png");
            Ok(Some(format!("data:{mime};base64,{stored}")))
        }
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_hash_roundtrip_and_policy() {
        let hash = hash_password("correct horse battery staple").unwrap();
        assert!(
            hash.starts_with("$argon2id$"),
            "argon2id PHC expected: {hash}"
        );
        assert!(verify("correct horse battery staple", &hash));
        assert!(!verify("wrong password here", &hash));
        assert!(validate_password("short").is_err());
        assert!(validate_password("long enough password").is_ok());
    }

    #[test]
    fn avatar_magic_detection() {
        assert_eq!(image_kind(b"\x89PNG\r\n\x1a\nxxxx"), Some("image/png"));
        assert_eq!(image_kind(b"\xff\xd8\xff\xe0xxxx"), Some("image/jpeg"));
        assert_eq!(image_kind(b"not an image"), None);
    }
}
