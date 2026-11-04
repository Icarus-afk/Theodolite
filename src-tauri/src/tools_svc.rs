//! Tool Manager service (PRD §6.10): detection persistence, verified
//! user-approved installs, and execution records.
//!
//! Security posture:
//! * Detection only runs known binaries by name (no user-supplied paths are
//!   executed from the frontend).
//! * Installs download only from pinned vendor release URLs, verify the
//!   SHA-256 checksum from the vendor's published checksum file *before*
//!   extraction/execution, and never run an unverified binary.
//! * Every execution records sanitized argv, exit code, duration, and
//!   redacted output summaries.

use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use sha2::Digest;
use sqlx::{Row, SqlitePool};

use crate::engines::process;
use crate::engines::registry;
use crate::engines::{ExecutionRecord, ToolDownloadSpec};
use crate::error::{AppError, AppResult};
use crate::models::{ToolExecution, ToolInstallation};
use crate::services::{audit, new_id, now_iso};

/// Managed tools directory: `<app-data>/tools/bin`.
pub fn managed_tools_dir() -> AppResult<PathBuf> {
    Ok(crate::db::app_data_dir()?.join("tools").join("bin"))
}

fn installation_from_row(r: &sqlx::sqlite::SqliteRow) -> ToolInstallation {
    ToolInstallation {
        id: r.try_get("id").unwrap_or_default(),
        adapter_id: r.try_get("adapter_id").unwrap_or_default(),
        display_name: r.try_get("display_name").unwrap_or_default(),
        binary_path: r.try_get("binary_path").ok().flatten(),
        version: r.try_get("version").ok().flatten(),
        source: r.try_get("source").ok().flatten(),
        status: r.try_get("status").unwrap_or_else(|_| "unknown".into()),
        last_checked_at: r.try_get("last_checked_at").ok().flatten(),
        created_at: r.try_get("created_at").unwrap_or_default(),
        updated_at: r.try_get("updated_at").unwrap_or_default(),
    }
}

fn execution_from_row(r: &sqlx::sqlite::SqliteRow) -> ToolExecution {
    let argv_raw: String = r.try_get("command_argv").unwrap_or_else(|_| "[]".into());
    ToolExecution {
        id: r.try_get("id").unwrap_or_default(),
        scan_id: r.try_get("scan_id").ok().flatten(),
        adapter_id: r.try_get("adapter_id").unwrap_or_default(),
        correlation_id: r.try_get("correlation_id").unwrap_or_default(),
        command_argv: serde_json::from_str(&argv_raw).unwrap_or_else(|_| json!([])),
        exit_code: r.try_get("exit_code").ok().flatten(),
        duration_ms: r.try_get("duration_ms").ok().flatten(),
        stdout_summary: r.try_get("stdout_summary").ok().flatten(),
        stderr_summary: r.try_get("stderr_summary").ok().flatten(),
        started_at: r.try_get("started_at").unwrap_or_default(),
        finished_at: r.try_get("finished_at").ok().flatten(),
    }
}

/// Re-detect all tools and persist results. Returns the refreshed list.
pub async fn detect_and_persist(pool: &SqlitePool) -> AppResult<Vec<ToolInstallation>> {
    let managed = managed_tools_dir().ok();
    let detected = registry::detect_all(managed.as_deref()).await;
    let now = now_iso();
    for (descriptor, detection) in &detected {
        let version = detection.version.clone();
        let path = detection
            .binary_path
            .as_ref()
            .map(|p| p.to_string_lossy().to_string());
        sqlx::query(
            "INSERT INTO tool_installations (id, adapter_id, display_name, binary_path, version, source, status, last_checked_at, created_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT(adapter_id) DO UPDATE SET display_name = excluded.display_name, \
             binary_path = excluded.binary_path, version = excluded.version, source = excluded.source, \
             status = excluded.status, last_checked_at = excluded.last_checked_at, updated_at = excluded.updated_at",
        )
        .bind(new_id())
        .bind(descriptor.adapter_id)
        .bind(descriptor.display_name)
        .bind(&path)
        .bind(&version)
        .bind(detection.source.as_str())
        .bind(detection.status.as_str())
        .bind(&now)
        .bind(&now)
        .bind(&now)
        .execute(pool)
        .await?;
    }
    list_tools(pool).await
}

pub async fn list_tools(pool: &SqlitePool) -> AppResult<Vec<ToolInstallation>> {
    let rows = sqlx::query("SELECT * FROM tool_installations ORDER BY display_name ASC")
        .fetch_all(pool)
        .await?;
    Ok(rows.iter().map(installation_from_row).collect())
}

pub async fn get_tool(pool: &SqlitePool, adapter_id: &str) -> AppResult<Option<ToolInstallation>> {
    let row = sqlx::query("SELECT * FROM tool_installations WHERE adapter_id = ?")
        .bind(adapter_id)
        .fetch_optional(pool)
        .await?;
    Ok(row.map(|r| installation_from_row(&r)))
}

/// Persist one execution record (argv already sanitized by the runner).
pub async fn record_execution(
    pool: &SqlitePool,
    scan_id: Option<&str>,
    correlation_id: &str,
    record: &ExecutionRecord,
) -> AppResult<()> {
    sqlx::query(
        "INSERT INTO tool_executions (id, scan_id, adapter_id, correlation_id, command_argv, exit_code, \
         duration_ms, stdout_summary, stderr_summary, started_at, finished_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(new_id())
    .bind(scan_id)
    .bind(&record.adapter_id)
    .bind(correlation_id)
    .bind(json!(record.argv).to_string())
    .bind(record.exit_code.map(|c| c as i64))
    .bind(record.duration_ms)
    .bind(&record.stdout_summary)
    .bind(&record.stderr_summary)
    .bind(now_iso())
    .bind(now_iso())
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn list_executions(
    pool: &SqlitePool,
    adapter_filter: Option<&str>,
    limit: i64,
) -> AppResult<Vec<ToolExecution>> {
    let rows = match adapter_filter {
        Some(a) => sqlx::query(
            "SELECT * FROM tool_executions WHERE adapter_id = ? ORDER BY started_at DESC LIMIT ?",
        )
        .bind(a)
        .bind(limit.clamp(1, 200))
        .fetch_all(pool)
        .await?,
        None => {
            sqlx::query("SELECT * FROM tool_executions ORDER BY started_at DESC LIMIT ?")
                .bind(limit.clamp(1, 200))
                .fetch_all(pool)
                .await?
        }
    };
    Ok(rows.iter().map(execution_from_row).collect())
}

/// Download + checksum-verify + extract a tool into the managed dir.
/// `spec` comes from the hardcoded registry (never from the frontend).
/// Steps: download archive → (optionally fetch "<url>.sha256" or use the
/// pinned checksum) → verify SHA-256 → extract binary → chmod +x → probe
/// version → persist. Any mismatch aborts before execution.
pub async fn install_tool_verified(
    pool: &SqlitePool,
    profile_id: &str,
    adapter_id: &str,
    spec: &ToolDownloadSpec,
) -> AppResult<ToolInstallation> {
    let dir = managed_tools_dir()?;
    std::fs::create_dir_all(&dir)?;
    let client = crate::netprobe::http_client()?;

    audit(
        pool,
        Some(profile_id),
        "tool.install_started",
        Some("tool"),
        Some(adapter_id),
        json!({ "url": spec.archive_url }),
    )
    .await?;

    let resp = client
        .get(&spec.archive_url)
        .timeout(std::time::Duration::from_secs(180))
        .send()
        .await
        .map_err(|e| AppError::Internal(format!("download failed: {e}")))?;
    if !resp.status().is_success() {
        return Err(AppError::Internal(format!(
            "download failed: HTTP {} from {}",
            resp.status(),
            spec.archive_url
        )));
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| AppError::Internal(format!("download read failed: {e}")))?;

    // Verify against the pinned SHA-256 in the spec. No runtime checksum
    // fetching: vendor layouts differ (and the naive "<url>.sha256" guess
    // 404s), so specs carry hashes verified against each vendor's published
    // checksums.txt at pin time. Missing pin = refuse to install.
    let expected = match &spec.sha256 {
        Some(sum) if !sum.trim().is_empty() => sum.trim().to_ascii_lowercase(),
        _ => {
            return Err(AppError::Internal(format!(
                "no pinned SHA-256 for {adapter_id}; refusing unverified install"
            )));
        }
    };
    if expected.is_empty() {
        return Err(AppError::Internal("empty checksum from vendor".into()));
    }
    let mut hasher = sha2::Sha256::new();
    hasher.update(&bytes);
    let actual = hex::encode(hasher.finalize());
    if !actual.eq_ignore_ascii_case(&expected) {
        audit(
            pool,
            Some(profile_id),
            "tool.install_checksum_failed",
            Some("tool"),
            Some(adapter_id),
            json!({ "expected": expected, "actual": actual }),
        )
        .await?;
        return Err(AppError::Internal(format!(
            "checksum verification failed for {adapter_id}: expected {expected}, got {actual}. \
             The download was NOT executed."
        )));
    }

    // Extract the single binary from zip/tar.gz.
    let binary_name = spec
        .binary_in_archive
        .rsplit('/')
        .next()
        .unwrap_or(&spec.binary_in_archive);
    let dest = dir.join(binary_name);
    extract_binary(&bytes, &spec.archive_url, &spec.binary_in_archive, &dest)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&dest)?.permissions();
        perms.set_mode(perms.mode() | 0o755);
        std::fs::set_permissions(&dest, perms)?;
    }

    // Probe version (verification the extracted file is a runnable binary).
    let version =
        process::probe_version(&dest, spec.version_flag, std::time::Duration::from_secs(10)).await;
    let now = now_iso();
    sqlx::query(
        "INSERT INTO tool_installations (id, adapter_id, display_name, binary_path, version, source, status, last_checked_at, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, 'managed', 'installed', ?, ?, ?) \
         ON CONFLICT(adapter_id) DO UPDATE SET binary_path = excluded.binary_path, version = excluded.version, \
         source = 'managed', status = 'installed', last_checked_at = excluded.last_checked_at, updated_at = excluded.updated_at",
    )
    .bind(new_id())
    .bind(adapter_id)
    .bind(spec.display_name)
    .bind(dest.to_string_lossy().to_string())
    .bind(&version)
    .bind(&now)
    .bind(&now)
    .bind(&now)
    .execute(pool)
    .await?;

    audit(
        pool,
        Some(profile_id),
        "tool.installed",
        Some("tool"),
        Some(adapter_id),
        json!({ "path": dest.to_string_lossy(), "version": version, "checksum": "verified" }),
    )
    .await?;

    get_tool(pool, adapter_id)
        .await?
        .ok_or_else(|| AppError::Internal("installed tool record vanished".into()))
}

fn extract_binary(bytes: &[u8], url: &str, inner: &str, dest: &Path) -> AppResult<()> {
    let lower = url.to_ascii_lowercase();
    if lower.ends_with(".zip") {
        let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes))
            .map_err(|e| AppError::Internal(format!("invalid zip archive: {e}")))?;
        let mut file = archive
            .by_name(inner)
            .map_err(|e| AppError::Internal(format!("binary '{inner}' not in archive: {e}")))?;
        let mut out = std::fs::File::create(dest)
            .map_err(|e| AppError::Io(format!("create {}: {e}", dest.display())))?;
        std::io::copy(&mut file, &mut out)
            .map_err(|e| AppError::Io(format!("extract failed: {e}")))?;
        Ok(())
    } else if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        // Verified-bytes tar.gz extraction. Path traversal is refused:
        // only the exact inner binary name (no separators) is written,
        // always directly into the managed dir.
        let inner_name = inner.rsplit('/').next().unwrap_or(inner);
        if inner_name.is_empty() || inner_name.contains("..") {
            return Err(AppError::Internal(format!(
                "unsafe binary name in archive: {inner}"
            )));
        }
        let decoder = flate2::read::GzDecoder::new(std::io::Cursor::new(bytes));
        let mut archive = tar::Archive::new(decoder);
        for entry in archive
            .entries()
            .map_err(|e| AppError::Internal(format!("invalid tar archive: {e}")))?
        {
            let mut entry =
                entry.map_err(|e| AppError::Internal(format!("tar entry error: {e}")))?;
            let path = entry
                .path()
                .map_err(|e| AppError::Internal(format!("tar path error: {e}")))?
                .to_string_lossy()
                .to_string();
            let entry_name = path.rsplit('/').next().unwrap_or(&path).to_string();
            if entry_name == inner_name {
                let mut out = std::fs::File::create(dest)
                    .map_err(|e| AppError::Io(format!("create {}: {e}", dest.display())))?;
                std::io::copy(&mut entry, &mut out)
                    .map_err(|e| AppError::Io(format!("extract failed: {e}")))?;
                return Ok(());
            }
        }
        Err(AppError::Internal(format!(
            "binary '{inner}' not found in tar archive"
        )))
    } else {
        // Raw binary download.
        std::fs::write(dest, bytes)
            .map_err(|e| AppError::Io(format!("write {}: {e}", dest.display())))?;
        Ok(())
    }
}

/// Remove a managed tool binary (only files inside the managed dir).
pub async fn remove_managed_tool(
    pool: &SqlitePool,
    profile_id: &str,
    adapter_id: &str,
) -> AppResult<()> {
    let tool = get_tool(pool, adapter_id)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("tool not found: {adapter_id}")))?;
    if let Some(path_str) = &tool.binary_path {
        let path = PathBuf::from(path_str);
        let managed = managed_tools_dir()?;
        if path.starts_with(&managed) && path.is_file() {
            std::fs::remove_file(&path)?;
        } else {
            return Err(AppError::Forbidden(
                "only Theodolite-managed tool binaries can be removed from here; \
                 system-installed tools are managed by your OS package manager"
                    .into(),
            ));
        }
    }
    sqlx::query("DELETE FROM tool_installations WHERE adapter_id = ?")
        .bind(adapter_id)
        .execute(pool)
        .await?;
    audit(
        pool,
        Some(profile_id),
        "tool.removed",
        Some("tool"),
        Some(adapter_id),
        json!({}),
    )
    .await?;
    Ok(())
}

#[allow(dead_code)]
fn _value(_: Value) {}
