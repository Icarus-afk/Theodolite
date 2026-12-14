//! SQLite storage layer: pool creation, pragmas, and migrations.
//!
//! The database lives in the OS application-data directory
//! (`theodolite.db`). No encryption is claimed (PRD §10.5) — secrets are kept
//! out of the database by design in Phase 1.

use std::path::{Path, PathBuf};

use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::SqlitePool;

use crate::error::{AppError, AppResult};

pub struct Database {
    pub pool: SqlitePool,
    pub path: PathBuf,
}

/// Open (creating if needed) the database at `path`, apply pragmas, and run
/// all pending migrations.
pub async fn open(path: &Path) -> AppResult<Database> {
    migrate_legacy_db_name(path)?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let opts = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true)
        .foreign_keys(true)
        .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
        .synchronous(sqlx::sqlite::SqliteSynchronous::Normal)
        .busy_timeout(std::time::Duration::from_secs(5));

    let pool = SqlitePoolOptions::new()
        .max_connections(4)
        .connect_with(opts)
        .await
        .map_err(|e| AppError::Database(format!("failed to open database: {e}")))?;
    // Tuning for 10k+ row inventories (defaults assume tiny DBs).
    for pragma in [
        "PRAGMA cache_size = -20000",
        "PRAGMA mmap_size = 268435456",
        "PRAGMA wal_autocheckpoint = 5000",
        "PRAGMA journal_size_limit = 67108864",
        "PRAGMA temp_store = MEMORY",
    ] {
        let _ = sqlx::query(pragma).execute(&pool).await;
    }

    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .map_err(|e| AppError::Database(format!("migration failed: {e}")))?;

    Ok(Database {
        pool,
        path: path.to_path_buf(),
    })
}

/// One-time rebrand migration: if `theodolite.db` doesn't exist yet but the
/// pre-rename `sentinel.db` (plus WAL sidecars) does, copy it over so user
/// data survives the rename. The legacy file is left in place untouched.
fn migrate_legacy_db_name(new_path: &Path) -> AppResult<()> {
    if new_path.exists() {
        return Ok(());
    }
    let Some(file_name) = new_path.file_name() else {
        return Ok(());
    };
    if file_name != "theodolite.db" {
        return Ok(());
    }
    let Some(parent) = new_path.parent() else {
        return Ok(());
    };
    let legacy = parent.join("sentinel.db");
    if !legacy.exists() {
        return Ok(());
    }
    std::fs::copy(&legacy, new_path)?;
    for suffix in ["-wal", "-shm"] {
        let src = PathBuf::from(format!("{}{suffix}", legacy.display()));
        if src.exists() {
            let dst = PathBuf::from(format!("{}{suffix}", new_path.display()));
            let _ = std::fs::copy(&src, &dst);
        }
    }
    tracing::info!(from = %legacy.display(), to = %new_path.display(), "migrated legacy sentinel.db -> theodolite.db");
    Ok(())
}

/// Default database location: `<app data dir>/theodolite.db`.
pub fn default_db_path() -> AppResult<PathBuf> {
    Ok(app_data_dir()?.join("theodolite.db"))
}

/// Application data directory (created on demand by callers).
pub fn app_data_dir() -> AppResult<PathBuf> {
    dirs_data_dir()
        .ok_or_else(|| AppError::Internal("could not determine application data directory".into()))
}

fn dirs_data_dir() -> Option<PathBuf> {
    // Minimal, dependency-light resolution mirroring the XDG / platform
    // conventions Tauri's app_data_dir() uses (identifier: app.theodolite.desktop).
    #[cfg(target_os = "linux")]
    {
        if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
            if !xdg.is_empty() {
                return Some(PathBuf::from(xdg).join("app.theodolite.desktop"));
            }
        }
        std::env::var_os("HOME")
            .map(|h| PathBuf::from(h).join(".local/share/app.theodolite.desktop"))
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME")
            .map(|h| PathBuf::from(h).join("Library/Application Support/app.theodolite.desktop"))
    }
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("APPDATA")
            .map(|a| PathBuf::from(a).join("app.theodolite.desktop"))
            .or_else(|| {
                std::env::var_os("LOCALAPPDATA")
                    .map(|a| PathBuf::from(a).join("app.theodolite.desktop"))
            })
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".theodolite"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_sentinel_db_migrates_to_theodolite() {
        let dir = tempfile::tempdir().unwrap();
        let legacy = dir.path().join("sentinel.db");
        std::fs::write(&legacy, b"legacy-bytes").unwrap();
        std::fs::write(dir.path().join("sentinel.db-wal"), b"wal").unwrap();
        let new_path = dir.path().join("theodolite.db");
        migrate_legacy_db_name(&new_path).unwrap();
        assert_eq!(std::fs::read(&new_path).unwrap(), b"legacy-bytes");
        assert!(dir.path().join("theodolite.db-wal").exists());
        // Idempotent: second call leaves existing file alone.
        std::fs::write(&new_path, b"newer").unwrap();
        migrate_legacy_db_name(&new_path).unwrap();
        assert_eq!(std::fs::read(&new_path).unwrap(), b"newer");
    }
}
