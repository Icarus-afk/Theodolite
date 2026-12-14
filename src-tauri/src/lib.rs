pub mod assets_svc;
pub mod auth_svc;
pub mod commands;
pub mod credentials;
pub mod cve_svc;
pub mod db;
pub mod engines;
pub mod error;
pub mod findings_svc;
pub mod fingerprint;
pub mod models;
pub mod monitoring_svc;
pub mod netprobe;
pub mod orchestrator;
pub mod redact;
pub mod reports_svc;
pub mod scans_svc;
pub mod scheduler_svc;
pub mod scope;
pub mod search_svc;
pub mod services;
pub mod tools_svc;

use std::sync::Arc;

use commands::AppState;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // Structured logging to stderr. Never log secrets; tool/scan output is
    // sanitized at the adapter boundary.
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            use tauri::Manager;

            let handle = app.handle().clone();
            // SQLx requires a Tokio runtime. Tauri provides one via its async
            // runtime; block setup until the pool (with migrations) is ready.
            // The app must not run without its database (fail closed). SQLite
            // on a local disk opens in milliseconds, so this is not a UI stall.
            tauri::async_runtime::block_on(async move {
                let db_path =
                    db::default_db_path().expect("could not determine application data directory");

                // Apply a restore staged in the previous session, if any.
                // Done before opening the live pool so no handle is held.
                apply_pending_restore(&db_path).await;

                tracing::info!(database = %db_path.display(), "opening database");
                let database = db::open(&db_path)
                    .await
                    .expect("failed to initialize database");
                tracing::info!("database ready");

                // Crash recovery: scans interrupted by a forced exit become
                // 'failed' with partial results preserved (Phase 7).
                match scans_svc::recover_interrupted_scans(&database.pool).await {
                    Ok(n) if n > 0 => {
                        tracing::warn!(recovered = n, "marked interrupted scans as failed");
                    }
                    Ok(_) => {}
                    Err(e) => tracing::error!(error = %e, "scan recovery failed"),
                }

                // Seed built-in scan profiles.
                if let Err(e) = scans_svc::ensure_builtin_profiles(&database.pool).await {
                    tracing::error!(error = %e, "failed to seed scan profiles");
                }

                // Initial tool detection (best-effort; Tool Manager re-detects).
                match tools_svc::detect_and_persist(&database.pool).await {
                    Ok(tools) => {
                        let installed = tools.iter().filter(|t| t.status == "installed").count();
                        tracing::info!(
                            installed = installed,
                            total = tools.len(),
                            "tool detection complete"
                        );
                    }
                    Err(e) => tracing::error!(error = %e, "initial tool detection failed"),
                }

                let registry = Arc::new(orchestrator::ScanRegistry::new());
                // Monitoring ticker (runs only while the app is open).
                monitoring_svc::spawn_scheduler(database.pool.clone(), registry.clone());

                handle.manage(AppState {
                    db: Arc::new(database),
                    scan_registry: registry,
                });
            });
            Ok(())
        })
        .invoke_handler(commands::handler())
        .run(tauri::generate_context!())
        .expect("error while running Theodolite");
}
/// If `restore-pending.json` exists next to the database, validate+apply the
/// staged restore and clear the marker. Failures leave the current database
/// untouched and log loudly (never half-restore).
async fn apply_pending_restore(db_path: &std::path::Path) {
    let marker = match db::app_data_dir() {
        Ok(d) => d.join("restore-pending.json"),
        Err(_) => return,
    };
    if !marker.exists() {
        return;
    }
    let raw = match std::fs::read_to_string(&marker) {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(error = %e, "could not read restore marker; skipping restore");
            return;
        }
    };
    let parsed: serde_json::Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            tracing::error!(error = %e, "corrupt restore marker; skipping restore");
            let _ = std::fs::remove_file(&marker);
            return;
        }
    };
    let Some(staged_str) = parsed.get("staged_path").and_then(|v| v.as_str()) else {
        let _ = std::fs::remove_file(&marker);
        return;
    };
    let staged = std::path::PathBuf::from(staged_str);
    match reports_svc::apply_staged_restore(db_path, &staged).await {
        Ok(()) => {
            tracing::info!(staged = %staged.display(), "applied staged database restore");
            let _ = std::fs::remove_file(&marker);
            let _ = std::fs::remove_file(&staged);
        }
        Err(e) => {
            tracing::error!(error = %e, "staged restore failed validation/apply; keeping current database and clearing marker");
            let _ = std::fs::remove_file(&marker);
        }
    }
}
