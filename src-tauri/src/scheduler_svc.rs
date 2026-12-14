//! Robust background scheduling: OS timer driving headless runs.
//!
//! The in-app 60s ticker only works while the GUI is open. For unattended
//! operation this service installs a native OS timer that invokes the same
//! binary in headless `schedule-once` mode (no window), which opens the
//! database directly, launches every due rule through the orchestrator
//! (scope re-snapshotted, fail closed), and exits. Missed firings (laptop
//! asleep/off) are caught up at the next firing and recorded as
//! `schedule_missed` events — gaps stay visible instead of silent.
//!
//! * Linux: systemd **user** timer (`theodolite-schedule.timer` +
//!   `.service`, `OnCalendar=minutely`, `Persistent=true` for catch-up).
//! * macOS: launchd agent plist (`StartInterval=60`).
//! * Windows: schtasks (`/SC MINUTE /MO 1`) invoking the exe with
//!   `schedule-once`.
//!
//! Install/remove are explicit user actions from the Monitoring page;
//! nothing is registered silently. Status is derived from live OS queries
//! (systemctl --user is-active / launchctl list / schtasks query) with an
//! honest fallback to the recorded install state.

use std::path::PathBuf;
use std::process::Stdio;

use serde_json::json;
use sqlx::SqlitePool;

use crate::error::{AppError, AppResult};
use crate::services::{audit, now_iso};

const LINUX_SERVICE: &str = "theodolite-schedule.service";
const LINUX_TIMER: &str = "theodolite-schedule.timer";
#[allow(dead_code)]
const MACOS_LABEL: &str = "app.theodolite.desktop.schedule";
#[allow(dead_code)]
const WINDOWS_TASK: &str = "TheodoliteSchedule";

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SchedulerStatus {
    /// "systemd" | "launchd" | "schtasks" | "in-app-only" | "unknown"
    pub mechanism: String,
    pub installed: bool,
    pub active: bool,
    pub binary_path: String,
    pub heartbeat_at: Option<String>,
    pub heartbeat_source: Option<String>,
    pub detail: String,
}

fn current_exe_string() -> String {
    std::env::current_exe()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|_| "theodolite".to_string())
}

fn systemd_user_dir() -> AppResult<PathBuf> {
    let home = std::env::var_os("HOME").ok_or_else(|| AppError::Internal("HOME not set".into()))?;
    Ok(PathBuf::from(home).join(".config/systemd/user"))
}

#[allow(dead_code)]
fn launchd_plist_path() -> AppResult<PathBuf> {
    let home = std::env::var_os("HOME").ok_or_else(|| AppError::Internal("HOME not set".into()))?;
    Ok(PathBuf::from(home)
        .join("Library/LaunchAgents")
        .join(format!("{MACOS_LABEL}.plist")))
}

fn run_ctl(program: &str, args: &[&str]) -> (bool, String) {
    match std::process::Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()
    {
        Ok(out) => {
            let mut text = String::from_utf8_lossy(&out.stdout).to_string();
            text.push_str(&String::from_utf8_lossy(&out.stderr));
            (out.status.success(), text.trim().to_string())
        }
        Err(e) => (false, format!("{e}")),
    }
}

const SERVICE_BODY: &str = r#"[Unit]
Description=Theodolite scheduled monitoring scans (headless)

[Service]
Type=oneshot
ExecStart={EXE} schedule-once
"#;

const TIMER_BODY: &str = r#"[Unit]
Description=Run Theodolite due monitoring scans every minute

[Timer]
OnCalendar=minutely
Persistent=true
Unit=theodolite-schedule.service

[Install]
WantedBy=timers.target
"#;

#[allow(dead_code)]
fn plist_body(exe: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{MACOS_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{exe}</string>
    <string>schedule-once</string>
  </array>
  <key>StartInterval</key>
  <integer>60</integer>
  <key>StandardOutPath</key>
  <string>/tmp/theodolite-schedule.log</string>
  <key>StandardErrorPath</key>
  <string>/tmp/theodolite-schedule.log</string>
</dict>
</plist>
"#
    )
}

/// Install the OS timer for headless runs. Idempotent.
pub async fn install_scheduler(pool: &SqlitePool, profile_id: &str) -> AppResult<SchedulerStatus> {
    let exe = current_exe_string();
    #[cfg(target_os = "linux")]
    {
        let dir = systemd_user_dir()?;
        std::fs::create_dir_all(&dir)?;
        std::fs::write(dir.join(LINUX_SERVICE), SERVICE_BODY.replace("{EXE}", &exe))?;
        std::fs::write(dir.join(LINUX_TIMER), TIMER_BODY)?;
        let (ok, out) = run_ctl("systemctl", &["--user", "daemon-reload"]);
        if !ok {
            return Err(AppError::Internal(format!(
                "systemctl daemon-reload failed: {out}"
            )));
        }
        let (ok, out) = run_ctl("systemctl", &["--user", "enable", "--now", LINUX_TIMER]);
        if !ok {
            return Err(AppError::Internal(format!(
                "systemctl enable timer failed: {out}"
            )));
        }
    }
    #[cfg(target_os = "macos")]
    {
        let plist = launchd_plist_path()?;
        if let Some(parent) = plist.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&plist, plist_body(&exe))?;
        let (ok, out) = run_ctl("launchctl", &["load", "-w", &plist.to_string_lossy()]);
        if !ok {
            return Err(AppError::Internal(format!("launchctl load failed: {out}")));
        }
    }
    #[cfg(target_os = "windows")]
    {
        let tr = format!("\"{exe}\" schedule-once");
        let (ok, out) = run_ctl(
            "schtasks",
            &[
                "/Create",
                "/F",
                "/TN",
                WINDOWS_TASK,
                "/SC",
                "MINUTE",
                "/MO",
                "1",
                "/TR",
                &tr,
            ],
        );
        if !ok {
            return Err(AppError::Internal(format!("schtasks create failed: {out}")));
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        return Err(AppError::Internal(
            "background scheduling is not supported on this platform; the in-app ticker remains active".into(),
        ));
    }

    crate::services::set_setting(
        pool,
        "scheduler_installed",
        &json!({ "at": now_iso(), "exe": exe }),
    )
    .await?;
    audit(
        pool,
        Some(profile_id),
        "scheduler.installed",
        Some("scheduler"),
        Some("os-timer"),
        json!({ "exe": exe }),
    )
    .await?;
    scheduler_status(pool).await
}

/// Remove the OS timer.
pub async fn remove_scheduler(pool: &SqlitePool, profile_id: &str) -> AppResult<()> {
    #[cfg(target_os = "linux")]
    {
        let _ = run_ctl("systemctl", &["--user", "disable", "--now", LINUX_TIMER]);
        let dir = systemd_user_dir()?;
        let _ = std::fs::remove_file(dir.join(LINUX_SERVICE));
        let _ = std::fs::remove_file(dir.join(LINUX_TIMER));
        let _ = run_ctl("systemctl", &["--user", "daemon-reload"]);
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(plist) = launchd_plist_path() {
            let _ = run_ctl("launchctl", &["unload", "-w", &plist.to_string_lossy()]);
            let _ = std::fs::remove_file(&plist);
        }
    }
    #[cfg(target_os = "windows")]
    {
        let _ = run_ctl("schtasks", &["/Delete", "/F", "/TN", WINDOWS_TASK]);
    }
    crate::services::set_setting(pool, "scheduler_installed", &serde_json::Value::Null).await?;
    audit(
        pool,
        Some(profile_id),
        "scheduler.removed",
        Some("scheduler"),
        Some("os-timer"),
        json!({}),
    )
    .await?;
    Ok(())
}

pub async fn scheduler_status(pool: &SqlitePool) -> AppResult<SchedulerStatus> {
    let exe = current_exe_string();
    let heartbeat = crate::monitoring_svc::scheduler_heartbeat(pool).await;
    let hb_at = heartbeat
        .as_ref()
        .and_then(|v| v.get("at"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let hb_source = heartbeat
        .as_ref()
        .and_then(|v| v.get("source"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    #[cfg(target_os = "linux")]
    let (mechanism, installed, active, detail) = {
        let dir_ok = systemd_user_dir()
            .map(|d| d.join(LINUX_TIMER).exists())
            .unwrap_or(false);
        let (ok, out) = run_ctl("systemctl", &["--user", "is-active", LINUX_TIMER]);
        let active = ok && out.trim() == "active";
        (
            "systemd".to_string(),
            dir_ok,
            active,
            if dir_ok {
                "Systemd user timer fires every minute (Persistent=true catches up after sleep/reboot).".to_string()
            } else {
                "Not installed. Install to run scheduled scans while the app is closed.".to_string()
            },
        )
    };
    #[cfg(target_os = "macos")]
    let (mechanism, installed, active, detail) = {
        let plist_ok = launchd_plist_path().map(|p| p.exists()).unwrap_or(false);
        let (ok, out) = run_ctl("launchctl", &["list", MACOS_LABEL]);
        let active = ok && !out.is_empty();
        (
            "launchd".to_string(),
            plist_ok,
            active,
            if plist_ok {
                "LaunchAgent fires every minute via headless schedule-once.".to_string()
            } else {
                "Not installed. Install to run scheduled scans while the app is closed.".to_string()
            },
        )
    };
    #[cfg(target_os = "windows")]
    let (mechanism, installed, active, detail) = {
        let (ok, _out) = run_ctl("schtasks", &["/Query", "/TN", WINDOWS_TASK]);
        (
            "schtasks".to_string(),
            ok,
            ok,
            if ok {
                "Scheduled Task fires every minute via headless schedule-once.".to_string()
            } else {
                "Not installed. Install to run scheduled scans while the app is closed.".to_string()
            },
        )
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    let (mechanism, installed, active, detail) = (
        "in-app-only".to_string(),
        false,
        false,
        "Background scheduling is provided by the in-app ticker on this platform.".to_string(),
    );

    Ok(SchedulerStatus {
        mechanism,
        installed,
        active,
        binary_path: exe,
        heartbeat_at: hb_at,
        heartbeat_source: hb_source,
        detail,
    })
}

/// Headless entry: open DB, recover interrupted scans, fire due rules once,
/// wait for launched scans to finish (bounded), persist heartbeat, exit.
/// Used by the OS timer (`<exe> schedule-once`). For unit/integration tests,
/// drive `run_due_rules_once` directly instead.
pub async fn run_schedule_once() -> AppResult<usize> {
    let db_path = crate::db::default_db_path()?;
    let database = crate::db::open(&db_path).await?;
    let _ = crate::scans_svc::recover_interrupted_scans(&database.pool).await;
    let _ = crate::scans_svc::ensure_builtin_profiles(&database.pool).await;
    let registry = std::sync::Arc::new(crate::orchestrator::ScanRegistry::new());
    let launched = crate::monitoring_svc::run_due_rules_once(&database.pool, &registry).await;
    // Headless runs must outlive scan spawns: poll until registry drains
    // (bounded at 30 minutes; scans themselves enforce stage timeouts).
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1800);
    loop {
        let running = {
            let guard = registry.inner.lock().await;
            !guard.is_empty()
        };
        if !running || std::time::Instant::now() > deadline {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }
    let _ = crate::monitoring_svc::record_heartbeat(&database.pool, "headless").await;
    Ok(launched)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timer_bodies_are_wellformed() {
        assert!(SERVICE_BODY.contains("schedule-once"));
        assert!(TIMER_BODY.contains("Persistent=true"));
        assert!(plist_body("/usr/bin/theodolite").contains("schedule-once"));
    }
}
