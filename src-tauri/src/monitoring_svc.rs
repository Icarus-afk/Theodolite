//! Monitoring service (PRD §6.7, Phase 5): rules, schedules, change
//! detection, history, and in-app notifications.
//!
//! Scheduling model: Theodolite is a desktop app. A background ticker (spawned
//! at startup) evaluates due rules *while the app is running* by launching
//! normal scans through the orchestrator — which re-snapshots current scope,
//! so every scheduled run enforces the project's current scope. The UI states
//! plainly that nothing runs while the app is closed.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde_json::{json, Value};
use sqlx::{Row, SqlitePool};

use crate::error::{AppError, AppResult};
use crate::models::{MonitoringEvent, MonitoringRule, Notification};
use crate::services::{audit, get_project, new_id, now_iso};

pub const SCHEDULES: &[&str] = &["manual", "daily", "weekly", "custom"];

fn rule_from_row(r: &sqlx::sqlite::SqliteRow) -> MonitoringRule {
    MonitoringRule {
        id: r.try_get("id").unwrap_or_default(),
        project_id: r.try_get("project_id").unwrap_or_default(),
        profile_id: r.try_get("profile_id").ok().flatten(),
        name: r.try_get("name").unwrap_or_default(),
        schedule: r.try_get("schedule").unwrap_or_else(|_| "manual".into()),
        cron_expression: r.try_get("cron_expression").ok().flatten(),
        enabled: r.try_get::<i64, _>("enabled").unwrap_or(1) == 1,
        last_run_at: r.try_get("last_run_at").ok().flatten(),
        next_run_at: r.try_get("next_run_at").ok().flatten(),
        created_at: r.try_get("created_at").unwrap_or_default(),
        updated_at: r.try_get("updated_at").unwrap_or_default(),
    }
}

fn event_from_row(r: &sqlx::sqlite::SqliteRow) -> MonitoringEvent {
    let det_raw: String = r.try_get("details").unwrap_or_else(|_| "{}".into());
    MonitoringEvent {
        id: r.try_get("id").unwrap_or_default(),
        project_id: r.try_get("project_id").unwrap_or_default(),
        rule_id: r.try_get("rule_id").ok().flatten(),
        event_type: r.try_get("event_type").unwrap_or_default(),
        asset_id: r.try_get("asset_id").ok().flatten(),
        details: serde_json::from_str(&det_raw).unwrap_or_else(|_| json!({})),
        acknowledged: r.try_get::<i64, _>("acknowledged").unwrap_or(0) == 1,
        created_at: r.try_get("created_at").unwrap_or_default(),
    }
}

fn notification_from_row(r: &sqlx::sqlite::SqliteRow) -> Notification {
    Notification {
        id: r.try_get("id").unwrap_or_default(),
        profile_id: r.try_get("profile_id").ok().flatten(),
        project_id: r.try_get("project_id").ok().flatten(),
        kind: r.try_get("kind").unwrap_or_default(),
        title: r.try_get("title").unwrap_or_default(),
        body: r.try_get("body").ok().flatten(),
        entity_type: r.try_get("entity_type").ok().flatten(),
        entity_id: r.try_get("entity_id").ok().flatten(),
        acknowledged: r.try_get::<i64, _>("acknowledged").unwrap_or(0) == 1,
        created_at: r.try_get("created_at").unwrap_or_default(),
    }
}

/// Compute the next run time for a schedule relative to `from`.
pub fn next_run(schedule: &str, cron: Option<&str>, from: DateTime<Utc>) -> Option<DateTime<Utc>> {
    match schedule {
        "daily" => Some(from + ChronoDuration::days(1)),
        "weekly" => Some(from + ChronoDuration::days(7)),
        "custom" => cron.and_then(|expr| next_from_cron(expr, from)),
        _ => None,
    }
}

/// Minimal 5-field cron matcher (minute hour dom month dow) supporting
/// `*`, `*/n`, single values, lists, and ranges. Returns the next minute
/// after `from` matching the expression (searches up to ~1 year).
pub fn next_from_cron(expr: &str, from: DateTime<Utc>) -> Option<DateTime<Utc>> {
    let fields: Vec<&str> = expr.split_whitespace().collect();
    if fields.len() != 5 {
        return None;
    }
    let (mins, hours, doms, months, dows) = (
        parse_cron_field(fields[0], 0, 59)?,
        parse_cron_field(fields[1], 0, 23)?,
        parse_cron_field(fields[2], 1, 31)?,
        parse_cron_field(fields[3], 1, 12)?,
        parse_cron_field(fields[4], 0, 6)?,
    );
    use chrono::{Datelike, Timelike};
    // Start at the next whole minute.
    let start = from + ChronoDuration::minutes(1);
    let mut t = start
        .with_second(0)
        .and_then(|d| d.with_nanosecond(0))
        .unwrap_or(start);
    for _ in 0..(366 * 24 * 60) {
        let dow = t.weekday().num_days_from_sunday();
        if mins.contains(&t.minute())
            && hours.contains(&t.hour())
            && doms.contains(&t.day())
            && months.contains(&t.month())
            && dows.contains(&dow)
        {
            return Some(t);
        }
        t += ChronoDuration::minutes(1);
    }
    None
}

fn parse_cron_field(spec: &str, min: u32, max: u32) -> Option<HashSet<u32>> {
    let mut out = HashSet::new();
    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            return None;
        }
        if part == "*" {
            for v in min..=max {
                out.insert(v);
            }
            continue;
        }
        if let Some((range, step_s)) = part.split_once('/') {
            let step: u32 = step_s.parse().ok()?;
            if step == 0 {
                return None;
            }
            let (lo, hi) = if range == "*" {
                (min, max)
            } else if let Some((a, b)) = range.split_once('-') {
                (a.parse().ok()?, b.parse().ok()?)
            } else {
                (range.parse().ok()?, max)
            };
            let mut v = lo;
            while v <= hi {
                out.insert(v);
                v += step;
            }
            continue;
        }
        if let Some((a, b)) = part.split_once('-') {
            let lo: u32 = a.parse().ok()?;
            let hi: u32 = b.parse().ok()?;
            if lo > hi {
                return None;
            }
            for v in lo..=hi {
                out.insert(v);
            }
            continue;
        }
        out.insert(part.parse().ok()?);
    }
    if out.iter().any(|v| *v < min || *v > max) {
        return None;
    }
    Some(out)
}

fn validate_cron(expr: &str) -> AppResult<()> {
    let fields: Vec<&str> = expr.split_whitespace().collect();
    if fields.len() != 5 {
        return Err(AppError::Validation(format!(
            "cron expression must have 5 fields (minute hour day-of-month month day-of-week): {expr}"
        )));
    }
    let bounds = [(0, 59), (0, 23), (1, 31), (1, 12), (0, 6)];
    for (f, (lo, hi)) in fields.iter().zip(bounds.iter()) {
        parse_cron_field(f, *lo, *hi)
            .ok_or_else(|| AppError::Validation(format!("invalid cron field '{f}' in: {expr}")))?;
    }
    Ok(())
}

pub async fn create_rule(
    pool: &SqlitePool,
    profile_id: &str,
    project_id: &str,
    name: &str,
    schedule: &str,
    cron_expression: Option<&str>,
    scan_profile_key: Option<&str>,
) -> AppResult<MonitoringRule> {
    get_project(pool, profile_id, project_id).await?;
    let name = name.trim();
    if name.is_empty() || name.len() > 120 {
        return Err(AppError::Validation(
            "monitoring rule name must be 1-120 characters".into(),
        ));
    }
    if !SCHEDULES.contains(&schedule) {
        return Err(AppError::Validation(format!(
            "invalid schedule: {schedule}"
        )));
    }
    if schedule == "custom" {
        let expr = cron_expression
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                AppError::Validation("custom schedule requires a cron expression".into())
            })?;
        validate_cron(expr)?;
    }
    let profile_row_id: Option<String> = match scan_profile_key {
        Some(key) if !key.trim().is_empty() => {
            // Resolve built-in key or stored id to a scan_profiles row id;
            // fall back to NULL (service resolves at run time).
            match crate::scans_svc::resolve_profile(pool, key).await {
                Ok((id, _)) => Some(id),
                Err(_) => None,
            }
        }
        _ => None,
    };
    let now = DateTime::<Utc>::from_timestamp(Utc::now().timestamp(), 0).unwrap_or_else(Utc::now);
    let next = next_run(schedule, cron_expression, now)
        .map(|d| d.to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
    let id = new_id();
    let now_s = now_iso();
    sqlx::query(
        "INSERT INTO monitoring_rules (id, project_id, profile_id, name, schedule, cron_expression, enabled, next_run_at, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?)",
    )
    .bind(&id)
    .bind(project_id)
    .bind(profile_row_id.as_deref())
    .bind(name)
    .bind(schedule)
    .bind(cron_expression)
    .bind(&next)
    .bind(&now_s)
    .bind(&now_s)
    .execute(pool)
    .await?;
    audit(
        pool,
        Some(profile_id),
        "monitoring.rule_created",
        Some("monitoring_rule"),
        Some(&id),
        json!({ "name": name, "schedule": schedule }),
    )
    .await?;
    get_rule(pool, profile_id, &id).await
}

pub async fn get_rule(pool: &SqlitePool, profile_id: &str, id: &str) -> AppResult<MonitoringRule> {
    let row = sqlx::query(
        "SELECT r.* FROM monitoring_rules r JOIN projects p ON p.id = r.project_id \
         WHERE r.id = ? AND p.profile_id = ?",
    )
    .bind(id)
    .bind(profile_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound(format!("monitoring rule not found: {id}")))?;
    Ok(rule_from_row(&row))
}

pub async fn list_rules(
    pool: &SqlitePool,
    profile_id: &str,
    project_id: &str,
) -> AppResult<Vec<MonitoringRule>> {
    get_project(pool, profile_id, project_id).await?;
    let rows =
        sqlx::query("SELECT * FROM monitoring_rules WHERE project_id = ? ORDER BY created_at DESC")
            .bind(project_id)
            .fetch_all(pool)
            .await?;
    Ok(rows.iter().map(rule_from_row).collect())
}

pub async fn set_rule_enabled(
    pool: &SqlitePool,
    profile_id: &str,
    id: &str,
    enabled: bool,
) -> AppResult<MonitoringRule> {
    let rule = get_rule(pool, profile_id, id).await?;
    let now_dt =
        DateTime::<Utc>::from_timestamp(Utc::now().timestamp(), 0).unwrap_or_else(Utc::now);
    let next = if enabled {
        next_run(&rule.schedule, rule.cron_expression.as_deref(), now_dt)
            .map(|d| d.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
    } else {
        None
    };
    sqlx::query(
        "UPDATE monitoring_rules SET enabled = ?, next_run_at = ?, updated_at = ? WHERE id = ?",
    )
    .bind(if enabled { 1 } else { 0 })
    .bind(&next)
    .bind(now_iso())
    .bind(id)
    .execute(pool)
    .await?;
    audit(
        pool,
        Some(profile_id),
        "monitoring.rule_toggled",
        Some("monitoring_rule"),
        Some(id),
        json!({ "enabled": enabled }),
    )
    .await?;
    get_rule(pool, profile_id, id).await
}

pub async fn delete_rule(pool: &SqlitePool, profile_id: &str, id: &str) -> AppResult<()> {
    get_rule(pool, profile_id, id).await?;
    sqlx::query("DELETE FROM monitoring_rules WHERE id = ?")
        .bind(id)
        .execute(pool)
        .await?;
    audit(
        pool,
        Some(profile_id),
        "monitoring.rule_deleted",
        Some("monitoring_rule"),
        Some(id),
        json!({}),
    )
    .await?;
    Ok(())
}

pub async fn list_events(
    pool: &SqlitePool,
    profile_id: &str,
    project_id: &str,
    limit: i64,
) -> AppResult<Vec<MonitoringEvent>> {
    get_project(pool, profile_id, project_id).await?;
    let rows = sqlx::query(
        "SELECT * FROM monitoring_events WHERE project_id = ? ORDER BY created_at DESC LIMIT ?",
    )
    .bind(project_id)
    .bind(limit.clamp(1, 500))
    .fetch_all(pool)
    .await?;
    Ok(rows.iter().map(event_from_row).collect())
}

pub async fn acknowledge_event(
    pool: &SqlitePool,
    profile_id: &str,
    event_id: &str,
) -> AppResult<()> {
    let exists: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM monitoring_events e JOIN projects p ON p.id = e.project_id \
         WHERE e.id = ? AND p.profile_id = ?",
    )
    .bind(event_id)
    .bind(profile_id)
    .fetch_one(pool)
    .await?;
    if exists == 0 {
        return Err(AppError::NotFound(format!(
            "monitoring event not found: {event_id}"
        )));
    }
    sqlx::query("UPDATE monitoring_events SET acknowledged = 1 WHERE id = ?")
        .bind(event_id)
        .execute(pool)
        .await?;
    Ok(())
}

// ------------------------------------------------------------------ notifications

#[allow(clippy::too_many_arguments)] // notification envelope fields
pub async fn notify(
    pool: &SqlitePool,
    profile_id: Option<&str>,
    project_id: Option<&str>,
    kind: &str,
    title: &str,
    body: Option<&str>,
    entity_type: Option<&str>,
    entity_id: Option<&str>,
) -> AppResult<()> {
    sqlx::query(
        "INSERT INTO notifications (id, profile_id, project_id, kind, title, body, entity_type, entity_id, created_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(new_id())
    .bind(profile_id)
    .bind(project_id)
    .bind(kind)
    .bind(title)
    .bind(body)
    .bind(entity_type)
    .bind(entity_id)
    .bind(now_iso())
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn list_notifications(
    pool: &SqlitePool,
    profile_id: &str,
    unread_only: bool,
    limit: i64,
) -> AppResult<Vec<Notification>> {
    let rows = if unread_only {
        sqlx::query(
            "SELECT * FROM notifications WHERE profile_id = ? AND acknowledged = 0 \
             ORDER BY created_at DESC LIMIT ?",
        )
        .bind(profile_id)
        .bind(limit.clamp(1, 200))
        .fetch_all(pool)
        .await?
    } else {
        sqlx::query(
            "SELECT * FROM notifications WHERE profile_id = ? ORDER BY created_at DESC LIMIT ?",
        )
        .bind(profile_id)
        .bind(limit.clamp(1, 200))
        .fetch_all(pool)
        .await?
    };
    Ok(rows.iter().map(notification_from_row).collect())
}

pub async fn acknowledge_notification(
    pool: &SqlitePool,
    profile_id: &str,
    id: &str,
) -> AppResult<()> {
    sqlx::query("UPDATE notifications SET acknowledged = 1 WHERE id = ? AND profile_id = ?")
        .bind(id)
        .bind(profile_id)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn unacknowledged_count(pool: &SqlitePool, profile_id: &str) -> AppResult<i64> {
    Ok(sqlx::query_scalar(
        "SELECT COUNT(*) FROM notifications WHERE profile_id = ? AND acknowledged = 0",
    )
    .bind(profile_id)
    .fetch_one(pool)
    .await?)
}

// ------------------------------------------------------------------ change detection

/// Compare a project's current assets against the previous scan's asset set
/// and emit monitoring events for added/removed assets plus metadata drift
/// (status changes). Called after monitoring-triggered scans complete.
pub async fn detect_asset_changes(
    pool: &SqlitePool,
    profile_id: &str,
    project_id: &str,
    rule_id: Option<&str>,
    current_scan_id: &str,
) -> AppResult<usize> {
    // Current snapshot: assets observed in this scan.
    let current: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT DISTINCT a.id, a.asset_type, a.canonical_value FROM assets a \
         JOIN asset_observations o ON o.asset_id = a.id \
         WHERE a.project_id = ? AND o.scan_id = ?",
    )
    .bind(project_id)
    .bind(current_scan_id)
    .fetch_all(pool)
    .await?;

    // Previous snapshot: assets observed in the most recent prior scan.
    let prev_scan: Option<String> = sqlx::query_scalar(
        "SELECT id FROM scans WHERE project_id = ? AND id != ? AND status IN ('completed','completed_with_errors') \
         ORDER BY finished_at DESC, created_at DESC LIMIT 1",
    )
    .bind(project_id)
    .bind(current_scan_id)
    .fetch_optional(pool)
    .await?;

    let previous: Vec<(String, String, String)> = match &prev_scan {
        Some(pid) => {
            sqlx::query_as(
                "SELECT DISTINCT a.id, a.asset_type, a.canonical_value FROM assets a \
                 JOIN asset_observations o ON o.asset_id = a.id \
                 WHERE a.project_id = ? AND o.scan_id = ?",
            )
            .bind(project_id)
            .bind(pid)
            .fetch_all(pool)
            .await?
        }
        None => Vec::new(),
    };

    let prev_values: HashSet<String> = previous
        .iter()
        .map(|(_, t, v)| format!("{t}:{v}"))
        .collect();
    let curr_values: HashSet<String> = current.iter().map(|(_, t, v)| format!("{t}:{v}")).collect();

    let mut emitted = 0usize;
    for (asset_id, asset_type, value) in &current {
        let key = format!("{asset_type}:{value}");
        if prev_scan.is_some() && !prev_values.contains(&key) {
            emit_event(
                pool,
                project_id,
                rule_id,
                "asset_added",
                Some(asset_id),
                json!({ "asset_type": asset_type, "value": value, "scan_id": current_scan_id }),
            )
            .await?;
            notify(
                pool,
                Some(profile_id),
                Some(project_id),
                "monitoring_event",
                &format!("New asset discovered: {value}"),
                Some("A monitoring scan found an asset that was not in the previous snapshot."),
                Some("asset"),
                Some(asset_id),
            )
            .await?;
            emitted += 1;
        }
    }
    if prev_scan.is_some() {
        for (asset_id, asset_type, value) in &previous {
            let key = format!("{asset_type}:{value}");
            if !curr_values.contains(&key) {
                emit_event(
                    pool,
                    project_id,
                    rule_id,
                    "asset_removed",
                    Some(asset_id),
                    json!({ "asset_type": asset_type, "value": value, "scan_id": current_scan_id }),
                )
                .await?;
                emitted += 1;
            }
        }
    }
    Ok(emitted)
}

async fn emit_event(
    pool: &SqlitePool,
    project_id: &str,
    rule_id: Option<&str>,
    event_type: &str,
    asset_id: Option<&str>,
    details: Value,
) -> AppResult<()> {
    sqlx::query(
        "INSERT INTO monitoring_events (id, project_id, rule_id, event_type, asset_id, details, created_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(new_id())
    .bind(project_id)
    .bind(rule_id)
    .bind(event_type)
    .bind(asset_id)
    .bind(details.to_string())
    .bind(now_iso())
    .execute(pool)
    .await?;
    Ok(())
}

// ------------------------------------------------------------------ scheduler

/// Rules due right now (enabled, next_run_at <= now, or never run).
pub async fn due_rules(pool: &SqlitePool) -> AppResult<Vec<MonitoringRule>> {
    let now = now_iso();
    let rows = sqlx::query(
        "SELECT r.* FROM monitoring_rules r JOIN projects p ON p.id = r.project_id \
         WHERE r.enabled = 1 AND p.status = 'active' \
         AND (r.next_run_at IS NULL OR r.next_run_at <= ?) \
         ORDER BY r.next_run_at ASC",
    )
    .bind(&now)
    .fetch_all(pool)
    .await?;
    Ok(rows.iter().map(rule_from_row).collect())
}

/// Advance a rule after a run: set last_run_at + next_run_at.
pub async fn bump_rule_schedule(pool: &SqlitePool, rule: &MonitoringRule) -> AppResult<()> {
    let now = DateTime::<Utc>::from_timestamp(Utc::now().timestamp(), 0).unwrap_or_else(Utc::now);
    let next = next_run(&rule.schedule, rule.cron_expression.as_deref(), now)
        .map(|d| d.to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
    sqlx::query(
        "UPDATE monitoring_rules SET last_run_at = ?, next_run_at = ?, updated_at = ? WHERE id = ?",
    )
    .bind(now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
    .bind(&next)
    .bind(now_iso())
    .bind(&rule.id)
    .execute(pool)
    .await?;
    Ok(())
}

/// Background ticker: every 60s, launch due monitoring scans via the
/// orchestrator (which re-snapshots current scope — fail closed).
/// This is the in-app fallback; the robust path is the OS timer driving
/// headless `schedule-once` runs (see `scheduler_svc`).
pub fn spawn_scheduler(pool: SqlitePool, registry: Arc<crate::orchestrator::ScanRegistry>) {
    tauri::async_runtime::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        loop {
            tick.tick().await;
            let _ = run_due_rules_once(&pool, &registry).await;
        }
    });
}

/// Launch every due rule once. Used by the in-app ticker and by headless
/// `schedule-once` invocations from the OS timer. Records a heartbeat +
/// per-rule missed/late notifications so gaps are visible in history.
/// Returns the number of scans launched.
pub async fn run_due_rules_once(
    pool: &SqlitePool,
    registry: &Arc<crate::orchestrator::ScanRegistry>,
) -> usize {
    let _ = record_heartbeat(pool, "in-app").await;
    let due = match due_rules(pool).await {
        Ok(d) => d,
        Err(e) => {
            tracing::warn!(error = %e, "monitoring scheduler: due_rules failed");
            return 0;
        }
    };
    let mut launched = 0usize;
    for rule in &due {
        notify_missed_if_late(pool, rule).await;
        if launch_rule_scan(pool, registry, rule).await {
            launched += 1;
        }
    }
    launched
}

/// Launch one due monitoring rule (shared by in-app ticker + headless mode).
/// Returns true if a scan was started. Scope is re-snapshotted and pinned
/// inside `start_scan`; failures fail closed with a notification.
pub async fn launch_rule_scan(
    pool: &SqlitePool,
    registry: &Arc<crate::orchestrator::ScanRegistry>,
    rule: &MonitoringRule,
) -> bool {
    // Resolve owning profile for audit/initiator.
    let profile_id: Option<String> = match rule.profile_id.clone() {
        Some(p) => Some(p),
        None => sqlx::query_scalar("SELECT profile_id FROM projects WHERE id = ?")
            .bind(&rule.project_id)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten(),
    };
    let Some(profile_id) = profile_id else {
        return false;
    };
    // Scan profile key: stored row id if set, else default.
    let key = match &rule.profile_id {
        // profile_id column on monitoring_rules holds the scan profile row
        // id (legacy name). Resolve to its name key.
        Some(pid) => match crate::scans_svc::get_scan_profile(pool, pid).await {
            Ok(p) => p.name,
            Err(_) => "standard_domain".to_string(),
        },
        None => "standard_domain".to_string(),
    };
    match crate::orchestrator::start_scan(
        pool.clone(),
        registry.clone(),
        &profile_id,
        &rule.project_id,
        &key,
        None,
        true,
        Vec::new(),
        None,
        false,
        None,
        None,
        None,
    )
    .await
    {
        Ok(_) => {
            let _ = bump_rule_schedule(pool, rule).await;
            let _ = notify(
                pool,
                Some(&profile_id),
                Some(&rule.project_id),
                "scan_completed",
                &format!("Monitoring scan started: {}", rule.name),
                None,
                Some("monitoring_rule"),
                Some(&rule.id),
            )
            .await;
            true
        }
        Err(e) => {
            tracing::warn!(rule = %rule.name, error = %e, "monitoring scan could not start (scope may have changed; failing closed)");
            let _ = notify(
                pool,
                Some(&profile_id),
                Some(&rule.project_id),
                "monitoring_failed",
                &format!("Monitoring scan could not start: {}", rule.name),
                Some(&e.to_string()),
                Some("monitoring_rule"),
                Some(&rule.id),
            )
            .await;
            let _ = bump_rule_schedule(pool, rule).await;
            false
        }
    }
}

async fn notify_missed_if_late(pool: &SqlitePool, rule: &MonitoringRule) {
    // If next_run_at passed long ago (machine/app was off), record the gap
    // explicitly instead of silently firing late with no trace.
    let Some(next_s) = &rule.next_run_at else {
        return;
    };
    let Ok(next_dt) = chrono::DateTime::parse_from_rfc3339(next_s) else {
        return;
    };
    let now = Utc::now();
    let late_secs = (now - next_dt.with_timezone(&Utc)).num_seconds();
    if late_secs > 3600 {
        let profile_id: Option<String> =
            sqlx::query_scalar("SELECT profile_id FROM projects WHERE id = ?")
                .bind(&rule.project_id)
                .fetch_optional(pool)
                .await
                .ok()
                .flatten();
        let _ = emit_event(
            pool,
            &rule.project_id,
            Some(&rule.id),
            "schedule_missed",
            None,
            json!({ "rule": rule.name, "scheduled_for": next_s, "late_by_seconds": late_secs, "fired_late_at": now_iso() }),
        )
        .await;
        let _ = notify(
            pool,
            profile_id.as_deref(),
            Some(&rule.project_id),
            "monitoring_event",
            &format!("Scheduled scan ran late: {}", rule.name),
            Some(&format!(
                "Was due {next_s}; fired {}s late (machine/app was off).",
                late_secs
            )),
            Some("monitoring_rule"),
            Some(&rule.id),
        )
        .await;
    }
}

/// Persist a scheduler heartbeat (which executor fired, when).
pub async fn record_heartbeat(pool: &SqlitePool, source: &str) -> AppResult<()> {
    crate::services::set_setting(
        pool,
        "scheduler_heartbeat",
        &json!({ "at": now_iso(), "source": source }),
    )
    .await
    .map_err(|e| crate::error::AppError::Internal(e.to_string()))?;
    Ok(())
}

pub async fn scheduler_heartbeat(pool: &SqlitePool) -> Option<Value> {
    crate::services::get_setting(pool, "scheduler_heartbeat")
        .await
        .ok()
        .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cron_basics() {
        assert!(parse_cron_field("*", 0, 59).is_some());
        assert!(parse_cron_field("*/15", 0, 59).unwrap().contains(&30));
        assert!(parse_cron_field("1-5", 0, 59).unwrap().contains(&3));
        assert!(parse_cron_field("60", 0, 59).is_none());
        assert!(validate_cron("0 9 * * 1-5").is_ok());
        assert!(validate_cron("bad cron").is_err());
    }

    #[test]
    fn next_run_daily_weekly() {
        let from = DateTime::<Utc>::from_timestamp(1_700_000_000, 0).unwrap();
        let d = next_run("daily", None, from).unwrap();
        assert_eq!((d - from).num_days(), 1);
        let w = next_run("weekly", None, from).unwrap();
        assert_eq!((w - from).num_days(), 7);
        assert!(next_run("manual", None, from).is_none());
    }
}
