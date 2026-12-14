//! Scan profiles, scan lifecycle records, and stage persistence (Phases 2-3).
//!
//! A scan row pins: profile snapshot, scope revision + scope snapshot,
//! initiating profile, correlation id, and tool versions — so historical
//! results stay explainable even after scope/tools change.

use serde_json::{json, Value};
use sqlx::{Row, SqlitePool};

use crate::error::{AppError, AppResult};
use crate::models::{Scan, ScanProfile, ScanStage};
use crate::services::{audit, get_project, new_id, now_iso};

/// Built-in profile keys → stage lists. Profiles can never override scope.
pub fn builtin_profiles() -> Vec<(String, Value)> {
    vec![
        (
            "passive_discovery".into(),
            json!({
                "label": "Passive Discovery",
                "stages": ["subdomain_passive", "dns_resolve"],
                "concurrency": 4, "rate_limit_per_sec": 5, "timeout_secs": 30,
                "request_budget": 2000
            }),
        ),
        (
            "quick_web".into(),
            json!({
                "label": "Quick Web Assessment",
                "stages": ["dns_resolve", "http_probe", "web_checks", "tls_inspect"],
                "concurrency": 4, "rate_limit_per_sec": 5, "timeout_secs": 20,
                "request_budget": 20000
            }),
        ),
        (
            "standard_domain".into(),
            json!({
                "label": "Standard Domain Assessment",
                "stages": ["subdomain_passive", "dns_resolve", "http_probe", "web_checks", "tls_inspect", "port_scan"],
                "concurrency": 6, "rate_limit_per_sec": 8, "timeout_secs": 25,
                "request_budget": 60000,
                "port_top": 100, "port_batch": 50
            }),
        ),
        (
            "full_authorized".into(),
            json!({
                "label": "Full Authorized Assessment",
                "stages": ["subdomain_passive", "dns_resolve", "http_probe", "web_checks", "tls_inspect", "port_scan", "crawl", "template_checks"],
                "concurrency": 6, "rate_limit_per_sec": 8, "timeout_secs": 25,
                "request_budget": 120000,
                "crawl_max_pages": 300, "crawl_max_depth": 2,
                "port_top": 100, "port_batch": 50
            }),
        ),
        (
            "deep".into(),
            json!({
                "label": "Deep Assessment (opt-in, slower)",
                "stages": ["subdomain_passive", "dns_resolve", "http_probe", "web_checks", "tls_inspect", "port_scan", "crawl", "template_checks", "content_discovery", "waf_check", "dast_passive"],
                "concurrency": 12, "rate_limit_per_sec": 15, "timeout_secs": 25,
                "request_budget": 250000,
                "tool_timeout_secs": 600,
                "crawl_max_pages": 500, "crawl_max_depth": 3, "crawl_max_duration_secs": 300,
                "port_top": 200, "port_batch": 50,
                "content_max_hosts": 100, "content_threads": 20,
                "testssl_max_hosts": 25,
                "tool_timeouts": { "nuclei": 300, "katana": 300, "nmap": 300 }
            }),
        ),
        (
            "custom".into(),
            json!({
                "label": "Custom Assessment",
                "stages": ["dns_resolve", "http_probe"],
                "concurrency": 4, "rate_limit_per_sec": 5, "timeout_secs": 20,
                "request_budget": 20000
            }),
        ),
    ]
}

/// All valid stage keys the orchestrator understands.
pub const ALL_STAGES: &[&str] = &[
    "subdomain_passive",
    "dns_resolve",
    "http_probe",
    "web_checks",
    "tls_inspect",
    "port_scan",
    "crawl",
    "template_checks",
    "content_discovery",
    "waf_check",
    "dast_passive",
];

pub fn validate_stages(stages: &[String]) -> AppResult<()> {
    for s in stages {
        if !ALL_STAGES.contains(&s.as_str()) {
            return Err(AppError::Validation(format!("unknown scan stage: {s}")));
        }
    }
    Ok(())
}

fn profile_from_row(r: &sqlx::sqlite::SqliteRow) -> ScanProfile {
    let cfg_raw: String = r.try_get("config").unwrap_or_else(|_| "{}".into());
    ScanProfile {
        id: r.try_get("id").unwrap_or_default(),
        project_id: r.try_get("project_id").ok().flatten(),
        name: r.try_get("name").unwrap_or_default(),
        is_builtin: r.try_get::<i64, _>("is_builtin").unwrap_or(0) == 1,
        config: serde_json::from_str(&cfg_raw).unwrap_or_else(|_| json!({})),
        created_at: r.try_get("created_at").unwrap_or_default(),
        updated_at: r.try_get("updated_at").unwrap_or_default(),
    }
}

fn scan_from_row(r: &sqlx::sqlite::SqliteRow) -> Scan {
    let ps_raw: String = r
        .try_get("profile_snapshot")
        .unwrap_or_else(|_| "{}".into());
    let ss_raw: String = r.try_get("scope_snapshot").unwrap_or_else(|_| "[]".into());
    let sum_raw: String = r.try_get("summary").unwrap_or_else(|_| "{}".into());
    Scan {
        id: r.try_get("id").unwrap_or_default(),
        project_id: r.try_get("project_id").unwrap_or_default(),
        profile_id: r.try_get("profile_id").ok().flatten(),
        profile_snapshot: serde_json::from_str(&ps_raw).unwrap_or_else(|_| json!({})),
        scope_revision: r.try_get("scope_revision").ok().flatten(),
        scope_snapshot: serde_json::from_str(&ss_raw).unwrap_or_else(|_| json!([])),
        initiated_by: r.try_get("initiated_by").ok().flatten(),
        correlation_id: r.try_get("correlation_id").unwrap_or_default(),
        status: r.try_get("status").unwrap_or_default(),
        started_at: r.try_get("started_at").ok().flatten(),
        finished_at: r.try_get("finished_at").ok().flatten(),
        summary: serde_json::from_str(&sum_raw).unwrap_or_else(|_| json!({})),
        error_details: r.try_get("error_details").ok().flatten(),
        created_at: r.try_get("created_at").unwrap_or_default(),
        updated_at: r.try_get("updated_at").unwrap_or_default(),
    }
}

fn stage_from_row(r: &sqlx::sqlite::SqliteRow) -> ScanStage {
    let det_raw: String = r.try_get("details").unwrap_or_else(|_| "{}".into());
    ScanStage {
        id: r.try_get("id").unwrap_or_default(),
        scan_id: r.try_get("scan_id").unwrap_or_default(),
        stage_key: r.try_get("stage_key").unwrap_or_default(),
        status: r.try_get("status").unwrap_or_default(),
        started_at: r.try_get("started_at").ok().flatten(),
        finished_at: r.try_get("finished_at").ok().flatten(),
        details: serde_json::from_str(&det_raw).unwrap_or_else(|_| json!({})),
        error_details: r.try_get("error_details").ok().flatten(),
    }
}

/// Seed built-in profiles if absent (project_id NULL rows).
pub async fn ensure_builtin_profiles(pool: &SqlitePool) -> AppResult<()> {
    let now = now_iso();
    for (key, cfg) in builtin_profiles() {
        let exists: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM scan_profiles WHERE project_id IS NULL AND name = ?",
        )
        .bind(&key)
        .fetch_one(pool)
        .await?;
        if exists == 0 {
            sqlx::query(
                "INSERT INTO scan_profiles (id, project_id, name, is_builtin, config, created_at, updated_at) \
                 VALUES (?, NULL, ?, 1, ?, ?, ?)",
            )
            .bind(new_id())
            .bind(&key)
            .bind(cfg.to_string())
            .bind(&now)
            .bind(&now)
            .execute(pool)
            .await?;
        } else {
            // Merge additive keys (timeouts/budgets/caps) into the stored
            // builtin config so existing DBs pick up new defaults without
            // clobbering stage lists or labels users may have edited.
            let row: Option<String> = sqlx::query_scalar(
                "SELECT config FROM scan_profiles WHERE project_id IS NULL AND name = ?",
            )
            .bind(&key)
            .fetch_optional(pool)
            .await?;
            if let Some(raw) = row {
                let mut stored: Value = serde_json::from_str(&raw).unwrap_or_else(|_| json!({}));
                let mut changed = false;
                if let (Value::Object(base), Value::Object(fresh)) = (&mut stored, &cfg) {
                    for (k, v) in fresh {
                        if !base.contains_key(k) {
                            base.insert(k.clone(), v.clone());
                            changed = true;
                        }
                    }
                    // Stale-budget upgrade: request_budget was dead config
                    // (never counted) until recently, so stored values
                    // (500/1000/5000/20000) are far below real per-stage
                    // work at scale. Bump known-stale values to the fresh
                    // default; deliberate larger custom values are kept.
                    const STALE_BUDGETS: &[u64] = &[500, 1000, 5000];
                    if let (Some(cur), Some(fresh_budget)) = (
                        base.get("request_budget").and_then(|v| v.as_u64()),
                        fresh.get("request_budget").and_then(|v| v.as_u64()),
                    ) {
                        if STALE_BUDGETS.contains(&cur) && fresh_budget > cur {
                            base.insert("request_budget".into(), serde_json::json!(fresh_budget));
                            changed = true;
                        }
                    }
                }
                if changed {
                    sqlx::query(
                        "UPDATE scan_profiles SET config = ?, updated_at = ? \
                         WHERE project_id IS NULL AND name = ?",
                    )
                    .bind(stored.to_string())
                    .bind(&now)
                    .bind(&key)
                    .execute(pool)
                    .await?;
                }
            }
        }
    }
    Ok(())
}

pub async fn list_scan_profiles(
    pool: &SqlitePool,
    profile_id: &str,
    project_id: Option<&str>,
) -> AppResult<Vec<ScanProfile>> {
    if let Some(pid) = project_id {
        get_project(pool, profile_id, pid).await?;
    }
    let rows = match project_id {
        Some(pid) => {
            sqlx::query(
                "SELECT * FROM scan_profiles WHERE project_id IS NULL OR project_id = ? \
                 ORDER BY is_builtin DESC, name ASC",
            )
            .bind(pid)
            .fetch_all(pool)
            .await?
        }
        None => {
            sqlx::query("SELECT * FROM scan_profiles WHERE project_id IS NULL ORDER BY name ASC")
                .fetch_all(pool)
                .await?
        }
    };
    Ok(rows.iter().map(profile_from_row).collect())
}

pub async fn get_scan_profile(pool: &SqlitePool, id: &str) -> AppResult<ScanProfile> {
    let row = sqlx::query("SELECT * FROM scan_profiles WHERE id = ?")
        .bind(id)
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("scan profile not found: {id}")))?;
    Ok(profile_from_row(&row))
}

/// Resolve a built-in key ("passive_discovery"...) or a stored profile id.
pub async fn resolve_profile(pool: &SqlitePool, key_or_id: &str) -> AppResult<(String, Value)> {
    // Stored id first.
    if let Ok(p) = get_scan_profile(pool, key_or_id).await {
        return Ok((p.id, p.config));
    }
    let row =
        sqlx::query("SELECT id, config FROM scan_profiles WHERE project_id IS NULL AND name = ?")
            .bind(key_or_id)
            .fetch_optional(pool)
            .await?;
    match row {
        Some(r) => {
            let cfg_raw: String = r.try_get("config").unwrap_or_else(|_| "{}".into());
            let cfg: Value = serde_json::from_str(&cfg_raw).unwrap_or_else(|_| json!({}));
            Ok((r.try_get("id").unwrap_or_default(), cfg))
        }
        None => Err(AppError::NotFound(format!(
            "scan profile not found: {key_or_id}"
        ))),
    }
}

pub async fn create_custom_profile(
    pool: &SqlitePool,
    profile_id: &str,
    project_id: &str,
    name: &str,
    config: Value,
) -> AppResult<ScanProfile> {
    get_project(pool, profile_id, project_id).await?;
    let name = validate_profile_name(name)?;
    let stages: Vec<String> = config
        .get("stages")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    if stages.is_empty() {
        return Err(AppError::Validation(
            "custom profile needs at least one stage".into(),
        ));
    }
    validate_stages(&stages)?;
    let now = now_iso();
    let id = new_id();
    sqlx::query(
        "INSERT INTO scan_profiles (id, project_id, name, is_builtin, config, created_at, updated_at) \
         VALUES (?, ?, ?, 0, ?, ?, ?)",
    )
    .bind(&id)
    .bind(project_id)
    .bind(&name)
    .bind(config.to_string())
    .bind(&now)
    .bind(&now)
    .execute(pool)
    .await?;
    audit(
        pool,
        Some(profile_id),
        "scan_profile.created",
        Some("scan_profile"),
        Some(&id),
        json!({ "name": name }),
    )
    .await?;
    get_scan_profile(pool, &id).await
}

fn validate_profile_name(name: &str) -> AppResult<String> {
    let t = name.trim();
    if t.is_empty() || t.len() > 120 {
        return Err(AppError::Validation(
            "profile name must be 1-120 characters".into(),
        ));
    }
    Ok(t.to_string())
}

/// Create a scan row in `queued` status with stage rows.
#[allow(clippy::too_many_arguments)] // scan snapshot fields
pub async fn create_scan(
    pool: &SqlitePool,
    profile_id: &str,
    project_id: &str,
    scan_profile_id: &str,
    profile_config: &Value,
    scope_revision: Option<i64>,
    scope_snapshot: &Value,
    stages: &[String],
) -> AppResult<Scan> {
    get_project(pool, profile_id, project_id).await?;
    let now = now_iso();
    let id = new_id();
    let correlation_id = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO scans (id, project_id, profile_id, profile_snapshot, scope_revision, scope_snapshot, \
         initiated_by, correlation_id, status, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'queued', ?, ?)",
    )
    .bind(&id)
    .bind(project_id)
    .bind(scan_profile_id)
    .bind(profile_config.to_string())
    .bind(scope_revision)
    .bind(scope_snapshot.to_string())
    .bind(profile_id)
    .bind(&correlation_id)
    .bind(&now)
    .bind(&now)
    .execute(pool)
    .await?;
    for stage in stages {
        sqlx::query(
            "INSERT INTO scan_stages (id, scan_id, stage_key, status, details) VALUES (?, ?, ?, 'queued', '{}')",
        )
        .bind(new_id())
        .bind(&id)
        .bind(stage)
        .execute(pool)
        .await?;
    }
    audit(
        pool,
        Some(profile_id),
        "scan.created",
        Some("scan"),
        Some(&id),
        json!({ "project_id": project_id, "correlation_id": correlation_id }),
    )
    .await?;
    get_scan(pool, profile_id, &id).await
}

pub async fn get_scan(pool: &SqlitePool, profile_id: &str, scan_id: &str) -> AppResult<Scan> {
    let row = sqlx::query(
        "SELECT s.* FROM scans s JOIN projects p ON p.id = s.project_id \
         WHERE s.id = ? AND p.profile_id = ?",
    )
    .bind(scan_id)
    .bind(profile_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound(format!("scan not found: {scan_id}")))?;
    Ok(scan_from_row(&row))
}

pub async fn list_scans(
    pool: &SqlitePool,
    profile_id: &str,
    project_filter: Option<&str>,
    limit: i64,
    offset: i64,
) -> AppResult<(Vec<Scan>, i64)> {
    if let Some(pid) = project_filter {
        get_project(pool, profile_id, pid).await?;
    }
    let mut where_clause = String::from("WHERE p.profile_id = ?");
    if project_filter.is_some() {
        where_clause.push_str(" AND s.project_id = ?");
    }
    let count_sql = format!(
        "SELECT COUNT(*) FROM scans s JOIN projects p ON p.id = s.project_id {where_clause}"
    );
    let mut cq =
        sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(count_sql.clone())).bind(profile_id);
    if let Some(pid) = project_filter {
        cq = cq.bind(pid);
    }
    let total = cq.fetch_one(pool).await?;

    let sql = format!(
        "SELECT s.* FROM scans s JOIN projects p ON p.id = s.project_id {where_clause} \
         ORDER BY s.created_at DESC LIMIT ? OFFSET ?"
    );
    let mut b = sqlx::query(sqlx::AssertSqlSafe(sql.clone())).bind(profile_id);
    if let Some(pid) = project_filter {
        b = b.bind(pid);
    }
    let rows = b
        .bind(limit.clamp(1, 200))
        .bind(offset.max(0))
        .fetch_all(pool)
        .await?;
    Ok((rows.iter().map(scan_from_row).collect(), total))
}

pub async fn list_scan_stages(pool: &SqlitePool, scan_id: &str) -> AppResult<Vec<ScanStage>> {
    let rows = sqlx::query("SELECT * FROM scan_stages WHERE scan_id = ? ORDER BY rowid ASC")
        .bind(scan_id)
        .fetch_all(pool)
        .await?;
    Ok(rows.iter().map(stage_from_row).collect())
}

pub async fn set_scan_status(
    pool: &SqlitePool,
    scan_id: &str,
    status: &str,
    summary: Option<&Value>,
    error_details: Option<&str>,
) -> AppResult<()> {
    let now = now_iso();
    let started = if status == "running" {
        Some(now.clone())
    } else {
        None
    };
    let finished =
        if ["completed", "completed_with_errors", "failed", "cancelled"].contains(&status) {
            Some(now.clone())
        } else {
            None
        };
    sqlx::query(
        "UPDATE scans SET status = ?, started_at = COALESCE(?, started_at), finished_at = COALESCE(?, finished_at), \
         summary = COALESCE(?, summary), error_details = COALESCE(?, error_details), updated_at = ? WHERE id = ?",
    )
    .bind(status)
    .bind(&started)
    .bind(&finished)
    .bind(summary.map(|v| v.to_string()))
    .bind(error_details)
    .bind(&now)
    .bind(scan_id)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn set_stage_status(
    pool: &SqlitePool,
    scan_id: &str,
    stage_key: &str,
    status: &str,
    details: Option<&Value>,
    error_details: Option<&str>,
) -> AppResult<()> {
    let now = now_iso();
    let started = if status == "running" {
        Some(now.clone())
    } else {
        None
    };
    let finished = if [
        "completed",
        "completed_with_errors",
        "failed",
        "cancelled",
        "skipped",
    ]
    .contains(&status)
    {
        Some(now.clone())
    } else {
        None
    };
    sqlx::query(
        "UPDATE scan_stages SET status = ?, started_at = COALESCE(?, started_at), finished_at = COALESCE(?, finished_at), \
         details = COALESCE(?, details), error_details = COALESCE(?, error_details) \
         WHERE scan_id = ? AND stage_key = ?",
    )
    .bind(status)
    .bind(&started)
    .bind(&finished)
    .bind(details.map(|v| v.to_string()))
    .bind(error_details)
    .bind(scan_id)
    .bind(stage_key)
    .execute(pool)
    .await?;
    Ok(())
}

/// Recover scans left in non-terminal states by a crash/forced exit:
/// mark them failed with a clear reason, preserving partial results.
pub async fn recover_interrupted_scans(pool: &SqlitePool) -> AppResult<usize> {
    let rows = sqlx::query_scalar::<_, String>(
        "SELECT id FROM scans WHERE status IN ('running','cancelling','queued','awaiting_confirmation')",
    )
    .fetch_all(pool)
    .await?;
    let n = rows.len();
    for id in &rows {
        set_scan_status(
            pool,
            id,
            "failed",
            None,
            Some("Application exited while this scan was in progress. Partial results already stored are preserved."),
        )
        .await?;
        sqlx::query(
            "UPDATE scan_stages SET status = 'failed', finished_at = ?, \
             error_details = COALESCE(error_details, 'Interrupted by application exit') \
             WHERE scan_id = ? AND status IN ('running','queued')",
        )
        .bind(now_iso())
        .bind(id)
        .execute(pool)
        .await?;
    }
    Ok(n)
}

// ------------------------------------------------------------------ scan logs (live tail)

/// Append a log line (persisted + returned for event streaming by callers).
pub async fn append_log(
    pool: &SqlitePool,
    scan_id: &str,
    project_id: &str,
    stage_key: &str,
    level: &str,
    message: &str,
) -> AppResult<()> {
    let level = match level {
        "debug" | "success" | "warn" | "error" => level,
        _ => "info",
    };
    sqlx::query(
        "INSERT INTO scan_logs (id, scan_id, project_id, stage_key, level, message, created_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(new_id())
    .bind(scan_id)
    .bind(project_id)
    .bind(stage_key)
    .bind(level)
    .bind(message)
    .bind(now_iso())
    .execute(pool)
    .await?;
    Ok(())
}

/// Batched log flush: one multi-row INSERT for a whole stage's lines.
pub async fn append_logs_batch(
    pool: &SqlitePool,
    scan_id: &str,
    project_id: &str,
    rows: &[(String, String, String)],
) -> AppResult<()> {
    if rows.is_empty() {
        return Ok(());
    }
    let now = now_iso();
    // Build VALUES (?, ?, ?, ?, ?, ?, ?), ... with bound params (sqlite
    // variable limit is generous; stage batches are a few hundred rows).
    let mut sql = String::from(
        "INSERT INTO scan_logs (id, scan_id, project_id, stage_key, level, message, created_at) VALUES ",
    );
    for (i, _) in rows.iter().enumerate() {
        if i > 0 {
            sql.push_str(", ");
        }
        sql.push_str("(?, ?, ?, ?, ?, ?, ?)");
    }
    let mut q = sqlx::query(sqlx::AssertSqlSafe(sql));
    for (stage_key, level, message) in rows {
        let level = match level.as_str() {
            "debug" | "success" | "warn" | "error" => level.as_str(),
            _ => "info",
        };
        q = q
            .bind(new_id())
            .bind(scan_id)
            .bind(project_id)
            .bind(stage_key)
            .bind(level)
            .bind(message)
            .bind(&now);
    }
    q.execute(pool).await?;
    Ok(())
}

pub async fn list_logs(
    pool: &SqlitePool,
    scan_id: &str,
    limit: i64,
) -> AppResult<Vec<crate::models::ScanLog>> {
    let rows = sqlx::query(
        "SELECT * FROM scan_logs WHERE scan_id = ? ORDER BY created_at ASC, rowid ASC LIMIT ?",
    )
    .bind(scan_id)
    .bind(limit.clamp(1, 5000))
    .fetch_all(pool)
    .await?;
    Ok(rows
        .iter()
        .map(|r| crate::models::ScanLog {
            id: r.try_get("id").unwrap_or_default(),
            scan_id: r.try_get("scan_id").unwrap_or_default(),
            project_id: r.try_get("project_id").unwrap_or_default(),
            stage_key: r.try_get("stage_key").unwrap_or_default(),
            level: r.try_get("level").unwrap_or_else(|_| "info".into()),
            message: r.try_get("message").unwrap_or_default(),
            created_at: r.try_get("created_at").unwrap_or_default(),
        })
        .collect())
}
