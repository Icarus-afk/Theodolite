//! Vulnerability management service (PRD §6.6, Phase 4).
//!
//! * Normalization: every scanner finding maps to one schema; Theodolite
//!   severity and scanner severity are stored separately.
//! * Dedup/correlation: a stable fingerprint (project-scoped SHA-256 of
//!   category + asset + location + normalized title) merges repeat reports
//!   into one finding with many observations — different tools corroborate
//!   the same finding instead of duplicating it.
//! * Status lifecycle: new → confirmed / false_positive / accepted_risk /
//!   fixed / reopened, every transition recorded in
//!   `finding_status_history` and `audit_events`.
//! * Retest: re-observing a previously-fixed finding reopens it; observing
//!   an open finding refreshes last_detected; absence is handled by the
//!   retest workflow marking still-open findings only when the retest
//!   explicitly ran the same checks (caller decides).

use serde_json::json;
use sha2::Digest;
use sqlx::{Row, SqlitePool};

use crate::engines::NormalizedFinding;
use crate::error::{AppError, AppResult};
use crate::models::{
    Evidence, FacetCount, Finding, FindingDetail, FindingFacets, FindingObservation,
    FindingStatusCounts, FindingStatusHistoryEntry, SeverityCounts,
};
use crate::services::{audit, get_project, new_id, now_iso};

pub const SEVERITIES: &[&str] = &["informational", "low", "medium", "high", "critical"];
pub const CONFIDENCES: &[&str] = &["low", "medium", "high"];
pub const STATUSES: &[&str] = &[
    "new",
    "confirmed",
    "false_positive",
    "accepted_risk",
    "fixed",
    "reopened",
];

/// Map a free-form scanner severity onto Theodolite's normalized scale.
pub fn normalize_severity(raw: &str) -> String {
    let s = raw.trim().to_ascii_lowercase();
    match s.as_str() {
        "critical" | "crit" | "5" | "9" | "100" => "critical".into(),
        "high" | "4" | "7" | "8" | "70" | "80" | "90" => "high".into(),
        "medium" | "med" | "moderate" | "3" | "5.0" | "50" | "60" => "medium".into(),
        "low" | "2" | "40" => "low".into(),
        "informational" | "info" | "information" | "none" | "0" | "1" | "20" | "30" => {
            "informational".into()
        }
        "warning" | "warn" => "medium".into(),
        "error" => "high".into(),
        other => {
            // Numeric strings like "7.5".
            if let Ok(n) = other.parse::<f64>() {
                if n >= 9.0 {
                    return "critical".into();
                } else if n >= 7.0 {
                    return "high".into();
                } else if n >= 4.0 {
                    return "medium".into();
                } else if n > 0.0 {
                    return "low".into();
                }
            }
            "informational".into()
        }
    }
}

pub fn normalize_confidence(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "high" => "high".into(),
        "medium" | "med" => "medium".into(),
        _ => "low".into(),
    }
}

/// Stable, context-aware fingerprint for dedup/correlation.
pub fn fingerprint(
    category: Option<&str>,
    asset_type: Option<&str>,
    asset_value: Option<&str>,
    location: Option<&str>,
    title: &str,
) -> String {
    let mut hasher = sha2::Sha256::new();
    let normalized_title = title
        .trim()
        .to_ascii_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let parts = [
        category.unwrap_or("").trim().to_ascii_lowercase(),
        asset_type.unwrap_or("").trim().to_ascii_lowercase(),
        asset_value.unwrap_or("").trim().to_ascii_lowercase(),
        location.unwrap_or("").trim().to_ascii_lowercase(),
        normalized_title,
    ];
    for p in &parts {
        hasher.update(p.as_bytes());
        hasher.update(b"|");
    }
    hex::encode(hasher.finalize())
}

fn finding_from_row(r: &sqlx::sqlite::SqliteRow) -> Finding {
    let refs_raw: String = r.try_get("external_refs").unwrap_or_else(|_| "[]".into());
    Finding {
        id: r.try_get("id").unwrap_or_default(),
        project_id: r.try_get("project_id").unwrap_or_default(),
        asset_id: r.try_get("asset_id").ok().flatten(),
        fingerprint: r.try_get("fingerprint").unwrap_or_default(),
        title: r.try_get("title").unwrap_or_default(),
        description: r.try_get("description").ok().flatten(),
        category: r.try_get("category").ok().flatten(),
        severity: r
            .try_get("severity")
            .unwrap_or_else(|_| "informational".into()),
        scanner_severity: r.try_get("scanner_severity").ok().flatten(),
        confidence: r.try_get("confidence").unwrap_or_else(|_| "low".into()),
        status: r.try_get("status").unwrap_or_else(|_| "new".into()),
        location: r.try_get("location").ok().flatten(),
        remediation: r.try_get("remediation").ok().flatten(),
        external_refs: serde_json::from_str(&refs_raw).unwrap_or_default(),
        first_detected_at: r.try_get("first_detected_at").unwrap_or_default(),
        last_detected_at: r.try_get("last_detected_at").unwrap_or_default(),
        fixed_at: r.try_get("fixed_at").ok().flatten(),
        reopened_at: r.try_get("reopened_at").ok().flatten(),
        created_at: r.try_get("created_at").unwrap_or_default(),
        updated_at: r.try_get("updated_at").unwrap_or_default(),
    }
}

/// Ingest one normalized finding. Correlates by fingerprint within the
/// project; appends an observation (and evidence) even on duplicates.
/// Handles retest semantics: re-observing a fixed finding reopens it.
/// Returns (finding_id, created_new).
pub async fn ingest_finding(
    pool: &SqlitePool,
    project_id: &str,
    scan_id: Option<&str>,
    source: &str,
    nf: &NormalizedFinding,
    asset_id: Option<&str>,
) -> AppResult<(String, bool)> {
    let severity = if SEVERITIES.contains(&nf.severity.as_str()) {
        nf.severity.clone()
    } else {
        normalize_severity(&nf.severity)
    };
    let confidence = normalize_confidence(&nf.confidence);
    let fp = fingerprint(
        nf.category.as_deref(),
        nf.affected_asset_type.as_deref(),
        nf.affected_asset_value.as_deref(),
        nf.location.as_deref(),
        &nf.title,
    );
    let now = now_iso();

    let existing: Option<(String, String, String)> = sqlx::query_as(
        "SELECT id, status, severity FROM findings WHERE project_id = ? AND fingerprint = ?",
    )
    .bind(project_id)
    .bind(&fp)
    .fetch_optional(pool)
    .await?;

    let (finding_id, created) = match existing {
        Some((eid, estatus, _esev)) => {
            // Refresh last-detection; re-open fixed findings (retest hit).
            if estatus == "fixed" {
                sqlx::query(
                    "UPDATE findings SET last_detected_at = ?, status = 'reopened', \
                     reopened_at = ?, fixed_at = NULL, updated_at = ? WHERE id = ?",
                )
                .bind(&now)
                .bind(&now)
                .bind(&now)
                .bind(&eid)
                .execute(pool)
                .await?;
                insert_history(
                    pool,
                    &eid,
                    Some("fixed"),
                    "reopened",
                    None,
                    Some("Retest observed the issue again"),
                )
                .await?;
            } else {
                sqlx::query(
                    "UPDATE findings SET last_detected_at = ?, updated_at = ? WHERE id = ?",
                )
                .bind(&now)
                .bind(&now)
                .bind(&eid)
                .execute(pool)
                .await?;
            }
            (eid, false)
        }
        None => {
            let id = new_id();
            sqlx::query(
                "INSERT INTO findings (id, project_id, asset_id, fingerprint, title, description, category, \
                 severity, scanner_severity, confidence, status, location, remediation, external_refs, \
                 first_detected_at, last_detected_at, created_at, updated_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'new', ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(&id)
            .bind(project_id)
            .bind(asset_id.or(nf_asset_id_hint(nf, None)))
            .bind(&fp)
            .bind(&nf.title)
            .bind(&nf.description)
            .bind(&nf.category)
            .bind(&severity)
            .bind(&nf.scanner_severity)
            .bind(&confidence)
            .bind(&nf.location)
            .bind(&nf.remediation)
            .bind(json!(nf.external_refs).to_string())
            .bind(&now)
            .bind(&now)
            .bind(&now)
            .bind(&now)
            .execute(pool)
            .await?;
            insert_history(pool, &id, None, "new", None, Some("First detected")).await?;
            (id, true)
        }
    };

    // Observation (source attribution for correlation).
    sqlx::query(
        "INSERT INTO finding_observations (id, finding_id, scan_id, source, scanner_severity, observed_at, payload) \
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(new_id())
    .bind(&finding_id)
    .bind(scan_id)
    .bind(source)
    .bind(&nf.scanner_severity)
    .bind(&now)
    .bind(nf.metadata.to_string())
    .execute(pool)
    .await?;

    // Evidence payloads (already redacted by producers). Identical
    // content re-observed for the same finding is skipped (hash check) —
    // web_checks clones the same exchange evidence into every finding.
    let mut seen_hashes: std::collections::HashSet<String> = std::collections::HashSet::new();
    for ev in &nf.evidence {
        let content = ev
            .get("content")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let ev_type = ev
            .get("evidence_type")
            .and_then(|v| v.as_str())
            .unwrap_or("scanner_output")
            .to_string();
        let hash = content.as_ref().map(|c| {
            let mut h = sha2::Sha256::new();
            h.update(c.as_bytes());
            hex::encode(h.finalize())
        });
        if let Some(h) = &hash {
            if !seen_hashes.insert(h.clone()) {
                continue;
            }
            let exists: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM evidence WHERE finding_id = ? AND content_hash = ?",
            )
            .bind(&finding_id)
            .bind(h)
            .fetch_one(pool)
            .await
            .unwrap_or(0);
            if exists > 0 {
                continue;
            }
        }
        sqlx::query(
            "INSERT INTO evidence (id, finding_id, asset_id, evidence_type, source_adapter, collected_at, \
             content, content_hash, redaction_metadata, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(new_id())
        .bind(&finding_id)
        .bind(asset_id)
        .bind(&ev_type)
        .bind(source)
        .bind(&now)
        .bind(&content)
        .bind(&hash)
        .bind(json!({ "redacted": true }).to_string())
        .bind(&now)
        .execute(pool)
        .await?;
    }

    Ok((finding_id, created))
}

fn nf_asset_id_hint<'a>(_nf: &'a NormalizedFinding, existing: Option<&'a str>) -> Option<&'a str> {
    existing
}

async fn insert_history(
    pool: &SqlitePool,
    finding_id: &str,
    from_status: Option<&str>,
    to_status: &str,
    changed_by: Option<&str>,
    note: Option<&str>,
) -> AppResult<()> {
    sqlx::query(
        "INSERT INTO finding_status_history (id, finding_id, from_status, to_status, changed_by, note, created_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(new_id())
    .bind(finding_id)
    .bind(from_status)
    .bind(to_status)
    .bind(changed_by)
    .bind(note)
    .bind(now_iso())
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn get_finding(
    pool: &SqlitePool,
    profile_id: &str,
    finding_id: &str,
) -> AppResult<Finding> {
    let row = sqlx::query(
        "SELECT f.* FROM findings f JOIN projects p ON p.id = f.project_id \
         WHERE f.id = ? AND p.profile_id = ?",
    )
    .bind(finding_id)
    .bind(profile_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound(format!("finding not found: {finding_id}")))?;
    Ok(finding_from_row(&row))
}

#[allow(clippy::too_many_arguments)] // filter surface is the API contract
pub async fn list_findings(
    pool: &SqlitePool,
    profile_id: &str,
    project_filter: Option<&str>,
    severity: Option<&str>,
    status: Option<&str>,
    query: &str,
    limit: i64,
    offset: i64,
) -> AppResult<(Vec<Finding>, i64)> {
    list_findings_filtered(
        pool,
        profile_id,
        project_filter,
        severity,
        status,
        None,
        query,
        limit,
        offset,
    )
    .await
}

#[allow(clippy::too_many_arguments)] // filter surface is the API contract
pub async fn list_findings_filtered(
    pool: &SqlitePool,
    profile_id: &str,
    project_filter: Option<&str>,
    severity: Option<&str>,
    status: Option<&str>,
    category: Option<&str>,
    query: &str,
    limit: i64,
    offset: i64,
) -> AppResult<(Vec<Finding>, i64)> {
    if let Some(pid) = project_filter {
        get_project(pool, profile_id, pid).await?;
    }
    let mut where_clause = String::from("WHERE p.profile_id = ?");
    if project_filter.is_some() {
        where_clause.push_str(" AND f.project_id = ?");
    }
    if severity.is_some() {
        where_clause.push_str(" AND f.severity = ?");
    }
    if status.is_some() {
        where_clause.push_str(" AND f.status = ?");
    }
    if category.is_some() {
        where_clause.push_str(" AND f.category = ?");
    }
    let q = query.trim();
    let fts = if q.is_empty() {
        None
    } else {
        crate::search_svc::match_expr(q)
    };
    let use_fts = fts.is_some();
    if use_fts {
        where_clause.push_str(
            " AND f.rowid IN (SELECT rowid FROM findings_fts WHERE findings_fts MATCH ?)",
        );
    } else if !q.is_empty() {
        where_clause.push_str(
            " AND (lower(f.title) LIKE lower(?) OR lower(COALESCE(f.description,'')) LIKE lower(?) OR lower(f.fingerprint) LIKE lower(?))",
        );
    }
    let like = format!("%{}%", q.replace('%', "\\%").replace('_', "\\_"));

    let count_sql = format!(
        "SELECT COUNT(*) FROM findings f JOIN projects p ON p.id = f.project_id {where_clause}"
    );
    let mut cq =
        sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(count_sql.clone())).bind(profile_id);
    if let Some(pid) = project_filter {
        cq = cq.bind(pid);
    }
    if let Some(s) = severity {
        cq = cq.bind(s);
    }
    if let Some(s) = status {
        cq = cq.bind(s);
    }
    if let Some(c) = category {
        cq = cq.bind(c);
    }
    if use_fts {
        cq = cq.bind(fts.as_deref().unwrap_or(""));
    } else if !q.is_empty() {
        cq = cq.bind(&like).bind(&like).bind(&like);
    }
    let total = cq.fetch_one(pool).await?;

    let sev_rank = "CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END";
    let order = if use_fts {
        // Relevance first, then severity, then recency.
        format!(
            "(SELECT bm25(findings_fts) FROM findings_fts WHERE findings_fts.rowid = f.rowid) ASC, {sev_rank}, f.last_detected_at DESC"
        )
    } else {
        format!("{sev_rank}, f.last_detected_at DESC")
    };
    let sql = format!(
        "SELECT f.* FROM findings f JOIN projects p ON p.id = f.project_id {where_clause} \
         ORDER BY {order} LIMIT ? OFFSET ?"
    );
    let mut b = sqlx::query(sqlx::AssertSqlSafe(sql.clone())).bind(profile_id);
    if let Some(pid) = project_filter {
        b = b.bind(pid);
    }
    if let Some(s) = severity {
        b = b.bind(s);
    }
    if let Some(s) = status {
        b = b.bind(s);
    }
    if let Some(c) = category {
        b = b.bind(c);
    }
    if use_fts {
        b = b.bind(fts.as_deref().unwrap_or(""));
    } else if !q.is_empty() {
        b = b.bind(&like).bind(&like).bind(&like);
    }
    let rows = b
        .bind(limit.clamp(1, 500))
        .bind(offset.max(0))
        .fetch_all(pool)
        .await?;
    Ok((rows.iter().map(finding_from_row).collect(), total))
}

/// Facet counts over the same filter scope as `list_findings`
/// (project/severity/status/query), so chips always show true totals.
/// Implemented with plain bound queries (no QueryBuilder) for clarity:
/// each dimension filter is applied only where it belongs.
pub async fn finding_facets(
    pool: &SqlitePool,
    profile_id: &str,
    project_filter: Option<&str>,
    severity: Option<&str>,
    status: Option<&str>,
    query: &str,
) -> AppResult<FindingFacets> {
    finding_facets_filtered(
        pool,
        profile_id,
        project_filter,
        severity,
        status,
        None,
        query,
    )
    .await
}

pub async fn finding_facets_filtered(
    pool: &SqlitePool,
    profile_id: &str,
    project_filter: Option<&str>,
    severity: Option<&str>,
    status: Option<&str>,
    category: Option<&str>,
    query: &str,
) -> AppResult<FindingFacets> {
    if let Some(pid) = project_filter {
        get_project(pool, profile_id, pid).await?;
    }
    let q = query.trim();
    let fts = crate::search_svc::match_expr(q);
    let use_fts = fts.is_some() && !q.is_empty();
    let like = format!("%{}%", q.replace('%', "\\%").replace('_', "\\_"));

    // Scope predicate pieces, bound in order below per query.
    // Base binds always: profile, project?, fts?/like?, then extras.
    let mut base_where = String::from("WHERE p.profile_id = ?");
    if project_filter.is_some() {
        base_where.push_str(" AND f.project_id = ?");
    }
    if category.is_some() {
        base_where.push_str(" AND f.category = ?");
    }
    if use_fts {
        base_where.push_str(
            " AND f.rowid IN (SELECT rowid FROM findings_fts WHERE findings_fts MATCH ?)",
        );
    } else if !q.is_empty() {
        base_where.push_str(" AND (lower(f.title) LIKE lower(?) OR lower(COALESCE(f.description,'')) LIKE lower(?) OR lower(f.fingerprint) LIKE lower(?))");
    }

    macro_rules! bind_base {
        ($b:expr) => {{
            let mut b = $b.bind(profile_id);
            if let Some(pid) = project_filter {
                b = b.bind(pid);
            }
            if let Some(c) = category {
                b = b.bind(c);
            }
            if use_fts {
                b = b.bind(fts.as_deref().unwrap_or(""));
            } else if !q.is_empty() {
                b = b.bind(&like).bind(&like).bind(&like);
            }
            b
        }};
    }

    // Total (no dimension filters).
    let total: i64 = {
        let sql = format!(
            "SELECT COUNT(*) FROM findings f JOIN projects p ON p.id = f.project_id {base_where}"
        );
        let b = bind_base!(sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(
            sql.clone()
        )));
        b.fetch_one(pool).await?
    };

    // By severity (status filter applied, severity filter excluded).
    let mut by_severity = SeverityCounts::default();
    {
        let mut w = base_where.clone();
        if status.is_some() {
            w.push_str(" AND f.status = ?");
        }
        let sql = format!(
            "SELECT f.severity, COUNT(*) AS c FROM findings f JOIN projects p ON p.id = f.project_id {w} GROUP BY f.severity"
        );
        let b = bind_base!(sqlx::query(sqlx::AssertSqlSafe(sql.clone())));
        let b = if let Some(s) = status { b.bind(s) } else { b };
        let rows = b.fetch_all(pool).await?;
        for r in &rows {
            let key: String = r.try_get("severity").unwrap_or_default();
            let n: i64 = r.try_get("c").unwrap_or(0);
            match key.as_str() {
                "critical" => by_severity.critical = n as usize,
                "high" => by_severity.high = n as usize,
                "medium" => by_severity.medium = n as usize,
                "low" => by_severity.low = n as usize,
                _ => by_severity.informational = n as usize,
            }
        }
    }

    // By status (severity filter applied, status filter excluded).
    let mut by_status = FindingStatusCounts::default();
    {
        let mut w = base_where.clone();
        if severity.is_some() {
            w.push_str(" AND f.severity = ?");
        }
        let sql = format!(
            "SELECT f.status, COUNT(*) AS c FROM findings f JOIN projects p ON p.id = f.project_id {w} GROUP BY f.status"
        );
        let b = bind_base!(sqlx::query(sqlx::AssertSqlSafe(sql.clone())));
        let b = if let Some(s) = severity { b.bind(s) } else { b };
        let rows = b.fetch_all(pool).await?;
        for r in &rows {
            let key: String = r.try_get("status").unwrap_or_default();
            let n: i64 = r.try_get("c").unwrap_or(0);
            match key.as_str() {
                "new" => by_status.new = n as usize,
                "confirmed" => by_status.confirmed = n as usize,
                "false_positive" => by_status.false_positive = n as usize,
                "accepted_risk" => by_status.accepted_risk = n as usize,
                "fixed" => by_status.fixed = n as usize,
                _ => by_status.reopened = n as usize,
            }
        }
    }

    // By category (all dimension filters applied).
    let mut by_category: Vec<FacetCount> = Vec::new();
    {
        let mut w = base_where.clone();
        if severity.is_some() {
            w.push_str(" AND f.severity = ?");
        }
        if status.is_some() {
            w.push_str(" AND f.status = ?");
        }
        let sql = format!(
            "SELECT COALESCE(NULLIF(f.category,''),'(none)') AS k, COUNT(*) AS c FROM findings f JOIN projects p ON p.id = f.project_id {w} GROUP BY k ORDER BY c DESC LIMIT 20"
        );
        let b = bind_base!(sqlx::query(sqlx::AssertSqlSafe(sql.clone())));
        let b = if let Some(s) = severity { b.bind(s) } else { b };
        let b = if let Some(s) = status { b.bind(s) } else { b };
        let rows = b.fetch_all(pool).await?;
        for r in &rows {
            by_category.push(FacetCount {
                key: r.try_get("k").unwrap_or_default(),
                count: r.try_get("c").unwrap_or(0),
            });
        }
    }

    Ok(FindingFacets {
        total,
        by_severity,
        by_status,
        by_category,
    })
}

/// Bulk status transition for triage at scale (same validation/history as
/// single updates; unknown ids are skipped, foreign ids refused by scope).
pub async fn bulk_set_finding_status(
    pool: &SqlitePool,
    profile_id: &str,
    finding_ids: &[String],
    new_status: &str,
    note: Option<&str>,
) -> AppResult<usize> {
    if !STATUSES.contains(&new_status) {
        return Err(AppError::Validation(format!(
            "invalid finding status: {new_status}"
        )));
    }
    let mut updated = 0usize;
    for fid in finding_ids.iter().take(500) {
        // Scope-check via get_finding (profile JOIN); skip foreign/missing.
        let current = match get_finding(pool, profile_id, fid).await {
            Ok(f) => f,
            Err(_) => continue,
        };
        if current.status == new_status {
            continue;
        }
        set_finding_status(pool, profile_id, fid, new_status, note).await?;
        updated += 1;
    }
    Ok(updated)
}

pub async fn finding_detail(
    pool: &SqlitePool,
    profile_id: &str,
    finding_id: &str,
) -> AppResult<FindingDetail> {
    let finding = get_finding(pool, profile_id, finding_id).await?;

    let obs_rows = sqlx::query(
        "SELECT * FROM finding_observations WHERE finding_id = ? ORDER BY observed_at DESC LIMIT 200",
    )
    .bind(finding_id)
    .fetch_all(pool)
    .await?;
    let observations: Vec<FindingObservation> = obs_rows
        .iter()
        .map(|r| {
            let payload_raw: String = r.try_get("payload").unwrap_or_else(|_| "{}".into());
            FindingObservation {
                id: r.try_get("id").unwrap_or_default(),
                finding_id: r.try_get("finding_id").unwrap_or_default(),
                scan_id: r.try_get("scan_id").ok().flatten(),
                source: r.try_get("source").unwrap_or_default(),
                scanner_severity: r.try_get("scanner_severity").ok().flatten(),
                observed_at: r.try_get("observed_at").unwrap_or_default(),
                payload: serde_json::from_str(&payload_raw).unwrap_or_else(|_| json!({})),
            }
        })
        .collect();

    let ev_rows = sqlx::query(
        "SELECT * FROM evidence WHERE finding_id = ? ORDER BY collected_at DESC LIMIT 200",
    )
    .bind(finding_id)
    .fetch_all(pool)
    .await?;
    let evidence: Vec<Evidence> = ev_rows.iter().map(evidence_from_row).collect();

    let hist_rows = sqlx::query(
        "SELECT * FROM finding_status_history WHERE finding_id = ? ORDER BY created_at DESC LIMIT 200",
    )
    .bind(finding_id)
    .fetch_all(pool)
    .await?;
    let status_history: Vec<FindingStatusHistoryEntry> = hist_rows
        .iter()
        .map(|r| FindingStatusHistoryEntry {
            id: r.try_get("id").unwrap_or_default(),
            finding_id: r.try_get("finding_id").unwrap_or_default(),
            from_status: r.try_get("from_status").ok().flatten(),
            to_status: r.try_get("to_status").unwrap_or_default(),
            changed_by: r.try_get("changed_by").ok().flatten(),
            note: r.try_get("note").ok().flatten(),
            created_at: r.try_get("created_at").unwrap_or_default(),
        })
        .collect();

    let asset = match &finding.asset_id {
        Some(aid) => crate::assets_svc::get_asset(pool, profile_id, aid)
            .await
            .ok(),
        None => None,
    };

    Ok(FindingDetail {
        finding,
        observations,
        evidence,
        status_history,
        asset,
    })
}

fn evidence_from_row(r: &sqlx::sqlite::SqliteRow) -> Evidence {
    let meta_raw: String = r
        .try_get("redaction_metadata")
        .unwrap_or_else(|_| "{}".into());
    Evidence {
        id: r.try_get("id").unwrap_or_default(),
        finding_id: r.try_get("finding_id").ok().flatten(),
        asset_id: r.try_get("asset_id").ok().flatten(),
        evidence_type: r.try_get("evidence_type").unwrap_or_default(),
        source_adapter: r.try_get("source_adapter").ok().flatten(),
        collected_at: r.try_get("collected_at").unwrap_or_default(),
        content: r.try_get("content").ok().flatten(),
        artifact_path: r.try_get("artifact_path").ok().flatten(),
        content_hash: r.try_get("content_hash").ok().flatten(),
        redaction_metadata: serde_json::from_str(&meta_raw).unwrap_or_else(|_| json!({})),
        created_at: r.try_get("created_at").unwrap_or_default(),
    }
}

/// Transition a finding's status with validation + audit + history.
/// Legal transitions (loose by design — triage is human judgment, but
/// nonsense like fixed→new without retest evidence is still recorded
/// explicitly rather than blocked):
///   new → confirmed | false_positive | accepted_risk | fixed
///   confirmed/reopened → false_positive | accepted_risk | fixed
///   fixed → reopened (manual) ; any → new only via retest ingestion.
pub async fn set_finding_status(
    pool: &SqlitePool,
    profile_id: &str,
    finding_id: &str,
    new_status: &str,
    note: Option<&str>,
) -> AppResult<Finding> {
    if !STATUSES.contains(&new_status) {
        return Err(AppError::Validation(format!(
            "invalid finding status: {new_status}"
        )));
    }
    let current = get_finding(pool, profile_id, finding_id).await?;
    if current.status == new_status {
        return Ok(current);
    }
    let now = now_iso();
    let (fixed_at, reopened_at) = match new_status {
        "fixed" => (Some(now.clone()), current.reopened_at.clone()),
        "reopened" => (None, Some(now.clone())),
        _ => (current.fixed_at.clone(), current.reopened_at.clone()),
    };
    sqlx::query(
        "UPDATE findings SET status = ?, fixed_at = ?, reopened_at = ?, updated_at = ? WHERE id = ?",
    )
    .bind(new_status)
    .bind(&fixed_at)
    .bind(&reopened_at)
    .bind(&now)
    .bind(finding_id)
    .execute(pool)
    .await?;
    insert_history(
        pool,
        finding_id,
        Some(&current.status),
        new_status,
        Some(profile_id),
        note,
    )
    .await?;
    audit(
        pool,
        Some(profile_id),
        "finding.status_changed",
        Some("finding"),
        Some(finding_id),
        json!({ "from": current.status, "to": new_status, "note": note }),
    )
    .await?;
    get_finding(pool, profile_id, finding_id).await
}

/// Append a note to a finding's history without changing status.
pub async fn add_finding_note(
    pool: &SqlitePool,
    profile_id: &str,
    finding_id: &str,
    note: &str,
) -> AppResult<Finding> {
    let note = note.trim();
    if note.is_empty() {
        return Err(AppError::Validation("note must not be empty".into()));
    }
    if note.len() > 4000 {
        return Err(AppError::Validation(
            "note is too long (max 4000 chars)".into(),
        ));
    }
    let current = get_finding(pool, profile_id, finding_id).await?;
    insert_history(
        pool,
        finding_id,
        Some(&current.status),
        &current.status,
        Some(profile_id),
        Some(note),
    )
    .await?;
    audit(
        pool,
        Some(profile_id),
        "finding.note_added",
        Some("finding"),
        Some(finding_id),
        json!({ "note": note }),
    )
    .await?;
    Ok(current)
}

/// Mark findings fixed after a retest in which they were NOT re-observed.
/// Callers must only invoke this for findings whose checks actually ran in
/// the retest scan (the scan service passes the stage keys it executed).
pub async fn mark_absent_as_fixed(
    pool: &SqlitePool,
    profile_id: &str,
    project_id: &str,
    observed_finding_ids: &[String],
    source_prefix: Option<&str>,
) -> AppResult<usize> {
    get_project(pool, profile_id, project_id).await?;
    let rows = sqlx::query(
        "SELECT id, status FROM findings WHERE project_id = ? AND status IN ('new','confirmed','reopened')",
    )
    .bind(project_id)
    .fetch_all(pool)
    .await?;
    let now = now_iso();
    let mut fixed = 0usize;
    for r in rows {
        let fid: String = r.try_get("id").unwrap_or_default();
        let fstatus: String = r.try_get("status").unwrap_or_default();
        if observed_finding_ids.contains(&fid) {
            continue;
        }
        if let Some(prefix) = source_prefix {
            // Only auto-fix findings reported by the same engine family.
            let has_source: bool = sqlx::query_scalar(
                "SELECT COUNT(*) FROM finding_observations WHERE finding_id = ? AND source LIKE ?",
            )
            .bind(&fid)
            .bind(format!("{prefix}%"))
            .fetch_one(pool)
            .await
            .unwrap_or(0)
                > 0;
            if !has_source {
                continue;
            }
        }
        sqlx::query(
            "UPDATE findings SET status = 'fixed', fixed_at = ?, updated_at = ? WHERE id = ?",
        )
        .bind(&now)
        .bind(&now)
        .bind(&fid)
        .execute(pool)
        .await?;
        insert_history(
            pool,
            &fid,
            Some(&fstatus),
            "fixed",
            Some(profile_id),
            Some("Retest did not re-observe this finding"),
        )
        .await?;
        fixed += 1;
    }
    if fixed > 0 {
        audit(
            pool,
            Some(profile_id),
            "finding.retest_fixed",
            Some("project"),
            Some(project_id),
            json!({ "count": fixed }),
        )
        .await?;
    }
    Ok(fixed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_mapping() {
        assert_eq!(normalize_severity("critical"), "critical");
        assert_eq!(normalize_severity("High"), "high");
        assert_eq!(normalize_severity("7.5"), "high");
        assert_eq!(normalize_severity("9.8"), "critical");
        assert_eq!(normalize_severity("medium"), "medium");
        assert_eq!(normalize_severity("low"), "low");
        assert_eq!(normalize_severity("info"), "informational");
        assert_eq!(normalize_severity("weird"), "informational");
    }

    #[test]
    fn fingerprint_is_stable_and_title_normalized() {
        let a = fingerprint(
            Some("tls"),
            Some("hostname"),
            Some("api.example.com"),
            None,
            "Weak TLS  Config",
        );
        let b = fingerprint(
            Some("TLS"),
            Some("hostname"),
            Some("api.example.com"),
            None,
            "weak tls config",
        );
        assert_eq!(a, b);
        let c = fingerprint(
            Some("tls"),
            Some("hostname"),
            Some("other.example.com"),
            None,
            "weak tls config",
        );
        assert_ne!(a, c);
    }
}
