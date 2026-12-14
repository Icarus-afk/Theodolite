//! Full-text search service (FTS5).
//!
//! Lightweight by design: SQLite FTS5 indexes live in the same database
//! file, are kept in sync by triggers (migration 0004), and answer with
//! bm25 ranking + snippets. Free-text queries are sanitized into a safe
//! MATCH expression: each term becomes a prefix query, terms are ANDed.
//! Literal substring search (`%term%`) remains available as a fallback for
//! queries that tokenize to nothing (e.g. pure punctuation).

use sqlx::{Row, SqlitePool};

use crate::error::AppResult;
use crate::models::SearchResultItem;

/// Build a safe FTS5 MATCH expression from free text.
/// Terms are split on whitespace; each term is double-quoted with embedded
/// quotes doubled, and suffixed with `*` for prefix matching. Returns None
/// when the query has no usable terms.
pub fn fts_query(raw: &str) -> Option<String> {
    let mut terms: Vec<String> = Vec::new();
    for tok in raw.split_whitespace() {
        let cleaned: String = tok.chars().filter(|c| !c.is_control()).collect();
        let cleaned = cleaned.trim();
        if cleaned.is_empty() {
            continue;
        }
        let escaped = cleaned.replace('"', "\"\"");
        terms.push(format!("\"{escaped}\"*"));
    }
    if terms.is_empty() {
        None
    } else {
        Some(terms.join(" AND "))
    }
}

fn like_pattern(raw: &str) -> String {
    format!(
        "%{}%",
        raw.replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_")
    )
}

fn snippet_or(value: Option<String>, fallback: String) -> String {
    value
        .map(|s| {
            let s = s.replace('\n', " ").trim().to_string();
            if s.len() > 180 {
                format!("{}…", &s[..180])
            } else {
                s
            }
        })
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback)
}

/// Global search across workspaces, projects, scope rules, findings,
/// assets, and scans — profile-scoped, FTS-ranked where applicable.
pub async fn global_search(
    pool: &SqlitePool,
    profile_id: &str,
    query: &str,
    workspace_filter: Option<&str>,
) -> AppResult<Vec<SearchResultItem>> {
    let q = query.trim();
    if q.is_empty() {
        return Ok(Vec::new());
    }
    crate::services::get_profile(pool, profile_id).await?;
    if let Some(wid) = workspace_filter {
        crate::services::get_workspace(pool, profile_id, wid).await?;
    }
    // Always present in SQL so bind order is stable; empty = no filter.
    let ws_project_cond = " AND (? = '' OR p.workspace_id = ?)";
    let like = like_pattern(q);
    let fts = fts_query(q);
    let mut out: Vec<SearchResultItem> = Vec::new();

    // --- workspaces (small table: LIKE is fine and exact) ---
    let ws_rows = sqlx::query(
        "SELECT id, name, description FROM workspaces WHERE profile_id = ? \
         AND (lower(name) LIKE lower(?) ESCAPE '\\' OR lower(COALESCE(description,'')) LIKE lower(?) ESCAPE '\\') \
         ORDER BY lower(name) ASC LIMIT 8")
    .bind(profile_id)
    .bind(&like)
    .bind(&like)
    .fetch_all(pool)
    .await?;
    for r in &ws_rows {
        out.push(SearchResultItem {
            kind: "workspace".into(),
            id: r.try_get("id").unwrap_or_default(),
            title: r.try_get("name").unwrap_or_default(),
            subtitle: snippet_or(
                r.try_get::<Option<String>, _>("description").ok().flatten(),
                "Workspace".into(),
            ),
            project_id: None,
            workspace_id: Some(r.try_get("id").unwrap_or_default()),
        });
    }

    // --- projects (FTS, fallback LIKE) ---
    if let Some(m) = &fts {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT p.id, p.workspace_id, p.name, p.slug, p.description, \
                    snippet(projects_fts, 2, '', '', '…', 12) AS snip \
             FROM projects_fts JOIN projects p ON p.rowid = projects_fts.rowid \
             WHERE projects_fts MATCH ? AND p.profile_id = ?{ws_project_cond} \
             ORDER BY bm25(projects_fts) LIMIT 8"
        )))
        .bind(m)
        .bind(profile_id)
        .bind(workspace_filter.unwrap_or(""))
        .bind(workspace_filter.unwrap_or(""))
        .fetch_all(pool)
        .await
        .unwrap_or_default();
        for r in &rows {
            out.push(SearchResultItem {
                kind: "project".into(),
                id: r.try_get("id").unwrap_or_default(),
                title: r.try_get("name").unwrap_or_default(),
                subtitle: snippet_or(
                    r.try_get::<Option<String>, _>("snip").ok().flatten(),
                    format!(
                        "{} · {}",
                        r.try_get::<String, _>("slug").unwrap_or_default(),
                        r.try_get::<Option<String>, _>("description")
                            .ok()
                            .flatten()
                            .unwrap_or_default()
                    ),
                ),
                project_id: Some(r.try_get("id").unwrap_or_default()),
                workspace_id: r.try_get("workspace_id").ok().flatten(),
            });
        }
    }

    // --- scope rules (LIKE on value; small per project but profile-wide) ---
    let rule_rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT sr.id, sr.project_id, p.workspace_id, sr.kind, sr.value, sr.effect, p.name AS project_name \
         FROM scope_rules sr JOIN projects p ON p.id = sr.project_id \
         WHERE p.profile_id = ?{ws_project_cond} AND lower(sr.value) LIKE lower(?) ESCAPE '\\' \
         ORDER BY sr.value ASC LIMIT 8")))
    .bind(profile_id)
    .bind(workspace_filter.unwrap_or("")).bind(workspace_filter.unwrap_or(""))
    .bind(&like)
    .fetch_all(pool)
    .await?;
    for r in &rule_rows {
        out.push(SearchResultItem {
            kind: "scope_rule".into(),
            id: r.try_get("id").unwrap_or_default(),
            title: r.try_get::<String, _>("value").unwrap_or_default(),
            subtitle: format!(
                "{} · {} · {}",
                r.try_get::<String, _>("effect").unwrap_or_default(),
                r.try_get::<String, _>("kind").unwrap_or_default(),
                r.try_get::<String, _>("project_name").unwrap_or_default()
            ),
            project_id: r.try_get("project_id").ok().flatten(),
            workspace_id: r.try_get("workspace_id").ok().flatten(),
        });
    }

    // --- findings (FTS ranked; LIKE fallback when FTS yields nothing) ---
    let mut finding_rows = Vec::new();
    if let Some(m) = &fts {
        finding_rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT f.id, f.project_id, f.title, f.severity, f.status, \
                    snippet(findings_fts, 1, '', '', '…', 14) AS snip \
             FROM findings_fts JOIN findings f ON f.rowid = findings_fts.rowid \
             JOIN projects p ON p.id = f.project_id \
             WHERE findings_fts MATCH ? AND p.profile_id = ?{ws_project_cond} \
             ORDER BY bm25(findings_fts) LIMIT 12"
        )))
        .bind(m)
        .bind(profile_id)
        .bind(workspace_filter.unwrap_or(""))
        .bind(workspace_filter.unwrap_or(""))
        .fetch_all(pool)
        .await
        .unwrap_or_default();
    }
    if finding_rows.is_empty() {
        finding_rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT f.id, f.project_id, f.title, f.severity, f.status, f.description AS snip \
             FROM findings f JOIN projects p ON p.id = f.project_id \
             WHERE p.profile_id = ?{ws_project_cond} AND (lower(f.title) LIKE lower(?) ESCAPE '\\' \
                OR lower(COALESCE(f.description,'')) LIKE lower(?) ESCAPE '\\' \
                OR lower(COALESCE(f.location,'')) LIKE lower(?) ESCAPE '\\') \
             ORDER BY f.last_detected_at DESC LIMIT 12"
        )))
        .bind(profile_id)
        .bind(workspace_filter.unwrap_or(""))
        .bind(workspace_filter.unwrap_or(""))
        .bind(&like)
        .bind(&like)
        .bind(&like)
        .fetch_all(pool)
        .await
        .unwrap_or_default();
    }
    for r in &finding_rows {
        let severity: String = r.try_get("severity").unwrap_or_default();
        let status: String = r.try_get("status").unwrap_or_default();
        out.push(SearchResultItem {
            kind: "finding".into(),
            id: r.try_get("id").unwrap_or_default(),
            title: r.try_get("title").unwrap_or_default(),
            subtitle: snippet_or(
                r.try_get::<Option<String>, _>("snip").ok().flatten(),
                format!("{severity} · {status}"),
            ),
            project_id: r.try_get("project_id").ok().flatten(),
            workspace_id: None,
        });
    }

    // --- assets (FTS ranked; LIKE fallback) ---
    let mut asset_rows = Vec::new();
    if let Some(m) = &fts {
        asset_rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT a.id, a.project_id, a.canonical_value, a.asset_type, a.status \
             FROM assets_fts JOIN assets a ON a.rowid = assets_fts.rowid \
             JOIN projects p ON p.id = a.project_id \
             WHERE assets_fts MATCH ? AND p.profile_id = ?{ws_project_cond} \
             ORDER BY bm25(assets_fts) LIMIT 12"
        )))
        .bind(m)
        .bind(profile_id)
        .bind(workspace_filter.unwrap_or(""))
        .bind(workspace_filter.unwrap_or(""))
        .fetch_all(pool)
        .await
        .unwrap_or_default();
    }
    if asset_rows.is_empty() {
        asset_rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT a.id, a.project_id, a.canonical_value, a.asset_type, a.status \
             FROM assets a JOIN projects p ON p.id = a.project_id \
             WHERE p.profile_id = ?{ws_project_cond} AND lower(a.canonical_value) LIKE lower(?) ESCAPE '\\' \
             ORDER BY a.last_seen_at DESC LIMIT 12")))
        .bind(profile_id)
        .bind(workspace_filter.unwrap_or("")).bind(workspace_filter.unwrap_or(""))
        .bind(&like)
        .fetch_all(pool)
        .await
        .unwrap_or_default();
    }
    for r in &asset_rows {
        let asset_type: String = r.try_get("asset_type").unwrap_or_default();
        let status: String = r.try_get("status").unwrap_or_default();
        out.push(SearchResultItem {
            kind: "asset".into(),
            id: r.try_get("id").unwrap_or_default(),
            title: r.try_get("canonical_value").unwrap_or_default(),
            subtitle: format!("{} · {status}", asset_type.replace('_', " ")),
            project_id: r.try_get("project_id").ok().flatten(),
            workspace_id: None,
        });
    }

    // --- scans (FTS on correlation/status/profile snapshot; LIKE fallback) ---
    let mut scan_rows = Vec::new();
    if let Some(m) = &fts {
        scan_rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT s.id, s.project_id, s.correlation_id, s.status, s.created_at, \
                    s.profile_snapshot \
             FROM scans_fts JOIN scans s ON s.rowid = scans_fts.rowid \
             JOIN projects p ON p.id = s.project_id \
             WHERE scans_fts MATCH ? AND p.profile_id = ?{ws_project_cond} \
             ORDER BY bm25(scans_fts) LIMIT 8"
        )))
        .bind(m)
        .bind(profile_id)
        .bind(workspace_filter.unwrap_or(""))
        .bind(workspace_filter.unwrap_or(""))
        .fetch_all(pool)
        .await
        .unwrap_or_default();
    }
    if scan_rows.is_empty() {
        scan_rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT s.id, s.project_id, s.correlation_id, s.status, s.created_at, s.profile_snapshot \
             FROM scans s JOIN projects p ON p.id = s.project_id \
             WHERE p.profile_id = ?{ws_project_cond} AND (lower(s.correlation_id) LIKE lower(?) ESCAPE '\\' \
                OR lower(s.status) LIKE lower(?) ESCAPE '\\') \
             ORDER BY s.created_at DESC LIMIT 8")))
        .bind(profile_id)
        .bind(workspace_filter.unwrap_or("")).bind(workspace_filter.unwrap_or(""))
        .bind(&like)
        .bind(&like)
        .fetch_all(pool)
        .await
        .unwrap_or_default();
    }
    for r in &scan_rows {
        let corr: String = r.try_get("correlation_id").unwrap_or_default();
        let status: String = r.try_get("status").unwrap_or_default();
        let created: String = r.try_get("created_at").unwrap_or_default();
        let label = r
            .try_get::<String, _>("profile_snapshot")
            .ok()
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
            .and_then(|v| {
                v.get("label")
                    .or_else(|| v.get("name"))
                    .and_then(|x| x.as_str())
                    .map(|s| s.to_string())
            })
            .unwrap_or_else(|| "Scan".into());
        out.push(SearchResultItem {
            kind: "scan".into(),
            id: r.try_get("id").unwrap_or_default(),
            title: format!("{label} · corr {}", &corr[..corr.len().min(8)]),
            subtitle: format!("{status} · {created}"),
            project_id: r.try_get("project_id").ok().flatten(),
            workspace_id: None,
        });
    }

    Ok(out)
}

/// FTS MATCH expression for a free-text query, or None to use LIKE.
pub fn match_expr(query: &str) -> Option<String> {
    fts_query(query)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fts_query_sanitizes_terms() {
        assert_eq!(fts_query("weak tls"), Some("\"weak\"* AND \"tls\"*".into()));
        assert_eq!(fts_query("  "), None);
        let q = fts_query("a\"b OR c").unwrap();
        assert!(q.contains("\"\""), "quotes must be escaped: {q}");
        assert!(!q.contains(" OR "), "operators must be neutralized: {q}");
    }
}
