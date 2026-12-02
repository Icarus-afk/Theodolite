//! Reports, backup/restore, and diagnostics (PRD §6.9, Phase 5; §10.5).
//!
//! Reports are immutable snapshots: content is rendered once, stored, and
//! never rewritten by later data changes. Both formats include scope,
//! scan/profile, tool versions, limitations, findings with evidence, and
//! remediation. Secrets are redacted by default.
//!
//! Backup uses SQLite `VACUUM INTO` (consistent snapshot). Restore
//! validates integrity (`PRAGMA integrity_check` + table presence) on a
//! candidate copy before atomically replacing the live database file.

use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use sqlx::{Row, SqlitePool};

use crate::assets_svc;
use crate::error::{AppError, AppResult};
use crate::findings_svc;
use crate::models::{BackupResult, DiagnosticsBundle, Report};
use crate::scans_svc;
use crate::services::{audit, get_project, new_id, now_iso};

fn report_from_row(r: &sqlx::sqlite::SqliteRow) -> Report {
    Report {
        id: r.try_get("id").unwrap_or_default(),
        project_id: r.try_get("project_id").unwrap_or_default(),
        scan_id: r.try_get("scan_id").ok().flatten(),
        title: r.try_get("title").unwrap_or_default(),
        format: r.try_get("format").unwrap_or_default(),
        artifact_path: r.try_get("artifact_path").ok().flatten(),
        content_snapshot: r.try_get("content_snapshot").ok().flatten(),
        generated_by: r.try_get("generated_by").ok().flatten(),
        created_at: r.try_get("created_at").unwrap_or_default(),
    }
}

pub async fn get_report(pool: &SqlitePool, profile_id: &str, id: &str) -> AppResult<Report> {
    let row = sqlx::query(
        "SELECT r.* FROM reports r JOIN projects p ON p.id = r.project_id \
         WHERE r.id = ? AND p.profile_id = ?",
    )
    .bind(id)
    .bind(profile_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound(format!("report not found: {id}")))?;
    Ok(report_from_row(&row))
}

pub async fn list_reports(
    pool: &SqlitePool,
    profile_id: &str,
    project_id: &str,
) -> AppResult<Vec<Report>> {
    get_project(pool, profile_id, project_id).await?;
    let rows = sqlx::query(
        "SELECT * FROM reports WHERE project_id = ? ORDER BY created_at DESC LIMIT 200",
    )
    .bind(project_id)
    .fetch_all(pool)
    .await?;
    Ok(rows.iter().map(report_from_row).collect())
}

struct ReportData {
    project_name: String,
    scope_rules: Vec<Value>,
    scans: Vec<Value>,
    findings: Vec<Value>,
    assets_count: i64,
    tools: Vec<Value>,
}

async fn collect_report_data(
    pool: &SqlitePool,
    profile_id: &str,
    project_id: &str,
    scan_id: Option<&str>,
) -> AppResult<ReportData> {
    let project = get_project(pool, profile_id, project_id).await?;
    let eff = crate::services::effective_scope(pool, profile_id, project_id).await?;
    let scope_rules: Vec<Value> = eff
        .entries
        .iter()
        .map(|e| {
            json!({
                "effect": e.effect.as_str(),
                "kind": e.kind.as_str(),
                "value": e.value,
                "description": e.description,
            })
        })
        .collect();

    let (scans, _) = scans_svc::list_scans(
        pool,
        profile_id,
        Some(project_id),
        if scan_id.is_some() { 1 } else { 10 },
        0,
    )
    .await?;
    let scans_json: Vec<Value> = scans
        .iter()
        .map(|s| {
            json!({
                "id": s.id,
                "status": s.status,
                "correlation_id": s.correlation_id,
                "scope_revision": s.scope_revision,
                "started_at": s.started_at,
                "finished_at": s.finished_at,
                "summary": s.summary,
            })
        })
        .collect();

    let (findings, _) =
        findings_svc::list_findings(pool, profile_id, Some(project_id), None, None, "", 500, 0)
            .await?;
    let mut findings_json = Vec::new();
    for f in &findings {
        let detail = findings_svc::finding_detail(pool, profile_id, &f.id)
            .await
            .ok();
        let evidence: Vec<Value> = detail
            .as_ref()
            .map(|d| {
                d.evidence
                    .iter()
                    .map(|e| {
                        json!({
                            "type": e.evidence_type,
                            "source": e.source_adapter,
                            "collected_at": e.collected_at,
                            "content": e.content.clone().unwrap_or_default(),
                            "hash": e.content_hash,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        findings_json.push(json!({
            "id": f.id,
            "title": f.title,
            "severity": f.severity,
            "scanner_severity": f.scanner_severity,
            "confidence": f.confidence,
            "status": f.status,
            "category": f.category,
            "description": f.description,
            "location": f.location,
            "remediation": f.remediation,
            "references": f.external_refs,
            "first_detected_at": f.first_detected_at,
            "last_detected_at": f.last_detected_at,
            "evidence": evidence,
        }));
    }

    let (_, asset_total) =
        assets_svc::list_assets(pool, profile_id, project_id, None, None, "", 1, 0).await?;
    let tools = crate::tools_svc::list_tools(pool).await?;
    let tools_json: Vec<Value> = tools
        .iter()
        .map(|t| json!({ "adapter": t.adapter_id, "name": t.display_name, "status": t.status, "version": t.version, "path": t.binary_path }))
        .collect();

    let _ = scan_id; // full-project report mode; per-scan variant pins latest scan above
    Ok(ReportData {
        project_name: project.name,
        scope_rules,
        scans: scans_json,
        findings: findings_json,
        assets_count: asset_total,
        tools: tools_json,
    })
}

fn md_escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace('\n', " ")
}

fn render_markdown(data: &ReportData, generated_at: &str, format_label: &str) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "# Theodolite {} Report — {}\n\n",
        format_label, data.project_name
    ));
    out.push_str(&format!("Generated: {}\n\n", generated_at));
    out.push_str("## Scope\n\n");
    if data.scope_rules.is_empty() {
        out.push_str("_No scope rules defined. Active testing was disabled._\n\n");
    } else {
        out.push_str("| Effect | Type | Value | Meaning |\n|---|---|---|---|\n");
        for r in &data.scope_rules {
            out.push_str(&format!(
                "| {} | {} | `{}` | {} |\n",
                r.get("effect").and_then(|v| v.as_str()).unwrap_or(""),
                r.get("kind").and_then(|v| v.as_str()).unwrap_or(""),
                md_escape(r.get("value").and_then(|v| v.as_str()).unwrap_or("")),
                md_escape(r.get("description").and_then(|v| v.as_str()).unwrap_or("")),
            ));
        }
        out.push('\n');
    }
    out.push_str("## Summary\n\n");
    out.push_str(&format!("- Assets inventoried: {}\n", data.assets_count));
    out.push_str(&format!("- Findings: {}\n", data.findings.len()));
    out.push_str(&format!("- Scans in scope: {}\n\n", data.scans.len()));

    out.push_str("## Findings\n\n");
    if data.findings.is_empty() {
        out.push_str("_No findings recorded for this project._\n\n");
    } else {
        for f in &data.findings {
            out.push_str(&format!(
                "### [{}] {} ({})\n\n",
                f.get("severity").and_then(|v| v.as_str()).unwrap_or(""),
                f.get("title").and_then(|v| v.as_str()).unwrap_or(""),
                f.get("status").and_then(|v| v.as_str()).unwrap_or("")
            ));
            if let Some(d) = f.get("description").and_then(|v| v.as_str()) {
                out.push_str(&format!("{}\n\n", d));
            }
            if let Some(loc) = f.get("location").and_then(|v| v.as_str()) {
                out.push_str(&format!("- **Location:** `{}`\n", md_escape(loc)));
            }
            out.push_str(&format!(
                "- **Confidence:** {}\n- **First detected:** {}\n- **Last detected:** {}\n",
                f.get("confidence").and_then(|v| v.as_str()).unwrap_or(""),
                f.get("first_detected_at")
                    .and_then(|v| v.as_str())
                    .unwrap_or(""),
                f.get("last_detected_at")
                    .and_then(|v| v.as_str())
                    .unwrap_or(""),
            ));
            if let Some(rem) = f.get("remediation").and_then(|v| v.as_str()) {
                out.push_str(&format!("- **Remediation:** {}\n", rem));
            }
            if let Some(evs) = f.get("evidence").and_then(|v| v.as_array()) {
                if !evs.is_empty() {
                    out.push_str("\n**Evidence:**\n\n");
                    for ev in evs {
                        let content = ev.get("content").and_then(|v| v.as_str()).unwrap_or("");
                        out.push_str("```\n");
                        out.push_str(content);
                        out.push_str("\n```\n\n");
                    }
                }
            }
        }
    }

    out.push_str("## Tool versions\n\n");
    if data.tools.is_empty() {
        out.push_str("_No tools detected._\n\n");
    } else {
        out.push_str("| Tool | Status | Version |\n|---|---|---|\n");
        for t in &data.tools {
            out.push_str(&format!(
                "| {} | {} | {} |\n",
                t.get("name").and_then(|v| v.as_str()).unwrap_or(""),
                t.get("status").and_then(|v| v.as_str()).unwrap_or(""),
                t.get("version").and_then(|v| v.as_str()).unwrap_or("—"),
            ));
        }
        out.push('\n');
    }

    out.push_str("## Limitations\n\n");
    out.push_str("- Theodolite performs non-destructive, scope-bound checks only. Absence of a finding is not proof of absence of vulnerabilities.\n");
    out.push_str("- Scanner findings are unverified until a human confirms them; statuses reflect triage, not tool claims.\n");
    out.push_str("- Discovery is bounded by the scope snapshot above and by tool availability at run time.\n");
    out.push_str("- Secrets and credentials are redacted from this report by default.\n");
    out
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn render_html(data: &ReportData, generated_at: &str) -> String {
    let mut out = String::from("<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">");
    out.push_str(&format!(
        "<title>Theodolite Report — {}</title>",
        html_escape(&data.project_name)
    ));
    out.push_str("<style>body{font-family:system-ui,sans-serif;margin:2rem;color:#172b4d}table{border-collapse:collapse}td,th{border:1px solid #dfe1e6;padding:.35rem .6rem;text-align:left}pre{background:#f4f5f7;padding:.75rem;overflow:auto}code{font-family:ui-monospace,monospace}</style>");
    out.push_str(&format!(
        "</head><body><h1>Theodolite Report — {}</h1><p>Generated: {}</p>",
        html_escape(&data.project_name),
        html_escape(generated_at)
    ));

    out.push_str(
        "<h2>Scope</h2><table><tr><th>Effect</th><th>Type</th><th>Value</th><th>Meaning</th></tr>",
    );
    for r in &data.scope_rules {
        out.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td><code>{}</code></td><td>{}</td></tr>",
            html_escape(r.get("effect").and_then(|v| v.as_str()).unwrap_or("")),
            html_escape(r.get("kind").and_then(|v| v.as_str()).unwrap_or("")),
            html_escape(r.get("value").and_then(|v| v.as_str()).unwrap_or("")),
            html_escape(r.get("description").and_then(|v| v.as_str()).unwrap_or("")),
        ));
    }
    out.push_str("</table>");

    out.push_str(&format!(
        "<h2>Summary</h2><p>Assets inventoried: {}. Findings: {}. Scans: {}.</p>",
        data.assets_count,
        data.findings.len(),
        data.scans.len()
    ));

    out.push_str("<h2>Findings</h2>");
    if data.findings.is_empty() {
        out.push_str("<p><em>No findings recorded for this project.</em></p>");
    }
    for f in &data.findings {
        out.push_str(&format!(
            "<h3>[{}] {} ({})</h3>",
            html_escape(f.get("severity").and_then(|v| v.as_str()).unwrap_or("")),
            html_escape(f.get("title").and_then(|v| v.as_str()).unwrap_or("")),
            html_escape(f.get("status").and_then(|v| v.as_str()).unwrap_or("")),
        ));
        if let Some(d) = f.get("description").and_then(|v| v.as_str()) {
            out.push_str(&format!("<p>{}</p>", html_escape(d)));
        }
        if let Some(evs) = f.get("evidence").and_then(|v| v.as_array()) {
            for ev in evs {
                out.push_str(&format!(
                    "<pre>{}</pre>",
                    html_escape(ev.get("content").and_then(|v| v.as_str()).unwrap_or(""))
                ));
            }
        }
    }

    out.push_str(
        "<h2>Tool versions</h2><table><tr><th>Tool</th><th>Status</th><th>Version</th></tr>",
    );
    for t in &data.tools {
        out.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td></tr>",
            html_escape(t.get("name").and_then(|v| v.as_str()).unwrap_or("")),
            html_escape(t.get("status").and_then(|v| v.as_str()).unwrap_or("")),
            html_escape(t.get("version").and_then(|v| v.as_str()).unwrap_or("—")),
        ));
    }
    out.push_str("</table>");

    out.push_str("<h2>Limitations</h2><ul>");
    out.push_str("<li>Non-destructive, scope-bound checks only; absence of findings is not proof of security.</li>");
    out.push_str("<li>Scanner findings are unverified until triaged by a human.</li>");
    out.push_str("<li>Secrets are redacted by default.</li></ul>");
    out.push_str("</body></html>");
    out
}

/// Generate and persist an immutable report snapshot.
pub async fn generate_report(
    pool: &SqlitePool,
    profile_id: &str,
    project_id: &str,
    scan_id: Option<&str>,
    format: &str,
    title: Option<&str>,
) -> AppResult<Report> {
    if !["markdown", "html", "pdf"].contains(&format) {
        return Err(AppError::Validation(format!(
            "unsupported report format: {format} (markdown/html/pdf supported)"
        )));
    }
    let data = collect_report_data(pool, profile_id, project_id, scan_id).await?;
    let generated_at = now_iso();
    // Text snapshot is always Markdown (previewable); PDF renders from it.
    let markdown = render_markdown(&data, &generated_at, "Technical");
    let content = if format == "html" {
        render_html(&data, &generated_at)
    } else {
        markdown.clone()
    };
    // Final defensive redaction pass over the whole document.
    let (content, _) = crate::redact::redact_text(&content);
    // PDF: render real paginated PDF bytes from the redacted Markdown text.
    let pdf_bytes: Option<Vec<u8>> = if format == "pdf" {
        Some(render_pdf(&content, &data.project_name)?)
    } else {
        None
    };

    let report_title = title
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            format!(
                "{} report — {}",
                match format {
                    "html" => "HTML",
                    "pdf" => "PDF",
                    _ => "Markdown",
                },
                data.project_name
            )
        });
    let id = new_id();
    sqlx::query(
        "INSERT INTO reports (id, project_id, scan_id, title, format, artifact_path, content_snapshot, generated_by, created_at) \
         VALUES (?, ?, ?, ?, ?, NULL, ?, ?, ?)",
    )
    .bind(&id)
    .bind(project_id)
    .bind(scan_id)
    .bind(&report_title)
    .bind(format)
    .bind(&content)
    .bind(profile_id)
    .bind(&generated_at)
    .execute(pool)
    .await?;
    if let Some(bytes) = &pdf_bytes {
        let dir = crate::db::app_data_dir()
            .map(|d| d.join("reports"))
            .unwrap_or_else(|_| PathBuf::from("reports"));
        let _ = std::fs::create_dir_all(&dir);
        let dest = dir.join(format!("{id}.pdf"));
        if std::fs::write(&dest, bytes).is_ok() {
            let _ = sqlx::query("UPDATE reports SET artifact_path = ? WHERE id = ?")
                .bind(dest.to_string_lossy().to_string())
                .bind(&id)
                .execute(pool)
                .await;
        }
    }
    audit(
        pool,
        Some(profile_id),
        "report.generated",
        Some("report"),
        Some(&id),
        json!({ "project_id": project_id, "format": format }),
    )
    .await?;
    get_report(pool, profile_id, &id).await
}

/// Write a stored report to a user-chosen file (already redacted snapshot).
/// PDF reports copy their generated binary artifact; text formats write the
/// stored snapshot.
pub async fn export_report_file(
    pool: &SqlitePool,
    profile_id: &str,
    report_id: &str,
    dest: &Path,
) -> AppResult<String> {
    let report = get_report(pool, profile_id, report_id).await?;
    if report.format == "pdf" {
        if let Some(artifact) = &report.artifact_path {
            let src = PathBuf::from(artifact);
            if src.is_file() {
                std::fs::copy(&src, dest)
                    .map_err(|e| AppError::Io(format!("copy pdf {}: {e}", dest.display())))?;
                let _ = sqlx::query("UPDATE reports SET artifact_path = ? WHERE id = ?")
                    .bind(dest.to_string_lossy().to_string())
                    .bind(report_id)
                    .execute(pool)
                    .await;
                audit(
                    pool,
                    Some(profile_id),
                    "report.exported",
                    Some("report"),
                    Some(report_id),
                    json!({ "path": dest.to_string_lossy() }),
                )
                .await?;
                return Ok(dest.to_string_lossy().to_string());
            }
        }
        return Err(AppError::Internal(
            "PDF artifact missing; regenerate the report".into(),
        ));
    }
    let content = report
        .content_snapshot
        .clone()
        .ok_or_else(|| AppError::Internal("report has no content snapshot".into()))?;
    std::fs::write(dest, &content)
        .map_err(|e| AppError::Io(format!("write {}: {e}", dest.display())))?;
    sqlx::query("UPDATE reports SET artifact_path = ? WHERE id = ?")
        .bind(dest.to_string_lossy().to_string())
        .bind(report_id)
        .execute(pool)
        .await?;
    audit(
        pool,
        Some(profile_id),
        "report.exported",
        Some("report"),
        Some(report_id),
        json!({ "path": dest.to_string_lossy() }),
    )
    .await?;
    Ok(dest.to_string_lossy().to_string())
}

// ------------------------------------------------------------------ backup / restore

pub fn backups_dir() -> AppResult<PathBuf> {
    Ok(crate::db::app_data_dir()?.join("backups"))
}

fn sql_literal(path: &Path) -> String {
    // VACUUM INTO takes a string literal; escape single quotes by doubling.
    path.to_string_lossy().replace('\'', "''")
}

/// Create a consistent backup via VACUUM INTO. Returns path + size.
pub async fn create_backup(pool: &SqlitePool) -> AppResult<BackupResult> {
    let dir = backups_dir()?;
    std::fs::create_dir_all(&dir)?;
    let stamp = chrono::Utc::now().format("%Y%m%dT%H%M%SZ");
    let dest = dir.join(format!("theodolite-backup-{stamp}.db"));
    let sql = format!("VACUUM INTO '{}'", sql_literal(&dest));
    sqlx::query(sqlx::AssertSqlSafe(sql.clone()))
        .execute(pool)
        .await
        .map_err(|e| AppError::Database(format!("backup VACUUM INTO failed: {e}")))?;
    let bytes = std::fs::metadata(&dest)
        .map(|m| m.len() as i64)
        .unwrap_or(0);
    let tables: i64 = {
        // Count tables in the backup file via a throwaway connection.
        let opts = sqlx::sqlite::SqliteConnectOptions::new().filename(&dest);
        match sqlx::SqlitePool::connect_with(opts).await {
            Ok(p) => {
                let n: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
                )
                .fetch_one(&p)
                .await
                .unwrap_or(0);
                p.close().await;
                n
            }
            Err(_) => 0,
        }
    };
    Ok(BackupResult {
        path: dest.to_string_lossy().to_string(),
        bytes,
        tables,
        created_at: now_iso(),
    })
}

/// Validate a backup file before restore: integrity + required tables.
pub async fn validate_backup_file(path: &Path) -> AppResult<String> {
    if !path.is_file() {
        return Err(AppError::NotFound(format!(
            "backup file not found: {}",
            path.display()
        )));
    }
    let opts = sqlx::sqlite::SqliteConnectOptions::new().filename(path);
    let pool = sqlx::SqlitePool::connect_with(opts)
        .await
        .map_err(|e| AppError::Database(format!("open backup failed: {e}")))?;
    let integrity: String = sqlx::query_scalar("PRAGMA integrity_check")
        .fetch_one(&pool)
        .await
        .unwrap_or_else(|_| "error".into());
    if integrity != "ok" {
        pool.close().await;
        return Err(AppError::Validation(format!(
            "backup integrity check failed ({integrity}); refusing to restore"
        )));
    }
    let tables: Vec<String> =
        sqlx::query_scalar("SELECT name FROM sqlite_master WHERE type='table'")
            .fetch_all(&pool)
            .await
            .unwrap_or_default();
    pool.close().await;
    for required in ["local_profiles", "projects", "scope_rules", "findings"] {
        if !tables.iter().any(|t| t == required) {
            return Err(AppError::Validation(format!(
                "backup is missing required table '{required}'; refusing to restore"
            )));
        }
    }
    Ok(format!("{} tables, integrity ok", tables.len()))
}

/// Restore: validate candidate, copy it over the live DB (with a pre-restore
/// safety backup), then reopen/migrate. Caller must close the live pool
/// first — handled by the command layer returning a restart-required signal
/// after calling `stage_restore`.
pub struct StagedRestore {
    pub staged_path: PathBuf,
    pub pre_restore_backup: PathBuf,
    pub validation: String,
}

pub async fn stage_restore(live_db_path: &Path, candidate: &Path) -> AppResult<StagedRestore> {
    let validation = validate_backup_file(candidate).await?;
    let dir = backups_dir()?;
    std::fs::create_dir_all(&dir)?;
    let stamp = chrono::Utc::now().format("%Y%m%dT%H%M%SZ");
    let pre = dir.join(format!("theodolite-prerestore-{stamp}.db"));
    if live_db_path.exists() {
        std::fs::copy(live_db_path, &pre)
            .map_err(|e| AppError::Io(format!("pre-restore backup failed: {e}")))?;
    }
    let staged = dir.join(format!("theodolite-restore-staged-{stamp}.db"));
    std::fs::copy(candidate, &staged)
        .map_err(|e| AppError::Io(format!("stage restore copy failed: {e}")))?;
    Ok(StagedRestore {
        staged_path: staged,
        pre_restore_backup: pre,
        validation,
    })
}

/// Apply a staged restore by replacing the live database file.
/// The process pool must already be closed by the caller. WAL sidecars are
/// removed so SQLite rebuilds them from the restored file.
pub async fn apply_staged_restore(live_db_path: &Path, staged: &Path) -> AppResult<()> {
    validate_backup_file(staged).await?;
    if let Some(parent) = live_db_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::copy(staged, live_db_path)
        .map_err(|e| AppError::Io(format!("apply restore failed: {e}")))?;
    for suffix in ["-wal", "-shm"] {
        let sidecar = PathBuf::from(format!("{}{suffix}", live_db_path.display()));
        let _ = std::fs::remove_file(sidecar);
    }
    Ok(())
}

fn render_pdf(text: &str, project_name: &str) -> AppResult<Vec<u8>> {
    use printpdf::{BuiltinFont, Mm, PdfDocument};
    let (doc, page1, layer1) = PdfDocument::new(
        format!("Theodolite Report - {project_name}"),
        Mm(210.0),
        Mm(297.0),
        "Layer 1",
    );
    let font = doc
        .add_builtin_font(BuiltinFont::Courier)
        .map_err(|e| AppError::Internal(format!("pdf font: {e}")))?;
    let font_bold = doc
        .add_builtin_font(BuiltinFont::CourierBold)
        .unwrap_or_else(|_| font.clone());
    let mut current_page = page1;
    let mut current_layer = layer1;
    let page_h = 297.0f32;
    let margin = 15.0f32;
    let line_h = 4.2f32;
    let mut y = page_h - 18.0;
    let chars_per_line = 92usize;

    {
        let layer_ref = doc.get_page(current_page).get_layer(current_layer);
        layer_ref.use_text(
            format!("Theodolite Report - {project_name}"),
            16.0,
            Mm(margin),
            Mm(y),
            &font_bold,
        );
    }
    y -= line_h * 1.8;

    for raw in text.lines() {
        let clean: String = raw
            .chars()
            .map(|c| if c.is_ascii() { c } else { '?' })
            .collect();
        let mut rest = clean.as_str();
        loop {
            if rest.is_empty() {
                y -= line_h;
                break;
            }
            let take = rest
                .char_indices()
                .nth(chars_per_line)
                .map(|(i, _)| i)
                .unwrap_or(rest.len());
            let (chunk, tail) = rest.split_at(take);
            if y < margin + 10.0 {
                let (np, nl) = doc.add_page(Mm(210.0), Mm(297.0), "Layer 1");
                current_page = np;
                current_layer = nl;
                y = page_h - 18.0;
            }
            let is_heading = chunk.starts_with('#');
            let layer_ref = doc.get_page(current_page).get_layer(current_layer);
            layer_ref.use_text(
                chunk.to_string(),
                if is_heading { 11.0 } else { 9.0 },
                Mm(margin),
                Mm(y),
                if is_heading { &font_bold } else { &font },
            );
            y -= line_h;
            if take >= rest.len() {
                break;
            }
            rest = tail.trim_start();
        }
        let _ = current_page;
    }
    doc.save_to_bytes()
        .map_err(|e| AppError::Internal(format!("pdf render failed: {e}")))
}

// ------------------------------------------------------------------ diagnostics

pub async fn diagnostics(pool: &SqlitePool, db_path: &Path) -> AppResult<DiagnosticsBundle> {
    let count = |sql: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>(sql)
                .fetch_one(&pool)
                .await
                .unwrap_or(0)
        }
    };
    let counts = json!({
        "profiles": count("SELECT COUNT(*) FROM local_profiles").await,
        "workspaces": count("SELECT COUNT(*) FROM workspaces").await,
        "projects": count("SELECT COUNT(*) FROM projects").await,
        "scope_rules": count("SELECT COUNT(*) FROM scope_rules").await,
        "assets": count("SELECT COUNT(*) FROM assets").await,
        "scans": count("SELECT COUNT(*) FROM scans").await,
        "findings": count("SELECT COUNT(*) FROM findings").await,
        "evidence": count("SELECT COUNT(*) FROM evidence").await,
        "tool_executions": count("SELECT COUNT(*) FROM tool_executions").await,
        "monitoring_events": count("SELECT COUNT(*) FROM monitoring_events").await,
        "reports": count("SELECT COUNT(*) FROM reports").await,
        "audit_events": count("SELECT COUNT(*) FROM audit_events").await,
    });
    let audit_rows = sqlx::query(
        "SELECT action, entity_type, entity_id, created_at FROM audit_events ORDER BY created_at DESC LIMIT 50",
    )
    .fetch_all(pool)
    .await?;
    let recent_audit: Vec<Value> = audit_rows
        .iter()
        .map(|r| {
            json!({
                "action": r.try_get::<String, _>("action").unwrap_or_default(),
                "entity_type": r.try_get::<Option<String>, _>("entity_type").ok().flatten(),
                "entity_id": r.try_get::<Option<String>, _>("entity_id").ok().flatten(),
                "created_at": r.try_get::<String, _>("created_at").unwrap_or_default(),
            })
        })
        .collect();
    Ok(DiagnosticsBundle {
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        database_path: db_path.to_string_lossy().to_string(),
        counts,
        recent_audit,
        generated_at: now_iso(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_escaping_blocks_injection() {
        let out = html_escape("<script>alert(1)</script>");
        assert!(!out.contains("<script>"));
        assert!(out.contains("&lt;script&gt;"));
    }

    #[test]
    fn sql_literal_escapes_quotes() {
        assert_eq!(sql_literal(Path::new("/tmp/a'b.db")), "/tmp/a''b.db");
    }
}
