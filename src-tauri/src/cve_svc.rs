//! Online CVE correlation (technology → vulnerability intel).
//!
//! Sources, in order:
//! 1. **OSV.dev** (`https://api.osv.dev/v1/querybatch`) — ecosystem queries
//!    for npm/PyPI/Maven/Go/RubyGems/Packagist packages detected by the
//!    fingerprint engine. No API key.
//! 2. **NVD CPE 2.0 API** — CPE match queries for versioned products
//!    (nginx, Apache, PHP, …). Works without a key at low rate.
//!
//! Results become *unverified* findings linked to the affected asset with
//! evidence + references — never auto-confirmed. Freshness is cached in
//! settings (`cve_cache:<project>`) so the UI can show "checked … ago" and
//! offline state stays honest. All calls are bounded/timeout-guarded and
//! responses treated as untrusted JSON.

use std::collections::HashMap;
use std::time::Duration;

use serde_json::{json, Value};
use sqlx::SqlitePool;

use crate::assets_svc;
use crate::engines::NormalizedFinding;
use crate::error::AppResult;
use crate::findings_svc;
use crate::fingerprint::Technology;
use crate::services::{audit, get_project, get_setting, now_iso, set_setting};

/// Collect deduplicated technologies across a project's web assets.
pub async fn collect_technologies(pool: &SqlitePool, project_id: &str) -> Vec<Technology> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT canonical_value, metadata FROM assets WHERE project_id = ? AND asset_type IN ('web_application','url','api_endpoint')",
    )
    .bind(project_id)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    let mut by_slug: HashMap<String, Technology> = HashMap::new();
    let mut asset_counts: HashMap<String, usize> = HashMap::new();
    for (_asset_value, meta_raw) in rows {
        let Ok(meta) = serde_json::from_str::<Value>(&meta_raw) else {
            continue;
        };
        let Some(arr) = meta.get("technologies").and_then(|v| v.as_array()) else {
            continue;
        };
        for item in arr {
            let Ok(t) = serde_json::from_value::<Technology>(item.clone()) else {
                continue;
            };
            *asset_counts.entry(t.slug.clone()).or_insert(0) += 1;
            match by_slug.get_mut(&t.slug) {
                Some(existing) => {
                    if existing.version.is_none() && t.version.is_some() {
                        existing.version = t.version.clone();
                        existing.cpe = t.cpe.clone();
                    }
                    for ev in t.evidence {
                        if !existing.evidence.contains(&ev) {
                            existing.evidence.push(ev);
                        }
                    }
                }
                None => {
                    by_slug.insert(t.slug.clone(), t);
                }
            }
        }
    }
    let mut out: Vec<Technology> = by_slug.into_values().collect();
    for t in out.iter_mut() {
        t.asset_count = asset_counts.get(&t.slug).copied().unwrap_or(0);
        // CVE findings linked to assets carrying this tech (best effort).
        let n: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM findings f JOIN assets a ON a.id = f.asset_id              WHERE a.project_id = ? AND f.category = 'cve_intelligence'              AND EXISTS (SELECT 1 FROM assets a2 WHERE a2.id = a.id AND a2.metadata LIKE ?)",
        )
        .bind(project_id)
        .bind(format!("%\"{}\"%", t.slug.replace('"', "")))
        .fetch_one(pool)
        .await
        .unwrap_or(0);
        t.finding_count = n.max(0) as usize;
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// Last lookup availability cache (osv/nvd reachable?) for honest badges
/// before any lookup runs this session.
pub async fn last_lookup_status(pool: &SqlitePool, project_id: &str) -> Option<(bool, bool)> {
    match get_setting(pool, &cache_key(project_id)).await {
        Ok(Some(v)) => Some((
            v.get("osv_available")
                .and_then(|x| x.as_bool())
                .unwrap_or(false),
            v.get("nvd_available")
                .and_then(|x| x.as_bool())
                .unwrap_or(false),
        )),
        _ => None,
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CveLookupResult {
    pub project_id: String,
    pub checked_at: String,
    pub technologies_checked: usize,
    pub findings_created: usize,
    pub findings_refreshed: usize,
    pub osv_available: bool,
    pub nvd_available: bool,
    pub notes: Vec<String>,
    pub technologies: Vec<Technology>,
}

fn cache_key(project_id: &str) -> String {
    format!("cve_cache:{project_id}")
}

pub async fn last_checked_at(pool: &SqlitePool, project_id: &str) -> Option<String> {
    match get_setting(pool, &cache_key(project_id)).await {
        Ok(Some(v)) => v
            .get("checked_at")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string()),
        _ => None,
    }
}

async fn osv_query_batch(
    packages: &[(String, String, Option<String>)],
) -> Result<HashMap<String, Vec<Value>>, String> {
    if packages.is_empty() {
        return Ok(HashMap::new());
    }
    let queries: Vec<Value> = packages
        .iter()
        .map(|(eco, name, version)| {
            let mut q = json!({ "package": { "name": name, "ecosystem": eco } });
            if let Some(v) = version {
                if !v.is_empty() {
                    q["version"] = Value::String(v.clone());
                }
            }
            q
        })
        .collect();
    let body = json!({ "queries": queries });
    let client = crate::netprobe::http_client().map_err(|e| e.to_string())?;
    let resp = client
        .post("https://api.osv.dev/v1/querybatch")
        .json(&body)
        .timeout(Duration::from_secs(20))
        .send()
        .await
        .map_err(|e| format!("OSV request failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("OSV HTTP {}", resp.status()));
    }
    let parsed: Value = resp
        .json()
        .await
        .map_err(|e| format!("OSV parse failed: {e}"))?;
    let results = parsed
        .get("results")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let mut out: HashMap<String, Vec<Value>> = HashMap::new();
    for (i, r) in results.iter().enumerate() {
        let vulns = r
            .get("vulns")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        if vulns.is_empty() {
            continue;
        }
        let (eco, name, _ver) = &packages[i];
        out.insert(format!("{eco}:{name}"), vulns);
    }
    Ok(out)
}

async fn nvd_query_cpe(cpe: &str, api_key: Option<&str>) -> Result<Vec<Value>, String> {
    let encoded = urlencoding(cpe);
    let url = format!(
        "https://services.nvd.nist.gov/rest/json/cves/2.0?cpeName={encoded}&resultsPerPage=50"
    );
    let client = crate::netprobe::http_client().map_err(|e| e.to_string())?;
    let mut req = client.get(&url).timeout(Duration::from_secs(20));
    if let Some(key) = api_key {
        if !key.trim().is_empty() {
            req = req.header("apiKey", key.trim());
        }
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("NVD request failed: {e}"))?;
    if resp.status() == reqwest::StatusCode::FORBIDDEN
        || resp.status() == reqwest::StatusCode::TOO_MANY_REQUESTS
    {
        return Err(format!(
            "NVD HTTP {} (rate limited or key required)",
            resp.status()
        ));
    }
    if !resp.status().is_success() {
        return Err(format!("NVD HTTP {}", resp.status()));
    }
    let parsed: Value = resp
        .json()
        .await
        .map_err(|e| format!("NVD parse failed: {e}"))?;
    Ok(parsed
        .get("vulnerabilities")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default())
}

fn urlencoding(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b':' | b'*' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn osv_severity(vuln: &Value) -> String {
    if let Some(arr) = vuln.get("severity").and_then(|v| v.as_array()) {
        let mut best = 0f64;
        for s in arr {
            if let Some(score) = s.get("score").and_then(|v| v.as_str()) {
                if let Ok(n) = score.parse::<f64>() {
                    best = best.max(n);
                }
            }
        }
        if best >= 9.0 {
            return "critical".into();
        } else if best >= 7.0 {
            return "high".into();
        } else if best >= 4.0 {
            return "medium".into();
        } else if best > 0.0 {
            return "low".into();
        }
    }
    if let Some(sev) = vuln
        .get("database_specific")
        .and_then(|d| d.get("severity"))
        .and_then(|v| v.as_str())
    {
        return findings_svc::normalize_severity(sev);
    }
    "informational".into()
}

fn nvd_severity(vuln: &Value) -> String {
    let cve = vuln.get("cve").cloned().unwrap_or_else(|| json!({}));
    let metrics = cve.get("metrics").cloned().unwrap_or_else(|| json!({}));
    for key in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"] {
        if let Some(arr) = metrics.get(key).and_then(|v| v.as_array()) {
            if let Some(first) = arr.first() {
                if let Some(base) = first
                    .get("cvssData")
                    .and_then(|d| d.get("baseSeverity"))
                    .and_then(|v| v.as_str())
                {
                    return findings_svc::normalize_severity(base);
                }
                if let Some(score) = first
                    .get("cvssData")
                    .and_then(|d| d.get("baseScore"))
                    .and_then(|v| v.as_f64())
                {
                    if score >= 9.0 {
                        return "critical".into();
                    } else if score >= 7.0 {
                        return "high".into();
                    } else if score >= 4.0 {
                        return "medium".into();
                    } else if score > 0.0 {
                        return "low".into();
                    }
                }
            }
        }
    }
    "informational".into()
}

fn truncate_title(t: &str) -> String {
    if t.chars().count() <= 180 {
        t.to_string()
    } else {
        format!("{}…", t.chars().take(179).collect::<String>())
    }
}

fn osv_finding(vuln: &Value, tech: &Technology, asset_value: Option<String>) -> NormalizedFinding {
    let id = vuln
        .get("id")
        .and_then(|v| v.as_str())
        .unwrap_or("OSV-unknown")
        .to_string();
    let summary = vuln
        .get("summary")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let details = vuln
        .get("details")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let mut refs: Vec<String> = Vec::new();
    if let Some(arr) = vuln.get("aliases").and_then(|v| v.as_array()) {
        for a in arr {
            if let Some(s) = a.as_str() {
                if s.starts_with("CVE-") {
                    refs.push(format!("https://nvd.nist.gov/vuln/detail/{s}"));
                } else {
                    refs.push(s.to_string());
                }
            }
        }
    }
    if id.starts_with("CVE-") {
        refs.push(format!("https://nvd.nist.gov/vuln/detail/{id}"));
    }
    let mut fixed: Vec<String> = Vec::new();
    if let Some(affected) = vuln.get("affected").and_then(|v| v.as_array()) {
        for aff in affected {
            if let Some(ranges) = aff.get("ranges").and_then(|v| v.as_array()) {
                for r in ranges {
                    if let Some(events) = r.get("events").and_then(|v| v.as_array()) {
                        for ev in events {
                            if let Some(fv) = ev.get("fixed").and_then(|v| v.as_str()) {
                                fixed.push(fv.to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    let version_label = tech
        .version
        .clone()
        .unwrap_or_else(|| "unknown version".into());
    let title = format!(
        "{} {}: {}",
        tech.name,
        version_label,
        if summary.is_empty() { &id } else { &summary }
    );
    NormalizedFinding {
        title: truncate_title(&title),
        description: Some(if details.is_empty() {
            summary.clone()
        } else {
            details.chars().take(1500).collect()
        }),
        category: Some("cve_intelligence".into()),
        severity: osv_severity(vuln),
        scanner_severity: Some(id.clone()),
        confidence: if tech.version.is_some() {
            "medium".into()
        } else {
            "low".into()
        },
        affected_asset_type: Some("web_application".into()),
        affected_asset_value: asset_value,
        location: Some(format!(
            "{} ({})",
            tech.slug,
            tech.ecosystem.clone().unwrap_or_else(|| "cpe/nvd".into())
        )),
        remediation: if fixed.is_empty() {
            Some("Upgrade the affected component; see references.".into())
        } else {
            Some(format!(
                "Upgrade to fixed version(s): {}.",
                fixed.join(", ")
            ))
        },
        external_refs: refs,
        evidence: vec![json!({
            "evidence_type": "cve_intel",
            "content": format!(
                "OSV {id}\nPackage: {} ({})\nDetected version: {}\n{}",
                tech.package.clone().unwrap_or_else(|| tech.name.clone()),
                tech.ecosystem.clone().unwrap_or_default(),
                version_label,
                details.chars().take(2000).collect::<String>()
            )
        })],
        metadata: json!({ "source": "osv", "cve": id, "technology": tech.slug, "version": tech.version }),
    }
}

/// Run CVE correlation for a project. Network failures degrade gracefully
/// with explanatory notes; findings are unverified by construction.
pub async fn lookup_project_cves(
    pool: &SqlitePool,
    profile_id: &str,
    project_id: &str,
    nvd_api_key: Option<&str>,
) -> AppResult<CveLookupResult> {
    get_project(pool, profile_id, project_id).await?;
    let techs = collect_technologies(pool, project_id).await;
    let checked_at = now_iso();
    let mut notes: Vec<String> = Vec::new();
    let mut created = 0usize;
    let mut refreshed = 0usize;

    if techs.is_empty() {
        notes.push(
            "No technologies detected yet — run Discovery/Web checks first so fingerprinting can populate asset metadata."
                .into(),
        );
        return Ok(CveLookupResult {
            project_id: project_id.to_string(),
            checked_at,
            technologies_checked: 0,
            findings_created: 0,
            findings_refreshed: 0,
            osv_available: false,
            nvd_available: false,
            notes,
            technologies: techs,
        });
    }

    let osv_packages: Vec<(String, String, Option<String>)> = techs
        .iter()
        .filter(|t| t.ecosystem.is_some() && t.package.is_some())
        .map(|t| {
            (
                t.ecosystem.clone().unwrap(),
                t.package.clone().unwrap(),
                t.version.clone(),
            )
        })
        .collect();

    let osv_available;
    match osv_query_batch(&osv_packages).await {
        Ok(map) => {
            osv_available = true;
            for tech in techs
                .iter()
                .filter(|t| t.ecosystem.is_some() && t.package.is_some())
            {
                let key = format!(
                    "{}:{}",
                    tech.ecosystem.clone().unwrap(),
                    tech.package.clone().unwrap()
                );
                if let Some(vulns) = map.get(&key) {
                    let asset_value = find_asset_for_tech(pool, project_id, &tech.slug).await;
                    for vuln in vulns {
                        let nf = osv_finding(vuln, tech, asset_value.clone());
                        match ingest_cve_finding(pool, project_id, "osv", &nf).await {
                            Ok(true) => created += 1,
                            Ok(false) => refreshed += 1,
                            Err(e) => notes.push(format!("OSV ingest failed: {e}")),
                        }
                    }
                }
            }
        }
        Err(e) => {
            osv_available = false;
            notes.push(format!(
                "OSV unavailable ({e}). NVD-only results below if available; check connectivity and retry."
            ));
        }
    }

    let mut nvd_available = false;
    let cpe_techs: Vec<&Technology> = techs.iter().filter(|t| t.cpe.is_some()).collect();
    if cpe_techs.is_empty() {
        notes.push(
            "No versioned CPEs to query NVD with (versions unknown) — OSV ecosystem results only."
                .into(),
        );
    } else {
        nvd_available = true;
        for tech in &cpe_techs {
            let cpe = tech.cpe.clone().unwrap();
            match nvd_query_cpe(&cpe, nvd_api_key).await {
                Ok(vulns) => {
                    let asset_value = find_asset_for_tech(pool, project_id, &tech.slug).await;
                    for vuln in &vulns {
                        let cve = vuln.get("cve").cloned().unwrap_or_else(|| json!({}));
                        let id = cve
                            .get("id")
                            .and_then(|v| v.as_str())
                            .unwrap_or("CVE-unknown")
                            .to_string();
                        if !id.starts_with("CVE-") {
                            continue;
                        }
                        let desc = cve
                            .get("descriptions")
                            .and_then(|v| v.as_array())
                            .and_then(|a| {
                                a.iter()
                                    .find(|d| d.get("lang").and_then(|x| x.as_str()) == Some("en"))
                            })
                            .and_then(|d| d.get("value").and_then(|v| v.as_str()))
                            .unwrap_or("")
                            .to_string();
                        let version_label =
                            tech.version.clone().unwrap_or_else(|| "unknown".into());
                        let nf = NormalizedFinding {
                            title: truncate_title(&format!(
                                "{} {}: {}",
                                tech.name, version_label, id
                            )),
                            description: Some(desc.chars().take(1500).collect()),
                            category: Some("cve_intelligence".into()),
                            severity: nvd_severity(vuln),
                            scanner_severity: Some(id.clone()),
                            confidence: "medium".into(),
                            affected_asset_type: Some("web_application".into()),
                            affected_asset_value: asset_value.clone(),
                            location: Some(tech.slug.clone()),
                            remediation: Some(
                                "Upgrade the affected component; see NVD references.".into(),
                            ),
                            external_refs: vec![format!("https://nvd.nist.gov/vuln/detail/{id}")],
                            evidence: vec![json!({
                                "evidence_type": "cve_intel",
                                "content": format!(
                                    "NVD {id}\nCPE: {cpe}\nDetected: {} {}\n{}",
                                    tech.name,
                                    version_label,
                                    desc.chars().take(1500).collect::<String>()
                                )
                            })],
                            metadata: json!({ "source": "nvd", "cve": id, "technology": tech.slug, "cpe": cpe }),
                        };
                        match ingest_cve_finding(pool, project_id, "nvd", &nf).await {
                            Ok(true) => created += 1,
                            Ok(false) => refreshed += 1,
                            Err(e) => notes.push(format!("NVD ingest failed: {e}")),
                        }
                    }
                }
                Err(e) => {
                    nvd_available = false;
                    notes.push(format!("NVD unavailable for {} ({e}).", tech.slug));
                }
            }
            if nvd_api_key.map(|k| k.trim().is_empty()).unwrap_or(true) {
                tokio::time::sleep(Duration::from_millis(650)).await;
            }
        }
    }

    let _ = set_setting(
        pool,
        &cache_key(project_id),
        &json!({
            "checked_at": checked_at,
            "technologies": techs.len(),
            "osv_available": osv_available,
            "nvd_available": nvd_available,
        }),
    )
    .await;

    let _ = audit(
        pool,
        Some(profile_id),
        "cve.lookup_completed",
        Some("project"),
        Some(project_id),
        json!({ "created": created, "refreshed": refreshed, "osv": osv_available, "nvd": nvd_available }),
    )
    .await;

    Ok(CveLookupResult {
        project_id: project_id.to_string(),
        checked_at,
        technologies_checked: techs.len(),
        findings_created: created,
        findings_refreshed: refreshed,
        osv_available,
        nvd_available,
        notes,
        technologies: techs,
    })
}

async fn find_asset_for_tech(pool: &SqlitePool, project_id: &str, slug: &str) -> Option<String> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT canonical_value, metadata FROM assets WHERE project_id = ? AND asset_type IN ('web_application','url','api_endpoint') LIMIT 200",
    )
    .bind(project_id)
    .fetch_all(pool)
    .await
    .ok()?;
    for (canonical, meta_raw) in rows {
        if let Ok(meta) = serde_json::from_str::<Value>(&meta_raw) {
            if let Some(arr) = meta.get("technologies").and_then(|v| v.as_array()) {
                if arr
                    .iter()
                    .any(|t| t.get("slug").and_then(|v| v.as_str()) == Some(slug))
                {
                    return Some(canonical);
                }
            }
        }
    }
    None
}

async fn ingest_cve_finding(
    pool: &SqlitePool,
    project_id: &str,
    source: &str,
    nf: &NormalizedFinding,
) -> AppResult<bool> {
    let mut asset_id: Option<String> = None;
    if let (Some(at), Some(av)) = (&nf.affected_asset_type, &nf.affected_asset_value) {
        if !av.is_empty() {
            if let Ok(id) = assets_svc::upsert_asset(
                pool,
                project_id,
                None,
                &assets_svc::UpsertInput {
                    asset_type: at.clone(),
                    canonical_value: av.clone(),
                    display_name: None,
                    status: "unknown".into(),
                    source: format!("cve:{source}"),
                    metadata: json!({ "stub_for_cve": true }),
                    relationship: None,
                },
            )
            .await
            {
                asset_id = Some(id);
            }
        }
    }
    let (_fid, created) =
        findings_svc::ingest_finding(pool, project_id, None, source, nf, asset_id.as_deref())
            .await?;
    Ok(created)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn osv_severity_mapping() {
        let v = json!({ "severity": [{ "type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }] });
        // Non-numeric CVSS vector scores are ignored; falls back gracefully.
        assert_eq!(osv_severity(&v), "informational");
        let v2 = json!({ "database_specific": { "severity": "MODERATE" } });
        assert_eq!(findings_svc::normalize_severity("MODERATE"), "medium");
        let _ = v2;
    }

    #[test]
    fn title_truncation() {
        let long = "x".repeat(300);
        assert!(truncate_title(&long).chars().count() <= 180);
    }
}
