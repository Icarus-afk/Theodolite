//! Scan orchestration (PRD §7): stage scheduling, scope snapshots,
//! progress events, cancellation, and persistence of partial results.
//!
//! Invariants:
//! * A scan runs against the scope snapshot pinned at creation — later rule
//!   edits never widen a running scan.
//! * Every stage re-evaluates scope before each network operation (the
//!   built-in engines do this internally per request; external adapters
//!   only receive scope-filtered target lists).
//! * Cancellation is cooperative (watch flag) + child-process kill in the
//!   process runner; the scan record ends as `cancelled` with partial
//!   results preserved.
//! * A failed stage never erases earlier stages' observations.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use sqlx::SqlitePool;
use tokio::sync::{watch, Mutex};
use uuid::Uuid;

use crate::assets_svc::{self, UpsertInput};
use crate::engines::builtins;
use crate::engines::NormalizedFinding;
use crate::error::{AppError, AppResult};
use crate::findings_svc;
use crate::scans_svc;
use crate::scope::{evaluate, ScopeRule, ScopeVerdict};
use crate::services::{audit, get_project};
use crate::tools_svc;

pub type ProgressSink = Arc<dyn Fn(ProgressEvent) + Send + Sync>;

#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProgressEvent {
    pub scan_id: String,
    pub correlation_id: String,
    pub stage_key: String,
    pub status: String,
    pub message: String,
    pub counts: Value,
}

/// Live scan registry: scan_id → cancellation sender.
pub struct ScanRegistry {
    pub(crate) inner: Mutex<HashMap<String, watch::Sender<bool>>>,
}

impl Default for ScanRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ScanRegistry {
    pub fn new() -> Self {
        ScanRegistry {
            inner: Mutex::new(HashMap::new()),
        }
    }

    pub async fn register(&self, scan_id: &str) -> watch::Receiver<bool> {
        let (tx, rx) = watch::channel(false);
        self.inner.lock().await.insert(scan_id.to_string(), tx);
        rx
    }

    pub async fn unregister(&self, scan_id: &str) {
        self.inner.lock().await.remove(scan_id);
    }

    pub async fn cancel(&self, scan_id: &str) -> bool {
        let guard = self.inner.lock().await;
        match guard.get(scan_id) {
            Some(tx) => {
                let _ = tx.send(true);
                true
            }
            None => false,
        }
    }

    pub async fn is_running(&self, scan_id: &str) -> bool {
        self.inner.lock().await.contains_key(scan_id)
    }
}

pub struct ScanRequest {
    pub scan_id: String,
    pub correlation_id: String,
    pub project_id: String,
    pub profile_id: String,
    pub profile_config: Value,
    pub scope_revision: Option<i64>,
    pub scope_snapshot: Value,
    pub scope_rules: Vec<ScopeRule>,
    pub stages: Vec<String>,
    pub extra_secrets: Vec<String>,
    pub auth_label: Option<String>,
    pub is_retest: bool,
    pub retest_source_prefix: Option<String>,
    pub progress: Option<ProgressSink>,
}

fn stage_list(config: &Value) -> Vec<String> {
    config
        .get("stages")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

fn cfg_u64(config: &Value, key: &str, default: u64) -> u64 {
    config.get(key).and_then(|v| v.as_u64()).unwrap_or(default)
}

/// Seed targets from scope allow rules: root domains/hostnames/IPs/URLs.
/// These are the only candidates active stages may touch; discovered
/// subdomains are scope-filtered before any active probing.
fn seed_targets(rules: &[ScopeRule]) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut domains: Vec<String> = Vec::new();
    let mut hosts: Vec<String> = Vec::new();
    let mut urls: Vec<String> = Vec::new();
    for r in rules
        .iter()
        .filter(|r| r.effect == crate::scope::RuleEffect::Allow)
    {
        match r.kind {
            crate::scope::ScopeKind::Domain => {
                let apex = r.value.trim_start_matches("*.").to_string();
                if !domains.contains(&apex) {
                    domains.push(apex);
                }
            }
            crate::scope::ScopeKind::Hostname => {
                if !hosts.contains(&r.value) {
                    hosts.push(r.value.clone());
                }
            }
            crate::scope::ScopeKind::IpAddress | crate::scope::ScopeKind::Cidr => {
                if !hosts.contains(&r.value) {
                    hosts.push(r.value.clone());
                }
            }
            crate::scope::ScopeKind::Url => {
                if !urls.contains(&r.value) {
                    urls.push(r.value.clone());
                }
            }
            crate::scope::ScopeKind::Repository => {}
        }
    }
    (domains, hosts, urls)
}

fn scope_allows(rules: &[ScopeRule], target: &str) -> bool {
    matches!(evaluate(rules, target).verdict, ScopeVerdict::Allow)
}

struct StageOutcome {
    observations: usize,
    findings: usize,
    new_findings: usize,
    finding_ids: Vec<String>,
    notes: Vec<String>,
    failed: Option<String>,
}

fn emit_progress(req: &ScanRequest, stage: &str, status: &str, message: &str, counts: Value) {
    if let Some(sink) = &req.progress {
        sink(ProgressEvent {
            scan_id: req.scan_id.clone(),
            correlation_id: req.correlation_id.clone(),
            stage_key: stage.to_string(),
            status: status.to_string(),
            message: message.to_string(),
            counts,
        });
    }
}

/// Persist a log line and stream it live in one step, so the log tail and
/// any refetch-triggering listeners always see the same line.
async fn append_log_and_emit(
    pool: &SqlitePool,
    req: &ScanRequest,
    stage: &str,
    level: &str,
    message: &str,
) {
    let _ = scans_svc::append_log(pool, &req.scan_id, &req.project_id, stage, level, message).await;
    emit_progress(req, stage, "log", message, json!({ "level": level }));
}

fn build_summary(
    req: &ScanRequest,
    stages: &[String],
    total_obs: usize,
    total_findings: usize,
    new_findings: usize,
    retest_fixed: usize,
) -> Value {
    json!({
        "observations": total_obs,
        "findings": total_findings,
        "newFindings": new_findings,
        "retestFixed": retest_fixed,
        "stages": stages,
        "scopeRevision": req.scope_revision,
        "correlationId": req.correlation_id,
    })
}

/// Run a scan end-to-end. Called from a spawned task by the command layer;
/// also directly callable from tests with a local pool.
pub async fn run_scan(
    pool: SqlitePool,
    registry: Arc<ScanRegistry>,
    req: ScanRequest,
) -> AppResult<Value> {
    let cancel_rx = registry.register(&req.scan_id).await;
    let result = run_scan_inner(&pool, &req, &cancel_rx).await;
    registry.unregister(&req.scan_id).await;
    result
}

async fn run_scan_inner(
    pool: &SqlitePool,
    req: &ScanRequest,
    cancel: &watch::Receiver<bool>,
) -> AppResult<Value> {
    let stages = if req.stages.is_empty() {
        stage_list(&req.profile_config)
    } else {
        req.stages.clone()
    };
    scans_svc::validate_stages(&stages)?;

    scans_svc::set_scan_status(pool, &req.scan_id, "running", None, None).await?;
    let _ = audit(
        pool,
        Some(&req.profile_id),
        "scan.started",
        Some("scan"),
        Some(&req.scan_id),
        json!({ "correlation_id": req.correlation_id, "stages": stages }),
    )
    .await;

    let timeout_secs = cfg_u64(&req.profile_config, "timeout_secs", 20).clamp(3, 120);
    let ctx_timeout =
        Duration::from_secs(cfg_u64(&req.profile_config, "tool_timeout_secs", 300).clamp(30, 1800));

    let (domains, seed_hosts, seed_urls) = seed_targets(&req.scope_rules);

    // Working inventory threaded through stages.
    let mut inventory_hosts: Vec<String> = Vec::new();
    let mut inventory_ips: Vec<String> = Vec::new();
    let mut inventory_urls: Vec<String> = Vec::new();
    for h in &seed_hosts {
        if !inventory_hosts.contains(h) {
            inventory_hosts.push(h.clone());
        }
    }
    for d in &domains {
        if !inventory_hosts.contains(d) {
            inventory_hosts.push(d.clone());
        }
    }
    for u in &seed_urls {
        if !inventory_urls.contains(u) {
            inventory_urls.push(u.clone());
        }
        if let Ok(parsed) = url::Url::parse(u) {
            if let Some(host) = parsed.host_str() {
                let hl = host.to_ascii_lowercase();
                if !inventory_hosts.contains(&hl) {
                    inventory_hosts.push(hl);
                }
            }
        }
    }

    let mut total_obs = 0usize;
    let mut total_findings = 0usize;
    let mut new_findings = 0usize;
    let mut retest_observed_ids: Vec<String> = Vec::new();
    let mut any_failed = false;
    let mut cancelled = false;

    let emit = |stage: &str, status: &str, message: &str, counts: Value| {
        emit_progress(req, stage, status, message, counts);
    };

    // Persist an empty summary up front so the UI never shows a blank {}
    // while the first (potentially long) stage is still running.
    let empty_summary = build_summary(req, &stages, 0, 0, 0, 0);
    scans_svc::set_scan_status(pool, &req.scan_id, "running", Some(&empty_summary), None).await?;

    for stage in &stages {
        if *cancel.borrow() {
            cancelled = true;
            scans_svc::set_stage_status(
                pool,
                &req.scan_id,
                stage,
                "cancelled",
                None,
                Some("Cancelled by user"),
            )
            .await?;
            let m = format!("✘ {stage} cancelled before start");
            append_log_and_emit(pool, req, stage, "warn", &m).await;
            emit(stage, "cancelled", &m, json!({}));
            continue;
        }
        scans_svc::set_stage_status(pool, &req.scan_id, stage, "running", None, None).await?;
        {
            let m = format!("▶ {stage} started");
            append_log_and_emit(pool, req, stage, "info", &m).await;
        }
        emit(stage, "running", &format!("{stage} started"), json!({}));

        let outcome = run_stage(
            pool,
            req,
            stage,
            timeout_secs,
            ctx_timeout,
            cancel,
            &mut inventory_hosts,
            &mut inventory_ips,
            &mut inventory_urls,
            &domains,
        )
        .await;

        match outcome {
            Ok(o) => {
                total_obs += o.observations;
                total_findings += o.findings;
                new_findings += o.new_findings;
                retest_observed_ids.extend(o.finding_ids.iter().cloned());
                let status = if o.failed.is_some() {
                    any_failed = true;
                    "completed_with_errors"
                } else {
                    "completed"
                };
                let details = json!({
                    "observations": o.observations,
                    "findings": o.findings,
                    "newFindings": o.new_findings,
                    "notes": o.notes,
                });
                scans_svc::set_stage_status(
                    pool,
                    &req.scan_id,
                    stage,
                    status,
                    Some(&details),
                    o.failed.as_deref(),
                )
                .await?;
                for note in &o.notes {
                    append_log_and_emit(pool, req, stage, "info", note).await;
                }
                {
                    let lvl = if o.failed.is_some() {
                        "warn"
                    } else {
                        "success"
                    };
                    let m = format!(
                        "✔ {stage} {status} — {} observation(s), {} finding(s)",
                        o.observations, o.findings
                    );
                    append_log_and_emit(pool, req, stage, lvl, &m).await;
                }
                emit(stage, status, &format!("{stage} {status}"), details);
                // Live summary: persist running totals after every stage so
                // the header counts never lag behind the log tail.
                let live_summary =
                    build_summary(req, &stages, total_obs, total_findings, new_findings, 0);
                scans_svc::set_scan_status(
                    pool,
                    &req.scan_id,
                    "running",
                    Some(&live_summary),
                    None,
                )
                .await?;
            }
            Err(e) => {
                any_failed = true;
                let msg = e.to_string();
                scans_svc::set_stage_status(pool, &req.scan_id, stage, "failed", None, Some(&msg))
                    .await?;
                {
                    let m = format!("✘ {stage} failed: {msg}");
                    append_log_and_emit(pool, req, stage, "error", &m).await;
                }
                emit(stage, "failed", &msg, json!({}));
            }
        }
    }

    // Retest bookkeeping: findings from this scan's sources that were
    // re-observed stay open; absent ones from the same source family are
    // marked fixed (only for explicit retest runs).
    let mut retest_fixed = 0usize;
    if req.is_retest && !cancelled {
        match findings_svc::mark_absent_as_fixed(
            pool,
            &req.profile_id,
            &req.project_id,
            &retest_observed_ids,
            req.retest_source_prefix.as_deref(),
        )
        .await
        {
            Ok(n) => retest_fixed = n,
            Err(e) => {
                let _ = audit(
                    pool,
                    Some(&req.profile_id),
                    "scan.retest_bookkeeping_failed",
                    Some("scan"),
                    Some(&req.scan_id),
                    json!({ "error": e.to_string() }),
                )
                .await;
            }
        }
    }

    let final_status = if cancelled {
        "cancelled"
    } else if any_failed {
        "completed_with_errors"
    } else {
        "completed"
    };
    let summary = build_summary(
        req,
        &stages,
        total_obs,
        total_findings,
        new_findings,
        retest_fixed,
    );
    scans_svc::set_scan_status(pool, &req.scan_id, final_status, Some(&summary), None).await?;
    emit("scan", final_status, "scan finished", summary.clone());
    let _ = audit(
        pool,
        Some(&req.profile_id),
        "scan.finished",
        Some("scan"),
        Some(&req.scan_id),
        json!({ "status": final_status, "summary": summary }),
    )
    .await;

    Ok(summary)
}

#[allow(clippy::too_many_arguments)]
async fn run_stage(
    pool: &SqlitePool,
    req: &ScanRequest,
    stage: &str,
    timeout_secs: u64,
    ctx_timeout: Duration,
    cancel: &watch::Receiver<bool>,
    inventory_hosts: &mut Vec<String>,
    inventory_ips: &mut Vec<String>,
    inventory_urls: &mut Vec<String>,
    domains: &[String],
) -> AppResult<StageOutcome> {
    let rules = &req.scope_rules;
    let extra = &req.extra_secrets;
    let profile_concurrency = cfg_u64(&req.profile_config, "concurrency", 10).clamp(1, 64);

    match stage {
        "subdomain_passive" => {
            let mut observations = 0usize;
            let mut notes = Vec::new();
            let managed = tools_svc::managed_tools_dir().ok();
            for domain in domains {
                if *cancel.borrow() {
                    break;
                }
                // Prefer subfinder; fall back to amass; built-in has no
                // passive source (honest note, never fabricated hosts).
                let mut discovered: Vec<String> = Vec::new();
                let mut used: Option<String> = None;
                for adapter_id in ["subfinder", "amass"] {
                    match run_external_adapter(
                        pool,
                        req,
                        adapter_id,
                        json!({ "domain": domain }),
                        ctx_timeout,
                        cancel,
                    )
                    .await
                    {
                        Ok(out) => {
                            for o in &out.observations {
                                if o.asset_type == "hostname" || o.asset_type == "domain" {
                                    discovered.push(o.canonical_value.clone());
                                }
                            }
                            observations += out.observations.len();
                            used = Some(adapter_id.to_string());
                            break;
                        }
                        Err(e) => notes.push(format!("{domain} via {adapter_id}: {e}")),
                    }
                }
                let _ = managed;
                match used {
                    Some(tool) => {
                        for host in &discovered {
                            if scope_allows(rules, host) && !inventory_hosts.contains(host) {
                                inventory_hosts.push(host.clone());
                            }
                        }
                        notes.push(format!(
                            "{domain}: {tool} returned {} candidate(s)",
                            discovered.len()
                        ));
                    }
                    None => {
                        notes.push(format!(
                            "{domain}: no passive subdomain tool available (install subfinder or amass); no hosts fabricated"
                        ));
                    }
                }
            }
            Ok(StageOutcome {
                observations,
                findings: 0,
                new_findings: 0,
                finding_ids: Vec::new(),
                notes,
                failed: None,
            })
        }
        "dns_resolve" => {
            let hosts = inventory_hosts.clone();
            let out = builtins::run_dns_cancel(
                &json!({ "hosts": hosts, "concurrency": profile_concurrency }),
                Some(cancel),
            )
            .await;
            let mut count = 0usize;
            for o in &out.observations {
                persist_observation(pool, req, o).await?;
                count += 1;
                match o.asset_type.as_str() {
                    "hostname" | "domain" => {
                        if !inventory_hosts.contains(&o.canonical_value) {
                            inventory_hosts.push(o.canonical_value.clone());
                        }
                    }
                    "ip_address" if !inventory_ips.contains(&o.canonical_value) => {
                        inventory_ips.push(o.canonical_value.clone());
                    }
                    "ip_address" => {}
                    _ => {}
                }
            }
            Ok(StageOutcome {
                observations: count,
                findings: 0,
                new_findings: 0,
                finding_ids: Vec::new(),
                notes: out.notes,
                failed: None,
            })
        }
        "http_probe" => {
            // URLs: seed URLs + https/http forms of in-scope hosts.
            let mut urls: Vec<String> = Vec::new();
            for u in inventory_urls.iter() {
                if scope_allows(rules, u) && !urls.contains(u) {
                    urls.push(u.clone());
                }
            }
            for h in inventory_hosts.iter() {
                if h.contains('/') {
                    continue; // CIDR targets get port_scan, not HTTP
                }
                if !scope_allows(rules, h) {
                    continue;
                }
                for scheme in ["https", "http"] {
                    let candidate = format!("{scheme}://{h}");
                    if !urls.contains(&candidate) {
                        urls.push(candidate);
                    }
                }
            }
            // Prefer the external httpx adapter when present; fall back to
            // the built-in prober (which enforces scope per request and
            // re-checks redirects). Record which path ran.
            let mut observations = 0usize;
            let mut notes = Vec::new();
            match run_external_adapter(
                pool,
                req,
                "httpx",
                json!({ "urls": urls.clone(), "timeout_secs": timeout_secs }),
                ctx_timeout,
                cancel,
            )
            .await
            {
                Ok(out) => {
                    for o in &out.observations {
                        persist_observation(pool, req, o).await?;
                        observations += 1;
                        if (o.asset_type == "web_application" || o.asset_type == "url")
                            && !inventory_urls.contains(&o.canonical_value)
                        {
                            inventory_urls.push(o.canonical_value.clone());
                        }
                    }
                    notes.push("probed with httpx".into());
                }
                Err(e) => {
                    notes.push(format!(
                        "httpx unavailable ({e}); falling back to built-in prober"
                    ));
                    let out = builtins::run_http_probe_cancel(
                        &json!({
                            "urls": urls,
                            "scope_rules": req.scope_snapshot,
                            "timeout_secs": timeout_secs,
                            "extra_secrets": extra,
                            "concurrency": profile_concurrency,
                        }),
                        Some(cancel),
                    )
                    .await;
                    for o in &out.observations {
                        persist_observation(pool, req, o).await?;
                        observations += 1;
                        if o.asset_type == "web_application"
                            && !inventory_urls.contains(&o.canonical_value)
                        {
                            inventory_urls.push(o.canonical_value.clone());
                        }
                    }
                    notes.extend(out.notes);
                }
            }
            Ok(StageOutcome {
                observations,
                findings: 0,
                new_findings: 0,
                finding_ids: Vec::new(),
                notes,
                failed: None,
            })
        }
        "web_checks" => {
            let urls: Vec<String> = inventory_urls
                .iter()
                .filter(|u| scope_allows(rules, u))
                .cloned()
                .collect();
            if urls.is_empty() {
                return Ok(StageOutcome {
                    observations: 0,
                    findings: 0,
                    new_findings: 0,
                    finding_ids: Vec::new(),
                    notes: vec!["no in-scope web URLs to check (run http_probe first)".into()],
                    failed: None,
                });
            }
            let out = builtins::run_web_checks(&json!({
                "urls": urls,
                "scope_rules": req.scope_snapshot,
                "timeout_secs": timeout_secs,
                "extra_secrets": extra,
                "auth_label": req.auth_label,
            }))
            .await;
            let mut observations = 0usize;
            let mut findings = 0usize;
            let mut new_findings = 0usize;
            let mut finding_ids: Vec<String> = Vec::new();
            for o in &out.observations {
                persist_observation(pool, req, o).await?;
                observations += 1;
            }
            for f in &out.findings {
                let (fid, created) = persist_finding(pool, req, "builtin:webchecks", f).await?;
                findings += 1;
                if created {
                    new_findings += 1;
                }
                finding_ids.push(fid);
            }
            Ok(StageOutcome {
                observations,
                findings,
                new_findings,
                finding_ids,
                notes: out.notes,
                failed: None,
            })
        }
        "tls_inspect" => {
            let mut targets = Vec::new();
            for h in inventory_hosts.iter() {
                if h.contains('/') {
                    continue;
                }
                if scope_allows(rules, h) {
                    targets.push(json!({ "host": h, "port": 443 }));
                }
            }
            // Also TLS-inspect web app URLs on 443 explicitly.
            for u in inventory_urls.iter() {
                if let Ok(parsed) = url::Url::parse(u) {
                    if parsed.scheme() == "https" {
                        if let Some(host) = parsed.host_str() {
                            let entry =
                                json!({ "host": host, "port": parsed.port().unwrap_or(443) });
                            if !targets.contains(&entry) {
                                targets.push(entry);
                            }
                        }
                    }
                }
            }
            let out = builtins::run_tls_cancel(
                &json!({
                    "targets": targets,
                    "scope_rules": req.scope_snapshot,
                    "concurrency": profile_concurrency,
                }),
                Some(cancel),
            )
            .await;
            let mut observations = 0usize;
            let mut findings = 0usize;
            let mut new_findings = 0usize;
            let mut finding_ids: Vec<String> = Vec::new();
            for o in &out.observations {
                persist_observation(pool, req, o).await?;
                observations += 1;
            }
            for f in &out.findings {
                let (fid, created) = persist_finding(pool, req, "builtin:tls", f).await?;
                findings += 1;
                if created {
                    new_findings += 1;
                }
                finding_ids.push(fid);
            }
            Ok(StageOutcome {
                observations,
                findings,
                new_findings,
                finding_ids,
                notes: out.notes,
                failed: None,
            })
        }
        "port_scan" => {
            // Targets: in-scope IPs + hostnames. Nmap resolves names itself;
            // we only pass scope-filtered inventory hosts.
            let mut targets: Vec<String> = Vec::new();
            for h in inventory_hosts.iter().chain(inventory_ips.iter()) {
                if scope_allows(rules, h) && !targets.contains(h) {
                    targets.push(h.clone());
                }
            }
            if targets.is_empty() {
                return Ok(StageOutcome {
                    observations: 0,
                    findings: 0,
                    new_findings: 0,
                    finding_ids: Vec::new(),
                    notes: vec!["no in-scope targets for port scan".into()],
                    failed: None,
                });
            }
            let ports = req
                .profile_config
                .get("ports")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let mut input = json!({ "targets": targets });
            if !ports.is_empty() {
                input["ports"] = Value::String(ports);
            }
            match run_external_adapter(pool, req, "nmap", input, ctx_timeout, cancel).await {
                Ok(out) => {
                    let mut observations = 0usize;
                    for o in &out.observations {
                        persist_observation(pool, req, o).await?;
                        observations += 1;
                    }
                    Ok(StageOutcome {
                        observations,
                        findings: 0,
                        new_findings: 0,
                        finding_ids: Vec::new(),
                        notes: out.notes,
                        failed: None,
                    })
                }
                Err(e) => Ok(StageOutcome {
                    observations: 0,
                    findings: 0,
                    new_findings: 0,
                    finding_ids: Vec::new(),
                    notes: Vec::new(),
                    failed: Some(format!("nmap stage unavailable: {e}")),
                }),
            }
        }
        "crawl" => {
            let seeds: Vec<String> = inventory_urls
                .iter()
                .filter(|u| scope_allows(rules, u))
                .cloned()
                .collect();
            if seeds.is_empty() {
                return Ok(StageOutcome {
                    observations: 0,
                    findings: 0,
                    new_findings: 0,
                    finding_ids: Vec::new(),
                    notes: vec!["no in-scope seed URLs to crawl".into()],
                    failed: None,
                });
            }
            // Prefer katana when present; else built-in bounded crawler.
            match run_external_adapter(
                pool,
                req,
                "katana",
                json!({ "urls": seeds.clone(), "depth": 2 }),
                ctx_timeout,
                cancel,
            )
            .await
            {
                Ok(out) => {
                    let mut observations = 0usize;
                    for o in &out.observations {
                        if scope_allows(rules, &o.canonical_value) {
                            persist_observation(pool, req, o).await?;
                            observations += 1;
                        }
                    }
                    Ok(StageOutcome {
                        observations,
                        findings: 0,
                        new_findings: 0,
                        finding_ids: Vec::new(),
                        notes: vec!["crawled with katana".into()],
                        failed: None,
                    })
                }
                Err(e) => {
                    let out = builtins::run_crawl(&json!({
                        "seeds": seeds,
                        "scope_rules": req.scope_snapshot,
                        "max_pages": cfg_u64(&req.profile_config, "crawl_max_pages", 50),
                        "max_depth": cfg_u64(&req.profile_config, "crawl_max_depth", 3),
                        "timeout_secs": timeout_secs,
                    }))
                    .await;
                    let mut observations = 0usize;
                    for o in &out.observations {
                        persist_observation(pool, req, o).await?;
                        observations += 1;
                        if !inventory_urls.contains(&o.canonical_value) {
                            inventory_urls.push(o.canonical_value.clone());
                        }
                    }
                    let mut notes = vec![format!(
                        "katana unavailable ({e}); used built-in bounded crawler"
                    )];
                    notes.extend(out.notes);
                    Ok(StageOutcome {
                        observations,
                        findings: 0,
                        new_findings: 0,
                        finding_ids: Vec::new(),
                        notes,
                        failed: None,
                    })
                }
            }
        }
        "template_checks" => {
            let urls: Vec<String> = inventory_urls
                .iter()
                .filter(|u| scope_allows(rules, u))
                .cloned()
                .collect();
            if urls.is_empty() {
                return Ok(StageOutcome {
                    observations: 0,
                    findings: 0,
                    new_findings: 0,
                    finding_ids: Vec::new(),
                    notes: vec!["no in-scope URLs for template checks".into()],
                    failed: None,
                });
            }
            match run_external_adapter(
                pool,
                req,
                "nuclei",
                json!({ "urls": urls }),
                ctx_timeout,
                cancel,
            )
            .await
            {
                Ok(out) => {
                    let mut findings = 0usize;
                    let mut new_findings = 0usize;
                    let mut finding_ids: Vec<String> = Vec::new();
                    for f in &out.findings {
                        let (fid, created) = persist_finding(pool, req, "nuclei", f).await?;
                        findings += 1;
                        if created {
                            new_findings += 1;
                        }
                        finding_ids.push(fid);
                    }
                    Ok(StageOutcome {
                        observations: 0,
                        findings,
                        new_findings,
                        finding_ids,
                        notes: out.notes,
                        failed: None,
                    })
                }
                Err(e) => Ok(StageOutcome {
                    observations: 0,
                    findings: 0,
                    new_findings: 0,
                    finding_ids: Vec::new(),
                    notes: Vec::new(),
                    failed: Some(format!("nuclei stage unavailable: {e}")),
                }),
            }
        }
        other => Err(AppError::Validation(format!("unknown scan stage: {other}"))),
    }
}

async fn persist_observation(
    pool: &SqlitePool,
    req: &ScanRequest,
    o: &crate::engines::NormalizedObservation,
) -> AppResult<()> {
    assets_svc::upsert_asset(
        pool,
        &req.project_id,
        Some(&req.scan_id),
        &UpsertInput {
            asset_type: o.asset_type.clone(),
            canonical_value: o.canonical_value.clone(),
            display_name: o.display_name.clone(),
            status: if o.status.is_empty() {
                "unknown".into()
            } else {
                o.status.clone()
            },
            source: o.source.clone(),
            metadata: o.metadata.clone(),
            relationship: o.relationship.clone(),
        },
    )
    .await?;
    // Live log line per observation (stage inferred from source engine).
    let stage_key = stage_for_source(&o.source);
    let tech_note = o
        .metadata
        .get("technology_names")
        .and_then(|v| v.as_array())
        .map(|a| {
            let names: Vec<String> = a
                .iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect();
            if names.is_empty() {
                String::new()
            } else {
                format!(" [{}]", names.join(", "))
            }
        })
        .unwrap_or_default();
    let message = format!(
        "{} {} → {}{}",
        o.source, o.asset_type, o.canonical_value, tech_note
    );
    append_log_and_emit(pool, req, stage_key, "info", &message).await;
    Ok(())
}

fn stage_for_source(source: &str) -> &'static str {
    match source {
        "builtin:dns" | "dnsx" => "dns_resolve",
        "builtin:http" | "httpx" => "http_probe",
        "builtin:webchecks" => "web_checks",
        "builtin:tls" | "testssl" => "tls_inspect",
        "nmap" | "naabu" => "port_scan",
        "katana" | "builtin:crawl" => "crawl",
        "nuclei" => "template_checks",
        "subfinder" | "amass" => "subdomain_passive",
        "whatweb" | "wafw00f" | "gobuster" => "web_checks",
        _ => "http_probe",
    }
}

async fn persist_finding(
    pool: &SqlitePool,
    req: &ScanRequest,
    source: &str,
    f: &NormalizedFinding,
) -> AppResult<(String, bool)> {
    let asset_id = resolve_finding_asset(pool, req, f).await;
    let result = findings_svc::ingest_finding(
        pool,
        &req.project_id,
        Some(&req.scan_id),
        source,
        f,
        asset_id.as_deref(),
    )
    .await?;
    let message = format!(
        "finding [{}] {} — {}",
        f.severity,
        f.title,
        f.location.clone().unwrap_or_else(|| "n/a".into())
    );
    append_log_and_emit(pool, req, stage_for_source(source), "warn", &message).await;
    Ok(result)
}

async fn resolve_finding_asset(
    pool: &SqlitePool,
    req: &ScanRequest,
    f: &NormalizedFinding,
) -> Option<String> {
    let asset_type = f.affected_asset_type.as_deref()?;
    let asset_value = f.affected_asset_value.as_deref()?;
    let canonical = assets_svc::canonicalize(asset_type, asset_value).ok()?;
    assets_svc::find_asset_id(pool, &req.project_id, asset_type, &canonical)
        .await
        .ok()
        .flatten()
}

/// Persist a finding, creating its affected-asset stub when missing so the
/// "every finding links to an asset" criterion always holds.
pub async fn persist_finding_with_asset(
    pool: &SqlitePool,
    req: &ScanRequest,
    source: &str,
    f: &NormalizedFinding,
) -> AppResult<String> {
    // Empty scan_id means "no scan row" (direct ingest in tests/tools):
    // observations store NULL rather than a dangling FK reference.
    let scan_id_opt = if req.scan_id.is_empty() {
        None
    } else {
        Some(req.scan_id.as_str())
    };
    let mut asset_id = resolve_finding_asset(pool, req, f).await;
    if asset_id.is_none() {
        if let (Some(at), Some(av)) = (&f.affected_asset_type, &f.affected_asset_value) {
            if let Ok(id) = assets_svc::upsert_asset(
                pool,
                &req.project_id,
                scan_id_opt,
                &UpsertInput {
                    asset_type: at.clone(),
                    canonical_value: av.clone(),
                    display_name: None,
                    status: "unknown".into(),
                    source: source.to_string(),
                    metadata: json!({ "stub_for_finding": true }),
                    relationship: None,
                },
            )
            .await
            {
                asset_id = Some(id);
            }
        }
    }
    let (fid, _created) = findings_svc::ingest_finding(
        pool,
        &req.project_id,
        scan_id_opt,
        source,
        f,
        asset_id.as_deref(),
    )
    .await?;
    Ok(fid)
}

/// Run an external adapter with detection + execution recording.
/// Returns Err when the tool is missing/disabled so callers can fall back.
async fn run_external_adapter(
    pool: &SqlitePool,
    req: &ScanRequest,
    adapter_id: &str,
    input: Value,
    timeout: Duration,
    cancel: &watch::Receiver<bool>,
) -> AppResult<crate::engines::EngineRunOutput> {
    let engine = crate::engines::adapters::engine_for(adapter_id)?;
    let managed = tools_svc::managed_tools_dir().ok();
    let detection = engine.detect(managed.as_deref()).await;
    if detection.status != crate::engines::ToolStatus::Installed {
        // Persist the missing state for the Tool Manager.
        let _ = tools_svc::record_execution(
            pool,
            Some(&req.scan_id),
            &req.correlation_id,
            &crate::engines::ExecutionRecord {
                adapter_id: adapter_id.to_string(),
                argv: vec![adapter_id.to_string()],
                exit_code: None,
                duration_ms: 0,
                stdout_summary: String::new(),
                stderr_summary: "tool not detected".into(),
                timed_out: false,
                cancelled: false,
            },
        )
        .await;
        return Err(crate::engines::missing_tool_error(adapter_id, adapter_id));
    }
    let ctx = crate::engines::RunContext {
        scan_id: Some(req.scan_id.clone()),
        correlation_id: req.correlation_id.clone(),
        timeout,
        extra_secrets: req.extra_secrets.clone(),
    };
    let mut out = engine.run(&detection, &input, &ctx, cancel).await?;
    if let Some(record) = out.record.take() {
        let _ = tools_svc::record_execution(pool, Some(&req.scan_id), &req.correlation_id, &record)
            .await;
        out.record = Some(record);
    }
    Ok(out)
}

/// Start a scan: validates project + scope, pins snapshots, spawns the run.
/// `confirmed` must be true — the UI shows the effective scope first and
/// the user explicitly confirms (PRD §6.2/§8). Active stages refuse to run
/// with zero allow rules (fail closed).
#[allow(clippy::too_many_arguments)] // scan launch envelope (pool, registry, snapshots, auth/retest options)
pub async fn start_scan(
    pool: SqlitePool,
    registry: Arc<ScanRegistry>,
    profile_id: &str,
    project_id: &str,
    profile_key: &str,
    stages_override: Option<Vec<String>>,
    confirmed: bool,
    extra_secrets: Vec<String>,
    auth_label: Option<String>,
    is_retest: bool,
    retest_source_prefix: Option<String>,
    progress: Option<ProgressSink>,
) -> AppResult<Value> {
    if !confirmed {
        return Err(AppError::Validation(
            "scan confirmation required: review the effective scope and confirm authorization before running".into(),
        ));
    }
    let project = get_project(&pool, profile_id, project_id).await?;
    if project.status.as_str() == "archived" {
        return Err(AppError::Validation(
            "cannot scan an archived project; restore it first".into(),
        ));
    }
    scans_svc::ensure_builtin_profiles(&pool).await?;
    let (scan_profile_id, config) = scans_svc::resolve_profile(&pool, profile_key).await?;

    // Pin current scope revision + snapshot.
    let rules = crate::services::fetch_rules(&pool, project_id).await?;
    if rules
        .iter()
        .all(|r| r.effect != crate::scope::RuleEffect::Allow)
    {
        return Err(AppError::Scope(
            "project has no allow rules; active scanning is disabled (fail closed). Add an allow rule for targets you are authorized to assess."
                .into(),
        ));
    }
    let (revision, snapshot): (Option<i64>, Value) = {
        let revs = crate::services::list_scope_revisions(&pool, profile_id, project_id).await?;
        match revs.first() {
            Some(r) => (
                Some(r.revision),
                serde_json::to_value(&r.rules).unwrap_or_else(|_| json!([])),
            ),
            None => (
                None,
                serde_json::to_value(&rules).unwrap_or_else(|_| json!([])),
            ),
        }
    };

    let stages = stages_override
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            config
                .get("stages")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default()
        });
    scans_svc::validate_stages(&stages)?;

    let scan = scans_svc::create_scan(
        &pool,
        profile_id,
        project_id,
        &scan_profile_id,
        &config,
        revision,
        &snapshot,
        &stages,
    )
    .await?;

    // Sanitize secrets: only non-empty, length-guarded literals.
    let secrets = crate::redact::secret_set(&extra_secrets);

    let req = ScanRequest {
        scan_id: scan.id.clone(),
        correlation_id: scan.correlation_id.clone(),
        project_id: project_id.to_string(),
        profile_id: profile_id.to_string(),
        profile_config: config,
        scope_revision: revision,
        scope_snapshot: snapshot,
        scope_rules: rules,
        stages,
        extra_secrets: secrets,
        auth_label,
        is_retest,
        retest_source_prefix,
        progress,
    };

    let pool_clone = pool.clone();
    let registry_clone = registry.clone();
    let scan_id_for_spawn = scan.id.clone();
    tokio::spawn(async move {
        if let Err(e) = run_scan(pool_clone, registry_clone, req).await {
            tracing::error!(scan_id = %scan_id_for_spawn, error = %e, "scan run failed");
        }
    });

    Ok(json!({
        "scanId": scan.id,
        "correlationId": scan.correlation_id,
        "status": scan.status,
    }))
}

/// Request cancellation for a running scan.
pub async fn cancel_scan(
    pool: &SqlitePool,
    registry: &ScanRegistry,
    profile_id: &str,
    scan_id: &str,
) -> AppResult<Value> {
    let scan = scans_svc::get_scan(pool, profile_id, scan_id).await?;
    let was_running = registry.cancel(scan_id).await;
    if was_running {
        scans_svc::set_scan_status(pool, scan_id, "cancelling", None, None).await?;
    }
    let _ = audit(
        pool,
        Some(profile_id),
        "scan.cancel_requested",
        Some("scan"),
        Some(scan_id),
        json!({ "was_running": was_running, "previous_status": scan.status }),
    )
    .await;
    Ok(json!({ "scanId": scan_id, "wasRunning": was_running }))
}

/// Global stop: cancel every running scan known to the registry.
pub async fn cancel_all_scans(registry: &ScanRegistry) -> usize {
    let guard = registry.inner.lock().await;
    let mut n = 0usize;
    for (id, tx) in guard.iter() {
        let _ = tx.send(true);
        n += 1;
        let _ = id;
    }
    n
}

pub fn new_correlation_id() -> String {
    Uuid::new_v4().to_string()
}
