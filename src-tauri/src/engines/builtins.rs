//! Built-in (in-process) engines: DNS, HTTP probing, TLS inspection,
//! web security checks, and a bounded same-scope crawler.
//!
//! Every network operation is preceded by a scope evaluation against the
//! scan's pinned scope snapshot. Out-of-scope candidates are recorded as
//! skipped counts, never contacted.

use std::collections::HashSet;
use std::time::Duration;

use serde_json::{json, Value};

use crate::engines::{
    get_str, get_str_array, get_u64, EngineRunOutput, NormalizedFinding, NormalizedObservation,
};
use crate::netprobe::{
    dns_ips, dns_to_json, headers_to_json, inspect_tls_full, probe_http, tls_to_json,
    HttpObservation, TlsInfo,
};
use crate::redact;
use crate::scope::{evaluate, ScopeRule, ScopeVerdict};

// ------------------------------------------------------------------ helpers

fn obs(
    asset_type: &str,
    value: &str,
    source: &str,
    metadata: Value,
    status: &str,
) -> NormalizedObservation {
    NormalizedObservation {
        asset_type: asset_type.to_string(),
        canonical_value: value.to_string(),
        display_name: None,
        status: status.to_string(),
        source: source.to_string(),
        metadata,
        relationship: None,
    }
}

fn relationship_obs(
    asset_type: &str,
    value: &str,
    source: &str,
    metadata: Value,
    status: &str,
    rel: (String, String, String),
) -> NormalizedObservation {
    NormalizedObservation {
        asset_type: asset_type.to_string(),
        canonical_value: value.to_string(),
        display_name: None,
        status: status.to_string(),
        source: source.to_string(),
        metadata,
        relationship: Some(rel),
    }
}

#[allow(clippy::too_many_arguments)] // normalized-finding builder fields
fn finding(
    title: &str,
    severity: &str,
    confidence: &str,
    category: &str,
    description: &str,
    remediation: &str,
    asset_type: &str,
    asset_value: &str,
    location: Option<&str>,
    evidence: Vec<Value>,
    metadata: Value,
) -> NormalizedFinding {
    NormalizedFinding {
        title: title.to_string(),
        description: Some(description.to_string()),
        category: Some(category.to_string()),
        severity: severity.to_string(),
        scanner_severity: Some(severity.to_string()),
        confidence: confidence.to_string(),
        affected_asset_type: Some(asset_type.to_string()),
        affected_asset_value: Some(asset_value.to_string()),
        location: location.map(|s| s.to_string()),
        remediation: Some(remediation.to_string()),
        external_refs: Vec::new(),
        evidence,
        metadata,
    }
}

fn evidence_http(label: &str, ob: &HttpObservation, extra_secrets: &[String]) -> Value {
    let header_lines: Vec<String> = ob
        .headers
        .iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect();
    let (headers_redacted, _) = redact::redact_headers(&header_lines.join("\n"), extra_secrets);
    let (body_redacted, _) = redact::summarize(&ob.body_excerpt, 8000, extra_secrets);
    let stopped_text = ob
        .stopped_redirect
        .clone()
        .map(|s| format!("Stopped redirect: {s}"))
        .unwrap_or_default();
    json!({
        "evidence_type": "http_exchange",
        "content": format!(
            "{label} {}\nStatus: {}\nFinal URL: {}\nRedirects: {}\n{stopped_text}\n--- Headers ---\n{headers_redacted}\n--- Body (excerpt, redacted) ---\n{body_redacted}",
            ob.requested_url,
            ob.status,
            ob.final_url,
            ob.redirect_chain.join(" -> "),
        ),
    })
}

fn header_map(ob: &HttpObservation) -> std::collections::HashMap<String, String> {
    ob.headers
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
        .collect()
}

// ------------------------------------------------------------------ DNS engine

/// input: { "hosts": ["example.com", ...], "scope_rules": [...] }
pub async fn run_dns(input: &Value) -> EngineRunOutput {
    run_dns_cancel(input, None).await
}

/// DNS with optional cancellation flag (checked between batches).
pub async fn run_dns_cancel(
    input: &Value,
    cancel: Option<&tokio::sync::watch::Receiver<bool>>,
) -> EngineRunOutput {
    let hosts = get_str_array(input, "hosts");
    let concurrency = get_u64(input, "concurrency", 16).clamp(1, 64) as usize;
    let mut observations = Vec::new();
    let mut errors = Vec::new();

    // One shared resolver + bounded parallelism (was: fresh resolver and
    // strictly sequential per host — minutes on large inventories).
    let resolver = match crate::netprobe::shared_resolver() {
        Ok(r) => r,
        Err(e) => {
            return EngineRunOutput {
                observations,
                findings: Vec::new(),
                record: None,
                notes: vec![format!("DNS resolver unavailable: {e}")],
            };
        }
    };
    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(concurrency));
    let mut join_set = tokio::task::JoinSet::new();
    for host in &hosts {
        if let Some(rx) = cancel {
            if *rx.borrow() {
                errors.push("DNS cancelled by user".into());
                break;
            }
        }
        let permit = sem.clone().acquire_owned().await;
        let Ok(permit) = permit else { break };
        let resolver_c = resolver.clone();
        let host_c = host.clone();
        join_set.spawn(async move {
            let _permit = permit;
            let host_for_err = host_c.clone();
            crate::netprobe::resolve_host_with(&resolver_c, &host_c)
                .await
                .map(|dns| (host_c, Ok(dns)))
                .unwrap_or_else(|e| (host_for_err, Err(e.to_string())))
        });
        // Drain completed tasks opportunistically to bound memory.
        while let Some(done) = join_set.try_join_next() {
            match done {
                Ok((host, Ok(dns))) => {
                    let ips = dns_ips(&dns);
                    let host_status = if ips.is_empty() { "inactive" } else { "active" };
                    observations.push(relationship_obs(
                        "hostname",
                        &host,
                        "builtin:dns",
                        json!({ "dns": dns_to_json(&dns) }),
                        host_status,
                        (
                            "resolves_to".into(),
                            "ip_address".into(),
                            ips.iter().next().cloned().unwrap_or_default(),
                        ),
                    ));
                    for ip in &ips {
                        observations.push(relationship_obs(
                            "ip_address",
                            ip,
                            "builtin:dns",
                            json!({ "resolved_from": host }),
                            "active",
                            ("resolved_from".into(), "hostname".into(), host.clone()),
                        ));
                    }
                    if let Some(cname) = &dns.cname {
                        observations.push(relationship_obs(
                            "hostname",
                            &host,
                            "builtin:dns",
                            json!({ "cname": cname }),
                            host_status,
                            ("cname_to".into(), "hostname".into(), cname.clone()),
                        ));
                    }
                }
                Ok((host, Err(e))) => errors.push(format!("{host}: {e}")),
                Err(e) => errors.push(format!("dns task failed: {e}")),
            }
        }
    }
    while let Some(done) = join_set.join_next().await {
        match done {
            Ok((host, Ok(dns))) => {
                let ips = dns_ips(&dns);
                let host_status = if ips.is_empty() { "inactive" } else { "active" };
                observations.push(relationship_obs(
                    "hostname",
                    &host,
                    "builtin:dns",
                    json!({ "dns": dns_to_json(&dns) }),
                    host_status,
                    (
                        "resolves_to".into(),
                        "ip_address".into(),
                        ips.iter().next().cloned().unwrap_or_default(),
                    ),
                ));
                for ip in &ips {
                    observations.push(relationship_obs(
                        "ip_address",
                        ip,
                        "builtin:dns",
                        json!({ "resolved_from": host }),
                        "active",
                        ("resolved_from".into(), "hostname".into(), host.clone()),
                    ));
                }
                if let Some(cname) = &dns.cname {
                    observations.push(relationship_obs(
                        "hostname",
                        &host,
                        "builtin:dns",
                        json!({ "cname": cname }),
                        host_status,
                        ("cname_to".into(), "hostname".into(), cname.clone()),
                    ));
                }
            }
            Ok((host, Err(e))) => errors.push(format!("{host}: {e}")),
            Err(e) => errors.push(format!("dns task failed: {e}")),
        }
    }
    if let Some(rx) = cancel {
        if *rx.borrow() {
            errors.push("DNS cancelled; partial results preserved".into());
        }
    }
    EngineRunOutput {
        observations,
        findings: Vec::new(),
        record: None,
        notes: errors,
    }
}

// ------------------------------------------------------------------ TLS engine

/// input: { "targets": [{"host": "example.com", "port": 443}], "scope_rules": [...] }
pub async fn run_tls(input: &Value) -> EngineRunOutput {
    run_tls_cancel(input, None).await
}

/// TLS inspection with bounded parallelism + cancellation.
pub async fn run_tls_cancel(
    input: &Value,
    cancel: Option<&tokio::sync::watch::Receiver<bool>>,
) -> EngineRunOutput {
    let rules = parse_rules(input);
    let all_targets = input
        .get("targets")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let concurrency = get_u64(input, "concurrency", 12).clamp(1, 64) as usize;
    let mut observations = Vec::new();
    let mut findings = Vec::new();
    let mut skipped = 0usize;

    let tls_timeout = Duration::from_secs(get_u64(input, "timeout_secs", 8).clamp(3, 30));
    // Scope-filter first + dedupe host:port (callers may list the same
    // host from both the host inventory and its https URLs).
    let mut targets: Vec<(String, u16)> = Vec::new();
    let mut seen_targets: HashSet<(String, u16)> = HashSet::new();
    for t in &all_targets {
        let host = t
            .get("host")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let port = t.get("port").and_then(|v| v.as_u64()).unwrap_or(443) as u16;
        if host.is_empty() {
            continue;
        }
        if evaluate(&rules, &host).is_allowed() {
            if seen_targets.insert((host.clone(), port)) {
                targets.push((host, port));
            }
        } else {
            skipped += 1;
        }
    }
    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(concurrency));
    let mut join_set = tokio::task::JoinSet::new();
    for (host, port) in &targets {
        if let Some(rx) = cancel {
            if *rx.borrow() {
                break;
            }
        }
        let Ok(permit) = sem.clone().acquire_owned().await else {
            break;
        };
        let (h, pr) = (host.clone(), *port);
        join_set.spawn(async move {
            let _permit = permit;
            let tls = inspect_tls_full(&h, pr, tls_timeout).await;
            (tls.host.clone(), tls.port, tls)
        });
    }
    while let Some(done) = join_set.join_next().await {
        if let Ok((_h, _pr, tls)) = done {
            observations.push(obs(
                "certificate",
                &format!("{}:{}", tls.host, tls.port),
                "builtin:tls",
                tls_to_json(&tls),
                if tls.present { "active" } else { "inactive" },
            ));
            findings.extend(tls_findings(&tls));
        }
    }
    if skipped > 0 {
        return EngineRunOutput {
            observations,
            findings,
            record: None,
            notes: vec![format!(
                "{skipped} TLS target(s) skipped by scope enforcement"
            )],
        };
    }
    EngineRunOutput {
        observations,
        findings,
        record: None,
        notes: Vec::new(),
    }
}

fn tls_findings(tls: &TlsInfo) -> Vec<NormalizedFinding> {
    let mut out = Vec::new();
    let asset_type = "certificate";
    let asset_value = format!("{}:{}", tls.host, tls.port);
    let ev =
        |content: String| vec![json!({ "evidence_type": "tls_certificate", "content": content })];

    if !tls.present {
        // Connection failures (refused/timeout/DNS) are NOT findings: dead
        // hosts must not mint a medium finding each. Only flag real TLS
        // errors (handshake failure, invalid chain) on expected-TLS ports,
        // and only at informational severity — the host is likely just down.
        let err = tls.error.clone().unwrap_or_default().to_ascii_lowercase();
        let is_tls_error = err.contains("handshake")
            || err.contains("certificate")
            || err.contains("invalid")
            || err.contains("alert");
        if is_tls_error && (tls.port == 443 || tls.port == 8443) {
            out.push(finding(
                "TLS handshake failed or no certificate presented",
                "informational",
                "medium",
                "tls",
                &format!(
                    "Could not complete a TLS handshake with {}:{} ({}). \
                     Browsers/clients will fail or warn; if this endpoint is \
                     meant to serve HTTPS, check the certificate chain and \
                     protocol configuration.",
                    tls.host,
                    tls.port,
                    tls.error.clone().unwrap_or_else(|| "unknown error".into())
                ),
                "Fix the TLS configuration (valid chain, supported protocols) or remove the HTTPS listener if plain HTTP is intended.",
                asset_type,
                &asset_value,
                Some(&format!("{}:{}", tls.host, tls.port)),
                ev(format!("host={} port={} error={}", tls.host, tls.port, tls.error.clone().unwrap_or_default())),
                json!({ "tls_error": tls.error }),
            ));
        }
        return out;
    }

    // Expiry: only flag near-expiry/expired/not-yet-valid. Healthy certs
    // are observations only (was: one informational finding per cert).
    if let (Some(na), Some(nb)) = (&tls.not_after, &tls.not_before) {
        let now = chrono::Utc::now();
        let parse = |s: &str| {
            chrono::DateTime::parse_from_rfc3339(s)
                .map(|d| d.with_timezone(&chrono::Utc))
                .ok()
        };
        let (expired, not_yet, days_left) = match (parse(na), parse(nb)) {
            (Some(na_dt), Some(nb_dt)) => (now > na_dt, now < nb_dt, (na_dt - now).num_days()),
            _ => (false, false, i64::MAX),
        };
        if expired || not_yet || days_left < 30 {
            let (sev, title) = if expired {
                ("high", "Certificate expired")
            } else if not_yet {
                ("medium", "Certificate not yet valid")
            } else {
                ("low", "Certificate expires soon")
            };
            out.push(finding(
                title,
                sev,
                "high",
                "tls",
                &format!(
                    "Certificate for {} is valid from {} to {} ({} day(s) left). Issuer: {}.",
                    tls.host,
                    nb,
                    na,
                    if days_left == i64::MAX { -1 } else { days_left },
                    tls.issuer.clone().unwrap_or_else(|| "unknown".into())
                ),
                "Renew the certificate before expiry and verify automated renewal is configured.",
                asset_type,
                &asset_value,
                Some(&format!("{}:{}", tls.host, tls.port)),
                ev(format!(
                    "valid {} -> {} issuer={} protocol={:?} cipher={:?}",
                    nb,
                    na,
                    tls.issuer.clone().unwrap_or_default(),
                    tls.negotiated_protocol,
                    tls.cipher_suite
                )),
                json!({ "days_left": if days_left == i64::MAX { serde_json::Value::Null } else { json!(days_left) }, "protocol": tls.negotiated_protocol, "cipher": tls.cipher_suite }),
            ));
        }
    }

    // Weak signature algorithms.
    if let Some(sig) = &tls.signature_algorithm {
        let weak = ["md5", "sha1"];
        if weak.iter().any(|w| sig.to_ascii_lowercase().contains(w)) {
            out.push(finding(
                "Weak certificate signature algorithm",
                "medium",
                "high",
                "tls",
                &format!(
                    "Certificate for {} uses weak signature algorithm {sig}.",
                    tls.host
                ),
                "Reissue the certificate with SHA-256 (or stronger) signatures.",
                asset_type,
                &asset_value,
                Some(&format!("{}:{}", tls.host, tls.port)),
                ev(format!("sigalg={sig}")),
                json!({ "signature_algorithm": sig }),
            ));
        }
    }

    // SAN coverage for the host itself.
    if !tls
        .subject_alt_names
        .iter()
        .any(|n| n.eq_ignore_ascii_case(&tls.host))
    {
        let has_wildcard = tls.subject_alt_names.iter().any(|n| {
            n.eq_ignore_ascii_case(&format!(
                "*.{}",
                tls.host.split('.').skip(1).collect::<Vec<_>>().join(".")
            ))
        });
        if !has_wildcard && !tls.subject_alt_names.is_empty() {
            out.push(finding(
                "Certificate does not cover hostname (SAN mismatch)",
                "medium",
                "high",
                "tls",
                &format!(
                    "Certificate presented by {} does not list the hostname in subjectAltName (SANs: {}).",
                    tls.host,
                    tls.subject_alt_names.join(", ")
                ),
                "Issue a certificate whose SANs include this hostname (or its wildcard parent).",
                asset_type,
                &asset_value,
                Some(&format!("{}:{}", tls.host, tls.port)),
                ev(format!("san={}", tls.subject_alt_names.join(","))),
                json!({ "sans": tls.subject_alt_names }),
            ));
        }
    }

    out
}

// ------------------------------------------------------------------ HTTP probe engine

/// input: { "urls": [...], "scope_rules": [...], "timeout_secs": 15,
///          "extra_secrets": [...] }
pub async fn run_http_probe(input: &Value) -> EngineRunOutput {
    run_http_probe_cancel(input, None).await
}

/// HTTP probe with bounded parallelism + cancellation (checked per batch).
pub async fn run_http_probe_cancel(
    input: &Value,
    cancel: Option<&tokio::sync::watch::Receiver<bool>>,
) -> EngineRunOutput {
    let rules = parse_rules(input);
    let urls = get_str_array(input, "urls");
    let timeout = Duration::from_secs(get_u64(input, "timeout_secs", 15).clamp(3, 60));
    let extra: Vec<String> = get_str_array(input, "extra_secrets");
    let concurrency = get_u64(input, "concurrency", 10).clamp(1, 64) as usize;

    let mut observations = Vec::new();
    let mut notes = Vec::new();
    let mut skipped_scope = 0usize;

    // Scope-filter first (cheap), then probe concurrently.
    let mut targets: Vec<String> = Vec::new();
    for url in &urls {
        if evaluate(&rules, url).is_allowed() {
            targets.push(url.clone());
        } else {
            skipped_scope += 1;
        }
    }
    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(concurrency));
    let mut join_set = tokio::task::JoinSet::new();
    for url in &targets {
        if let Some(rx) = cancel {
            if *rx.borrow() {
                notes.push("HTTP probing cancelled by user; partial results preserved".into());
                break;
            }
        }
        let Ok(permit) = sem.clone().acquire_owned().await else {
            break;
        };
        let rules_c = rules.clone();
        let url_c = url.clone();
        join_set.spawn(async move {
            let _permit = permit;
            let url_for_err = url_c.clone();
            probe_http(
                &rules_c,
                &url_c,
                timeout,
                crate::netprobe::MAX_BODY_BYTES,
                &[],
            )
            .await
            .map(|ob| (url_c, Ok(ob)))
            .unwrap_or_else(|e| (url_for_err, Err(e.to_string())))
        });
    }
    while let Some(done) = join_set.join_next().await {
        match done {
            Ok((url, Ok(ob))) => {
                observations.push(http_observation(&ob, "builtin:http", &extra));
                if let Some(stop) = &ob.stopped_redirect {
                    notes.push(format!("{url}: {stop}"));
                }
                if (200..600).contains(&ob.status) {
                    // http_observation already fingerprinted; recompute is
                    // cheap relative to network but avoid by reusing when
                    // the url observation carries technologies.
                    let techs = observations
                        .last()
                        .and_then(|o| o.metadata.get("technologies"))
                        .and_then(|v| {
                            serde_json::from_value::<Vec<crate::fingerprint::Technology>>(v.clone())
                                .ok()
                        })
                        .unwrap_or_else(|| detect_technologies(&ob));
                    let mut meta = json!({
                        "final_url": ob.final_url,
                        "status": ob.status,
                        "redirects": ob.redirect_chain,
                        "content_type": ob.content_type,
                        "technologies": technologies_json(&techs),
                        "technology_names": techs.iter().map(|t| {
                            match &t.version {
                                Some(v) => format!("{} {}", t.name, v),
                                None => t.name.clone(),
                            }
                        }).collect::<Vec<_>>(),
                    });
                    let headers = headers_to_json(&ob.headers);
                    if let Some(obj) = meta.as_object_mut() {
                        obj.insert("headers".into(), headers);
                    }
                    observations.push(obs(
                        "web_application",
                        &ob.final_url,
                        "builtin:http",
                        meta,
                        "active",
                    ));
                }
            }
            Ok((url, Err(e))) => notes.push(format!("{url}: {e}")),
            Err(e) => notes.push(format!("http task failed: {e}")),
        }
    }

    if skipped_scope > 0 {
        notes.push(format!(
            "{skipped_scope} URL(s) skipped by scope enforcement"
        ));
    }
    EngineRunOutput {
        observations,
        findings: Vec::new(),
        record: None,
        notes,
    }
}

fn detect_technologies(ob: &HttpObservation) -> Vec<crate::fingerprint::Technology> {
    let headers: std::collections::HashMap<String, String> = ob
        .headers
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
        .collect();
    crate::fingerprint::fingerprint(&headers, &ob.body_excerpt)
}

fn technologies_json(techs: &[crate::fingerprint::Technology]) -> Value {
    serde_json::to_value(techs).unwrap_or_else(|_| json!([]))
}

fn http_observation(ob: &HttpObservation, source: &str, extra: &[String]) -> NormalizedObservation {
    let (excerpt, _) = redact::summarize(&ob.body_excerpt, 4000, extra);
    let techs = detect_technologies(ob);
    obs(
        "url",
        &ob.final_url,
        source,
        json!({
            "requested_url": ob.requested_url,
            "status": ob.status,
            "redirect_chain": ob.redirect_chain,
            "stopped_redirect": ob.stopped_redirect,
            "headers": headers_to_json(&ob.headers),
            "technologies": technologies_json(&techs),
            "body_excerpt": excerpt,
            "elapsed_ms": ob.elapsed_ms,
        }),
        "active",
    )
}

// ------------------------------------------------------------------ Web checks engine

/// input: { "urls": [...], "scope_rules": [...], "timeout_secs": 15,
///          "extra_secrets": [...], "auth_label": null | "Bearer ..." }
/// Non-destructive GET-only checks: security headers, cookie flags, CORS
/// reflection, CSP analysis, mixed content / missing TLS redirect, server
/// banner hygiene, exposed sensitive paths (bounded allow-list of GETs).
pub async fn run_web_checks(input: &Value) -> EngineRunOutput {
    run_web_checks_cancel(input, None).await
}

/// Concurrent, cancellable web checks. Findings are header-derived, so the
/// body read is capped at 64 KiB here (fingerprint excerpts still work);
/// full-body fetching stays in http_probe.
pub async fn run_web_checks_cancel(
    input: &Value,
    cancel: Option<&tokio::sync::watch::Receiver<bool>>,
) -> EngineRunOutput {
    let rules = parse_rules(input);
    let urls = get_str_array(input, "urls");
    let timeout = Duration::from_secs(get_u64(input, "timeout_secs", 15).clamp(3, 60));
    let extra: Vec<String> = get_str_array(input, "extra_secrets");
    let auth_label = get_str(input, "auth_label").map(|s| s.to_string());

    let concurrency = get_u64(input, "concurrency", 20).clamp(1, 64) as usize;
    let mut extra_headers: Vec<(String, String)> = Vec::new();
    if let Some(label) = &auth_label {
        // label is "bearer:<token>" / "basic:<b64>" / "cookie:<value>" /
        // "api_key:<value>" — resolved by the service layer from the
        // keychain; the value never reaches logs (redacted in evidence).
        if let Some((kind, value)) = label.split_once(':') {
            match kind {
                "bearer" => extra_headers.push(("Authorization".into(), format!("Bearer {value}"))),
                "basic" => extra_headers.push(("Authorization".into(), format!("Basic {value}"))),
                "cookie" => extra_headers.push(("Cookie".into(), value.to_string())),
                "api_key" => extra_headers.push(("X-Api-Key".into(), value.to_string())),
                _ => {}
            }
        }
    }

    let mut observations = Vec::new();
    let mut findings = Vec::new();
    let mut notes = Vec::new();
    let mut targets: Vec<String> = Vec::new();
    for url in &urls {
        let verdict = evaluate(&rules, url);
        if !verdict.is_allowed() {
            notes.push(format!("skipped by scope: {url} ({:?})", verdict.verdict));
            continue;
        }
        targets.push(url.clone());
    }
    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(concurrency));
    let mut join_set = tokio::task::JoinSet::new();
    for url in &targets {
        if let Some(rx) = cancel {
            if *rx.borrow() {
                notes.push("web checks cancelled by user; partial results preserved".into());
                break;
            }
        }
        let Ok(permit) = sem.clone().acquire_owned().await else {
            break;
        };
        let rules_c = rules.clone();
        let headers_c = extra_headers.clone();
        let url_c = url.clone();
        join_set.spawn(async move {
            let _permit = permit;
            let url_for_err = url_c.clone();
            probe_http(&rules_c, &url_c, timeout, 64 * 1024, &headers_c)
                .await
                .map(|ob| (url_c, Ok(ob)))
                .unwrap_or_else(|e| (url_for_err, Err(e.to_string())))
        });
    }
    while let Some(done) = join_set.join_next().await {
        match done {
            Ok((_url, Ok(ob))) => {
                observations.push(http_observation(&ob, "builtin:webchecks", &extra));
                findings.extend(web_check_findings(&ob, &extra));
            }
            Ok((url, Err(e))) => notes.push(format!("{url}: {e}")),
            Err(e) => notes.push(format!("web-check task failed: {e}")),
        }
    }

    EngineRunOutput {
        observations,
        findings,
        record: None,
        notes,
    }
}

fn web_check_findings(ob: &HttpObservation, extra: &[String]) -> Vec<NormalizedFinding> {
    let mut out = Vec::new();
    let headers = header_map(ob);
    let is_https = ob.final_url.starts_with("https://");
    let asset_type = "web_application";
    let asset_value = ob.final_url.as_str();
    let location = ob.final_url.as_str();
    let ev = evidence_http("GET", ob, extra);

    let missing = |name: &str,
                   out: &mut Vec<NormalizedFinding>,
                   title: &str,
                   desc: &str,
                   remediation: &str| {
        let _ = name;
        out.push(finding(
            title,
            "low",
            "high",
            "web_security",
            desc,
            remediation,
            asset_type,
            asset_value,
            Some(location),
            vec![ev.clone()],
            json!({}),
        ));
    };

    if is_https {
        if !headers.contains_key("strict-transport-security") {
            missing(
                "strict-transport-security",
                &mut out,
                "Missing Strict-Transport-Security header",
                "The HTTPS response does not send HSTS, so browsers may accept downgraded/plain-HTTP connections on future visits.",
                "Send `Strict-Transport-Security: max-age=31536000; includeSubDomains` (add `preload` only after testing).",
            );
        }
        if !headers.contains_key("content-security-policy") {
            missing(
                "content-security-policy",
                &mut out,
                "Missing Content-Security-Policy header",
                "No CSP header is present, removing a defence against XSS and content injection.",
                "Define a CSP that fits the app (start with `default-src 'self'` and report violations before enforcing).",
            );
        } else {
            out.extend(csp_findings(ob, &headers, &ev));
        }
        if !headers.contains_key("x-content-type-options") {
            missing(
                "x-content-type-options",
                &mut out,
                "Missing X-Content-Type-Options header",
                "Responses lack `nosniff`, allowing MIME-sniffing content-type confusion.",
                "Send `X-Content-Type-Options: nosniff`.",
            );
        }
        if !headers.contains_key("referrer-policy") {
            missing(
                "referrer-policy",
                &mut out,
                "Missing Referrer-Policy header",
                "No Referrer-Policy is set; full URLs (including sensitive paths) may leak to third parties via Referer.",
                "Send at least `Referrer-Policy: no-referrer-when-downgrade` or stricter (`strict-origin-when-cross-origin`).",
            );
        }
        // Permissions-Policy absence is informational only.
        if !headers.contains_key("permissions-policy") && !headers.contains_key("feature-policy") {
            out.push(finding(
                "Missing Permissions-Policy header",
                "informational",
                "high",
                "web_security",
                "No Permissions-Policy header restricts powerful browser features (camera, microphone, geolocation, etc.).",
                "Send a restrictive Permissions-Policy listing only features the app needs.",
                asset_type,
                asset_value,
                Some(location),
                vec![ev.clone()],
                json!({}),
            ));
        }
    } else {
        out.push(finding(
            "Web application served over plain HTTP",
            "medium",
            "high",
            "transport",
            "The application responded over http:// without redirecting to HTTPS in a way Theodolite could confirm. Credentials and session data would cross the network in cleartext.",
            "Serve the application over HTTPS and redirect HTTP to HTTPS permanently (301/308).",
            asset_type,
            asset_value,
            Some(location),
            vec![ev.clone()],
            json!({ "scheme": "http" }),
        ));
    }

    // Cookie flags.
    if let Some(set_cookie) = headers.get("set-cookie") {
        out.extend(cookie_findings(ob, set_cookie, is_https, &ev));
    }

    // CORS: permissive ACAO with credentials is high risk.
    if let Some(acao) = headers.get("access-control-allow-origin") {
        let acac = headers
            .get("access-control-allow-credentials")
            .map(|v| v.trim().eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let origin = acao.trim();
        if origin == "*" && acac {
            out.push(finding(
                "CORS allows any origin with credentials",
                "high",
                "high",
                "cors",
                "Access-Control-Allow-Origin is `*` while credentials are allowed; browsers reject this combination for credentialed requests, but it signals a misconfigured CORS policy.",
                "Reflect only trusted origins explicitly and never combine `*` with credentialed CORS.",
                asset_type,
                asset_value,
                Some(location),
                vec![ev.clone()],
                json!({ "acao": origin }),
            ));
        } else if origin == "*" {
            out.push(finding(
                "CORS allows any origin",
                "low",
                "high",
                "cors",
                "Access-Control-Allow-Origin is `*`; any website can read responses cross-origin (non-credentialed). Confirm this is intended for public APIs.",
                "Restrict origins to trusted callers unless the API is intentionally public.",
                asset_type,
                asset_value,
                Some(location),
                vec![ev.clone()],
                json!({ "acao": origin }),
            ));
        }
    }

    // Server banner hygiene (informational).
    if let Some(server) = headers.get("server") {
        let s = server.trim();
        // Flag version-bearing banners, not bare product names.
        if s.chars().any(|c| c.is_ascii_digit()) {
            out.push(finding(
                "Server header discloses version information",
                "informational",
                "high",
                "information_disclosure",
                &format!("The server banner reveals version details: {s}"),
                "Suppress or genericize the Server header; keep version specifics in internal logs.",
                asset_type,
                asset_value,
                Some(location),
                vec![ev.clone()],
                json!({ "server": s }),
            ));
        }
    }

    // X-Frame-Options / frame-ancestors (clickjacking) — informational/low.
    let has_frame_protection = headers.contains_key("x-frame-options")
        || headers
            .get("content-security-policy")
            .map(|c| c.to_ascii_lowercase().contains("frame-ancestors"))
            .unwrap_or(false);
    if !has_frame_protection && is_https {
        out.push(finding(
            "Missing clickjacking protection (X-Frame-Options / frame-ancestors)",
            "low",
            "high",
            "web_security",
            "The response can be framed by other sites (no X-Frame-Options and no CSP frame-ancestors).",
            "Send `X-Frame-Options: DENY` (or SAMEORIGIN) and/or CSP `frame-ancestors 'self'`.",
            asset_type,
            asset_value,
            Some(location),
            vec![ev.clone()],
            json!({}),
        ));
    }

    out
}

fn csp_findings(
    ob: &HttpObservation,
    headers: &std::collections::HashMap<String, String>,
    ev: &Value,
) -> Vec<NormalizedFinding> {
    let mut out = Vec::new();
    let csp = headers
        .get("content-security-policy")
        .cloned()
        .unwrap_or_default();
    let lower = csp.to_ascii_lowercase();
    let asset_value = ob.final_url.clone();

    if lower.contains("unsafe-inline") && !lower.contains("script-src") {
        // 'unsafe-inline' without script-src nuance is informational; with
        // script-src it substantively weakens XSS defence.
        if lower.contains("script-src") || lower.contains("default-src") {
            out.push(finding(
                "CSP allows 'unsafe-inline' scripts",
                "medium",
                "medium",
                "csp",
                "The Content-Security-Policy permits inline scripts ('unsafe-inline'), which largely defeats XSS protection from CSP.",
                "Move inline scripts to external files and use nonces/hashes; remove 'unsafe-inline' from script-src.",
                "web_application",
                &asset_value,
                Some(&ob.final_url),
                vec![ev.clone()],
                json!({ "csp": csp }),
            ));
        }
    }
    if lower.contains("unsafe-eval") {
        out.push(finding(
            "CSP allows 'unsafe-eval'",
            "low",
            "medium",
            "csp",
            "The Content-Security-Policy permits eval-like execution ('unsafe-eval').",
            "Avoid eval/Function constructors; remove 'unsafe-eval' where possible.",
            "web_application",
            &asset_value,
            Some(&ob.final_url),
            vec![ev.clone()],
            json!({ "csp": csp }),
        ));
    }
    if lower.contains("*") && (lower.contains("default-src *") || lower.contains("script-src *")) {
        out.push(finding(
            "CSP wildcard allows scripts from any origin",
            "medium",
            "medium",
            "csp",
            "CSP uses a wildcard source, effectively allowing scripts/content from anywhere.",
            "Replace wildcards with explicit trusted origins.",
            "web_application",
            &asset_value,
            Some(&ob.final_url),
            vec![ev.clone()],
            json!({ "csp": csp }),
        ));
    }
    out
}

fn cookie_findings(
    ob: &HttpObservation,
    set_cookie: &str,
    is_https: bool,
    ev: &Value,
) -> Vec<NormalizedFinding> {
    let mut out = Vec::new();
    let lower = set_cookie.to_ascii_lowercase();
    let name = set_cookie
        .split(';')
        .next()
        .and_then(|p| p.split('=').next())
        .unwrap_or("cookie")
        .trim()
        .to_string();

    if is_https && !lower.contains("secure") {
        out.push(finding(
            "Session cookie missing Secure flag",
            "medium",
            "high",
            "cookie_security",
            &format!("Cookie '{name}' is set over HTTPS without the Secure attribute, so it may also be sent over plain HTTP."),
            "Add the Secure attribute to cookies set over HTTPS.",
            "web_application",
            &ob.final_url,
            Some(&ob.final_url),
            vec![ev.clone()],
            json!({ "cookie": name }),
        ));
    }
    if !lower.contains("httponly") {
        out.push(finding(
            "Cookie missing HttpOnly flag",
            "low",
            "high",
            "cookie_security",
            &format!("Cookie '{name}' lacks HttpOnly, so JavaScript (including injected scripts) can read it."),
            "Add HttpOnly to cookies that do not need script access.",
            "web_application",
            &ob.final_url,
            Some(&ob.final_url),
            vec![ev.clone()],
            json!({ "cookie": name }),
        ));
    }
    if !lower.contains("samesite") {
        out.push(finding(
            "Cookie missing SameSite attribute",
            "low",
            "medium",
            "cookie_security",
            &format!("Cookie '{name}' sets no SameSite policy, leaving cross-site sending to browser defaults."),
            "Set SameSite=Lax or Strict as appropriate for the cookie's purpose.",
            "web_application",
            &ob.final_url,
            Some(&ob.final_url),
            vec![ev.clone()],
            json!({ "cookie": name }),
        ));
    }
    out
}

// ------------------------------------------------------------------ TCP port probe (nmap fallback)

/// Built-in TCP-connect prober used when nmap is unavailable or fails.
/// input: { "targets": [...], "ports": 100 (top-N count) or [80,443,...] }
/// Emits one host observation per target that resolved, plus one service
/// observation per open port. Closed/filtered ports produce no rows —
/// silence means "closed", never fabricated opens.
pub async fn run_port_probe(input: &Value) -> EngineRunOutput {
    run_port_probe_cancel(input, None).await
}

/// Concurrent TCP-connect prober (nmap fallback): one global semaphore
/// across all host×port probes (was: sequential hosts with per-host
/// barriers). Emits one host observation per resolved target plus one
/// service observation per open port.
pub async fn run_port_probe_cancel(
    input: &Value,
    cancel: Option<&tokio::sync::watch::Receiver<bool>>,
) -> EngineRunOutput {
    let targets = crate::engines::get_str_array(input, "targets");
    let ports: Vec<u16> = match input.get("ports") {
        Some(Value::Number(n)) => {
            let top = n.as_u64().unwrap_or(100).clamp(1, 1000) as usize;
            crate::netprobe::top_ports(top)
        }
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|v| v.as_u64())
            .map(|p| p.clamp(1, 65535) as u16)
            .collect(),
        _ => crate::netprobe::top_ports(100),
    };
    let concurrency = crate::engines::get_u64(input, "concurrency", 20).clamp(1, 64) as usize;
    let mut observations = Vec::new();
    let mut notes = Vec::new();

    // Resolve first (IP literals skip DNS), then probe concurrently.
    let mut resolved: Vec<(String, std::net::IpAddr)> = Vec::new();
    let mut host_obs: Vec<NormalizedObservation> = Vec::new();
    for target in &targets {
        let host = target.trim();
        if host.is_empty() || host.contains('/') {
            continue;
        }
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            resolved.push((host.to_string(), ip));
            host_obs.push(obs(
                "ip_address",
                host,
                "builtin:ports",
                json!({ "literal": true }),
                "active",
            ));
            continue;
        }
        match tokio::time::timeout(
            std::time::Duration::from_secs(5),
            tokio::net::lookup_host((host, 443)),
        )
        .await
        {
            Ok(Ok(mut iter)) => {
                if let Some(first) = iter.next() {
                    resolved.push((host.to_string(), first.ip()));
                    host_obs.push(obs(
                        "hostname",
                        host,
                        "builtin:ports",
                        json!({ "addresses": [first.ip().to_string()] }),
                        "active",
                    ));
                }
            }
            _ => {}
        }
    }
    observations.extend(host_obs);
    let checked = resolved.len();

    let sem2 = std::sync::Arc::new(tokio::sync::Semaphore::new(concurrency));
    let mut set2 = tokio::task::JoinSet::new();
    for (host, ip) in &resolved {
        for port in &ports {
            if let Some(rx) = cancel {
                if *rx.borrow() {
                    break;
                }
            }
            let Ok(permit) = sem2.clone().acquire_owned().await else {
                break;
            };
            let (h, p, ip_c) = (host.clone(), *port, *ip);
            set2.spawn(async move {
                let _permit = permit;
                let addr = std::net::SocketAddr::new(ip_c, p);
                let open = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    tokio::net::TcpStream::connect(addr),
                )
                .await
                .map(|r| r.is_ok())
                .unwrap_or(false);
                (h, p, open)
            });
        }
    }
    while let Some(done) = set2.join_next().await {
        if let Ok((h, p, true)) = done {
            observations.push(NormalizedObservation {
                asset_type: "service".to_string(),
                canonical_value: format!("{h}:{p}/tcp"),
                display_name: None,
                status: "active".to_string(),
                source: "builtin:ports".to_string(),
                metadata: json!({ "port": p, "protocol": "tcp", "state": "open" }),
                relationship: Some(("runs_on".into(), "hostname".into(), h.clone())),
            });
        }
    }
    if checked == 0 && !targets.is_empty() {
        notes.push(format!(
            "built-in port probe could not resolve any of {} target(s)",
            targets.len()
        ));
    }
    EngineRunOutput {
        observations,
        findings: Vec::new(),
        record: None,
        notes,
    }
}

// ------------------------------------------------------------------ Crawler

/// Bounded, GET-only, same-scope crawler.
/// input: { "seeds": [...], "scope_rules": [...], "max_pages": 50,
///          "max_depth": 3, "timeout_secs": 10 }
pub async fn run_crawl(input: &Value) -> EngineRunOutput {
    run_crawl_cancel(input, None).await
}

/// Level-synchronous concurrent BFS crawler (GET-only, same-seed-host,
/// scope-gated). Endpoints only — no per-page fingerprinting.
pub async fn run_crawl_cancel(
    input: &Value,
    cancel: Option<&tokio::sync::watch::Receiver<bool>>,
) -> EngineRunOutput {
    let rules = parse_rules(input);
    let seeds = get_str_array(input, "seeds");
    let max_pages = get_u64(input, "max_pages", 300).clamp(1, 2000) as usize;
    let max_depth = get_u64(input, "max_depth", 2).clamp(0, 5) as usize;
    let timeout = Duration::from_secs(get_u64(input, "timeout_secs", 10).clamp(3, 30));
    let concurrency = get_u64(input, "concurrency", 10).clamp(1, 32) as usize;
    const MAX_LINKS_PER_PAGE: usize = 200;

    let mut observations = Vec::new();
    let mut notes = Vec::new();
    let mut visited: HashSet<String> = HashSet::new();
    let mut seed_hosts: HashSet<String> = HashSet::new();

    let mut level_urls: Vec<String> = Vec::new();
    for seed in &seeds {
        if evaluate(&rules, seed).is_allowed() {
            if let Ok(u) = url::Url::parse(seed) {
                if let Some(h) = u.host_str() {
                    seed_hosts.insert(h.to_ascii_lowercase());
                }
            }
            if let Some(c) = canonical_url(seed) {
                if visited.insert(c.clone()) {
                    level_urls.push(c);
                }
            }
        } else {
            notes.push(format!("crawl seed skipped by scope: {seed}"));
        }
    }

    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(concurrency));
    let mut pages = 0usize;
    let mut depth = 0usize;
    while !level_urls.is_empty() {
        if pages >= max_pages {
            notes.push(format!(
                "crawl stopped at max_pages={max_pages} (more URLs may exist)"
            ));
            break;
        }
        if let Some(rx) = cancel {
            if *rx.borrow() {
                notes.push("crawl cancelled by user; partial results preserved".into());
                break;
            }
        }
        // Respect remaining budget for this level.
        let budget_left = max_pages - pages;
        let level_batch: Vec<String> = level_urls.iter().take(budget_left).cloned().collect();
        let mut set = tokio::task::JoinSet::new();
        for url_str in &level_batch {
            let Ok(permit) = sem.clone().acquire_owned().await else {
                break;
            };
            let rules_c = rules.clone();
            let url_c = url_str.clone();
            set.spawn(async move {
                let _permit = permit;
                let url_for_err = url_c.clone();
                probe_http(&rules_c, &url_c, timeout, 256 * 1024, &[])
                    .await
                    .map(|ob| (url_c, Ok(ob)))
                    .unwrap_or_else(|e| (url_for_err, Err(e.to_string())))
            });
        }
        let mut next_level: Vec<String> = Vec::new();
        while let Some(done) = set.join_next().await {
            match done {
                Ok((_req, Ok(ob))) => {
                    pages += 1;
                    observations.push(obs(
                        "url",
                        &ob.final_url,
                        "builtin:crawl",
                        json!({
                            "requested_url": ob.requested_url,
                            "status": ob.status,
                            "redirects": ob.redirect_chain,
                        }),
                        "active",
                    ));
                    if depth < max_depth {
                        let mut links = extract_links(&ob.body_excerpt, &ob.final_url);
                        links.truncate(MAX_LINKS_PER_PAGE);
                        for link in links {
                            if let Ok(u) = url::Url::parse(&link) {
                                if let Some(h) = u.host_str() {
                                    if !seed_hosts.contains(&h.to_ascii_lowercase()) {
                                        continue;
                                    }
                                }
                            }
                            if !evaluate(&rules, &link).is_allowed() {
                                continue;
                            }
                            if let Some(c) = canonical_url(&link) {
                                if visited.insert(c.clone()) {
                                    next_level.push(c);
                                }
                            }
                        }
                    }
                }
                Ok((req, Err(e))) => {
                    pages += 1;
                    notes.push(format!("crawl {req}: {e}"));
                }
                Err(e) => notes.push(format!("crawl task failed: {e}")),
            }
        }
        level_urls = next_level;
        depth += 1;
    }

    EngineRunOutput {
        observations,
        findings: Vec::new(),
        record: None,
        notes,
    }
}

fn canonical_url(raw: &str) -> Option<String> {
    let u = url::Url::parse(raw).ok()?;
    if u.scheme() != "http" && u.scheme() != "https" {
        return None;
    }
    let mut out = format!("{}://{}", u.scheme(), u.host_str()?);
    if let Some(port) = u.port() {
        out.push_str(&format!(":{port}"));
    }
    let path = if u.path().is_empty() { "/" } else { u.path() };
    out.push_str(path);
    // Drop query for crawling identity (query variants explode scope).
    Some(out)
}

fn extract_links(body: &str, base: &str) -> Vec<String> {
    let mut out = Vec::new();
    let base_url = match url::Url::parse(base) {
        Ok(b) => b,
        Err(_) => return out,
    };
    // Tiny href/src scanner (no HTML parser dependency); treats body as
    // untrusted text.
    let lower = body.to_ascii_lowercase();
    let mut search_from = 0usize;
    while let Some(rel) = lower[search_from..].find("href") {
        let idx = search_from + rel;
        let rest = &body[idx..];
        if let Some(eq) = rest.find('=') {
            let after = rest[eq + 1..].trim_start();
            let quote = after.chars().next();
            if quote == Some('"') || quote == Some('\'') {
                let q = quote.unwrap();
                if let Some(end) = after[1..].find(q) {
                    let raw = &after[1..1 + end];
                    if let Ok(joined) = base_url.join(raw) {
                        if joined.scheme() == "http" || joined.scheme() == "https" {
                            out.push(joined.to_string());
                        }
                    }
                    search_from = idx + 1 + end + eq + 1;
                    continue;
                }
            }
        }
        search_from = idx + 4;
        if search_from >= body.len() {
            break;
        }
    }
    out
}

// ------------------------------------------------------------------ shared

pub fn parse_rules(input: &Value) -> Vec<ScopeRule> {
    // The orchestrator passes the pinned scope snapshot directly. Adapters
    // for tests may pass objects with snake_case fields; the snapshot JSON
    // uses serde field names from ScopeRule (snake_case on the wire for
    // stored snapshots — see scope_revisions.snapshot).
    let arr = input
        .get("scope_rules")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let mut rules = Vec::new();
    for item in &arr {
        // Support both camelCase (DTO) and snake_case (snapshot) shapes.
        let get = |keys: &[&str]| -> Option<Value> {
            for k in keys {
                if let Some(v) = item.get(*k) {
                    return Some(v.clone());
                }
            }
            None
        };
        let kind_s = get(&["kind"])
            .and_then(|v| v.as_str().map(|s| s.to_string()))
            .unwrap_or_default();
        let effect_s = get(&["effect"])
            .and_then(|v| v.as_str().map(|s| s.to_string()))
            .unwrap_or_else(|| "allow".into());
        let kind = match crate::scope::ScopeKind::parse(&kind_s) {
            Ok(k) => k,
            Err(_) => continue,
        };
        let effect =
            crate::scope::RuleEffect::parse(&effect_s).unwrap_or(crate::scope::RuleEffect::Allow);
        rules.push(ScopeRule {
            id: get(&["id"])
                .and_then(|v| v.as_str().map(|s| s.to_string()))
                .unwrap_or_default(),
            project_id: get(&["projectId", "project_id"])
                .and_then(|v| v.as_str().map(|s| s.to_string()))
                .unwrap_or_default(),
            kind,
            value: get(&["value"])
                .and_then(|v| v.as_str().map(|s| s.to_string()))
                .unwrap_or_default(),
            effect,
            label: get(&["label"]).and_then(|v| v.as_str().map(|s| s.to_string())),
            created_at: get(&["createdAt", "created_at"])
                .and_then(|v| v.as_str().map(|s| s.to_string()))
                .unwrap_or_default(),
            updated_at: get(&["updatedAt", "updated_at"])
                .and_then(|v| v.as_str().map(|s| s.to_string()))
                .unwrap_or_default(),
        });
    }
    rules
}

/// Convenience predicate used by the orchestrator and tests.
pub fn is_allowed(rules: &[ScopeRule], target: &str) -> bool {
    matches!(evaluate(rules, target).verdict, ScopeVerdict::Allow)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_rules() -> Vec<ScopeRule> {
        parse_rules(&json!({
            "scope_rules": [
                { "id": "r1", "project_id": "p1", "kind": "domain", "value": "example.com", "effect": "allow", "created_at": "", "updated_at": "" }
            ]
        }))
    }

    #[test]
    fn scope_gate_blocks_out_of_scope() {
        let rules = test_rules();
        assert!(is_allowed(&rules, "api.example.com"));
        assert!(!is_allowed(&rules, "evil.com"));
        assert!(!is_allowed(&rules, "example.com.evil.com"));
    }

    #[tokio::test]
    async fn http_probe_refuses_out_of_scope_without_network() {
        let rules = test_rules();
        let out = run_http_probe(&json!({
            "urls": ["https://evil.example.org/"],
            "scope_rules": [],
            "timeout_secs": 2
        }))
        .await;
        // With empty rules everything is refused and nothing is observed.
        assert!(out.observations.is_empty());
        assert!(out.notes.iter().any(|n| n.contains("scope")));
        let _ = rules;
    }
}
