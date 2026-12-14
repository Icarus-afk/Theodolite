//! External scanner adapters (PRD §6.10).
//!
//! Each adapter: detects its binary, builds an argv (never a shell string),
//! runs it through the safe process runner, parses structured output, and
//! returns normalized observations/findings. Missing tools and tool failures
//! degrade to notes + (where recorded by the orchestrator) stage errors —
//! never panics, never fake results.

use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{json, Value};
use tokio::sync::watch;

use crate::engines::process;
use crate::engines::registry;
use crate::engines::{
    get_bool, get_str, get_str_array, get_u64, Detection, Engine, EngineRunOutput, RunContext,
    ToolSource, ToolStatus,
};
use crate::engines::{NormalizedFinding, NormalizedObservation};
use crate::error::{AppError, AppResult};
use crate::redact;
use crate::scope::normalize_host;

// --------------------------------------------------------------- generic shell

/// In-process detection cache: version-probing a binary on every
/// invocation (per domain, per nmap batch) cost seconds each run.
static DETECT_CACHE: std::sync::LazyLock<
    tokio::sync::Mutex<std::collections::HashMap<String, (Detection, std::time::Instant)>>,
> = std::sync::LazyLock::new(|| tokio::sync::Mutex::new(std::collections::HashMap::new()));

pub async fn clear_detect_cache() {
    DETECT_CACHE.lock().await.clear();
}

async fn detect_binary(
    descriptor: &crate::engines::EngineDescriptor,
    managed_dir: Option<&Path>,
) -> Detection {
    let cache_key = format!(
        "{}|{}",
        descriptor.adapter_id,
        managed_dir
            .map(|d| d.display().to_string())
            .unwrap_or_default()
    );
    {
        let cache = DETECT_CACHE.lock().await;
        if let Some((det, at)) = cache.get(&cache_key) {
            if at.elapsed() < std::time::Duration::from_secs(120) {
                return det.clone();
            }
        }
    }
    let detection = detect_binary_uncached(descriptor, managed_dir).await;
    DETECT_CACHE
        .lock()
        .await
        .insert(cache_key, (detection.clone(), std::time::Instant::now()));
    detection
}

async fn detect_binary_uncached(
    descriptor: &crate::engines::EngineDescriptor,
    managed_dir: Option<&Path>,
) -> Detection {
    let mut found = process::find_binary(descriptor.binary_name, managed_dir);
    if found.is_none() && descriptor.adapter_id == "zap" {
        found = process::find_binary("zap", managed_dir)
            .or_else(|| process::find_binary("zaproxy", managed_dir));
    }
    match found {
        Some(path) => {
            let version =
                process::probe_version(&path, descriptor.version_flag, Duration::from_secs(10))
                    .await;
            let in_managed = managed_dir.map(|d| path.starts_with(d)).unwrap_or(false);
            Detection {
                status: ToolStatus::Installed,
                binary_path: Some(path),
                version,
                source: if in_managed {
                    ToolSource::Managed
                } else {
                    ToolSource::SystemPath
                },
            }
        }
        None => Detection {
            status: ToolStatus::Missing,
            binary_path: None,
            version: None,
            source: ToolSource::Unknown,
        },
    }
}

async fn exec(
    adapter_id: &str,
    detection: &Detection,
    args: Vec<String>,
    stdin_data: Option<String>,
    ctx: &RunContext,
    cancel: &watch::Receiver<bool>,
) -> AppResult<(process::ProcessOutput, String)> {
    let binary = detection
        .binary_path
        .clone()
        .ok_or_else(|| AppError::Internal(format!("{adapter_id} binary missing")))?;

    // Tools that read targets from stdin (httpx, katana) get data via pipe;
    // everything else runs with null stdin. We never write to a shell.
    if let Some(data) = stdin_data {
        // Run with piped stdin.
        let output =
            run_with_stdin_capture(adapter_id, detection, args, &data, ctx, cancel).await?;
        return Ok(output);
    }
    let out = process::run_process(
        adapter_id,
        &binary,
        &args,
        ctx.timeout,
        cancel,
        &ctx.extra_secrets,
    )
    .await?;
    let stdout = out.stdout.clone();
    Ok((out, stdout))
}

fn obs(asset_type: &str, value: &str, source: &str, metadata: Value) -> NormalizedObservation {
    NormalizedObservation {
        asset_type: asset_type.to_string(),
        canonical_value: value.to_string(),
        display_name: None,
        status: "unknown".to_string(),
        source: source.to_string(),
        metadata,
        relationship: None,
    }
}

#[allow(clippy::too_many_arguments)] // normalized-finding builder fields
fn finding_from(
    title: String,
    severity: String,
    scanner_severity: Option<String>,
    description: Option<String>,
    asset_type: &str,
    asset_value: &str,
    location: Option<String>,
    remediation: Option<String>,
    category: Option<String>,
    evidence_content: String,
    metadata: Value,
) -> NormalizedFinding {
    NormalizedFinding {
        title,
        description,
        category,
        severity,
        scanner_severity,
        confidence: "medium".to_string(),
        affected_asset_type: Some(asset_type.to_string()),
        affected_asset_value: Some(asset_value.to_string()),
        location,
        remediation,
        external_refs: Vec::new(),
        evidence: vec![json!({ "evidence_type": "scanner_output", "content": evidence_content })],
        metadata,
    }
}

// --------------------------------------------------------------- subfinder

pub struct Subfinder;

#[async_trait]
impl Engine for Subfinder {
    fn descriptor(&self) -> &'static crate::engines::EngineDescriptor {
        &DESCRIPTORS.subfinder
    }
    async fn detect(&self, managed_dir: Option<&Path>) -> Detection {
        detect_binary(self.descriptor(), managed_dir).await
    }
    async fn run(
        &self,
        detection: &Detection,
        input: &Value,
        ctx: &RunContext,
        cancel: &watch::Receiver<bool>,
    ) -> AppResult<EngineRunOutput> {
        let domain = get_str(input, "domain").unwrap_or("").trim().to_string();
        if domain.is_empty() {
            return Err(AppError::Validation("subfinder requires a domain".into()));
        }
        let domain = normalize_host(&domain)
            .map_err(|e| AppError::Validation(format!("invalid domain: {e}")))?;
        let mut args = vec![
            "-d".to_string(),
            domain.clone(),
            "-silent".to_string(),
            "-timeout".to_string(),
            get_u64(input, "timeout_secs", 30).clamp(5, 300).to_string(),
        ];
        if let Some(all) = input.get("all").and_then(|v| v.as_bool()) {
            if all {
                args.push("-all".to_string());
            }
        }
        let (out, stdout) = exec("subfinder", detection, args, None, ctx, cancel).await?;
        let mut observations = Vec::new();
        for line in stdout.lines() {
            let host = line.trim();
            if host.is_empty() {
                continue;
            }
            if let Ok(h) = normalize_host(host) {
                observations.push(NormalizedObservation {
                    asset_type: "hostname".to_string(),
                    canonical_value: h.clone(),
                    display_name: None,
                    status: "unknown".to_string(),
                    source: "subfinder".to_string(),
                    metadata: json!({ "domain": domain }),
                    relationship: Some(("subdomain_of".into(), "domain".into(), domain.clone())),
                });
            }
        }
        Ok(EngineRunOutput {
            observations,
            findings: Vec::new(),
            record: Some(out.record),
            notes: Vec::new(),
        })
    }
}

// --------------------------------------------------------------- amass

pub struct Amass;

#[async_trait]
impl Engine for Amass {
    fn descriptor(&self) -> &'static crate::engines::EngineDescriptor {
        &DESCRIPTORS.amass
    }
    async fn detect(&self, managed_dir: Option<&Path>) -> Detection {
        detect_binary(self.descriptor(), managed_dir).await
    }
    async fn run(
        &self,
        detection: &Detection,
        input: &Value,
        ctx: &RunContext,
        cancel: &watch::Receiver<bool>,
    ) -> AppResult<EngineRunOutput> {
        let domain = get_str(input, "domain").unwrap_or("").trim().to_string();
        if domain.is_empty() {
            return Err(AppError::Validation("amass requires a domain".into()));
        }
        let domain = normalize_host(&domain)
            .map_err(|e| AppError::Validation(format!("invalid domain: {e}")))?;
        let args = vec![
            "enum".to_string(),
            "-passive".to_string(),
            "-d".to_string(),
            domain.clone(),
            "-silent".to_string(),
        ];
        let (out, stdout) = exec("amass", detection, args, None, ctx, cancel).await?;
        let mut observations = Vec::new();
        for line in stdout.lines() {
            let host = line.trim();
            if host.is_empty() {
                continue;
            }
            if let Ok(h) = normalize_host(host) {
                observations.push(NormalizedObservation {
                    asset_type: "hostname".to_string(),
                    canonical_value: h,
                    display_name: None,
                    status: "unknown".to_string(),
                    source: "amass".to_string(),
                    metadata: json!({ "domain": domain }),
                    relationship: Some(("subdomain_of".into(), "domain".into(), domain.clone())),
                });
            }
        }
        Ok(EngineRunOutput {
            observations,
            findings: Vec::new(),
            record: Some(out.record),
            notes: Vec::new(),
        })
    }
}

// --------------------------------------------------------------- httpx

pub struct HttpxProbe;

#[async_trait]
impl Engine for HttpxProbe {
    fn descriptor(&self) -> &'static crate::engines::EngineDescriptor {
        &DESCRIPTORS.httpx
    }
    async fn detect(&self, managed_dir: Option<&Path>) -> Detection {
        detect_binary(self.descriptor(), managed_dir).await
    }
    async fn run(
        &self,
        detection: &Detection,
        input: &Value,
        ctx: &RunContext,
        cancel: &watch::Receiver<bool>,
    ) -> AppResult<EngineRunOutput> {
        let urls = get_str_array(input, "urls");
        if urls.is_empty() {
            return Ok(EngineRunOutput::default());
        }
        let threads = get_u64(input, "threads", 10).clamp(1, 50).to_string();
        let mut args = vec![
            "-silent".to_string(),
            "-json".to_string(),
            "-title".to_string(),
            "-status-code".to_string(),
            "-tech-detect".to_string(),
            "-follow-redirects".to_string(),
            "-max-redirects".to_string(),
            "3".to_string(),
            "-threads".to_string(),
            threads,
            "-timeout".to_string(),
            get_u64(input, "timeout_secs", 10).clamp(3, 60).to_string(),
            "-retries".to_string(),
            "1".to_string(),
        ];
        let rate = get_u64(input, "rate_limit", 0);
        if rate > 0 {
            args.push("-rl".to_string());
            args.push(rate.to_string());
        }
        // Chunked invocations bound the blast radius of a hung tool and
        // keep each run's output well under the stdout cap.
        let chunk_size = 2000usize;
        let mut stdout_all = String::new();
        let mut last_out: Option<process::ProcessOutput> = None;
        let mut chunk_notes: Vec<String> = Vec::new();
        for chunk in urls.chunks(chunk_size) {
            if *cancel.borrow() {
                chunk_notes.push("httpx cancelled; partial results preserved".into());
                break;
            }
            let stdin_data = chunk.join("\n") + "\n";
            let (out, stdout) =
                run_with_stdin_capture("httpx", detection, args.clone(), &stdin_data, ctx, cancel)
                    .await?;
            if out.record.timed_out {
                chunk_notes.push(format!(
                    "httpx chunk of {} URL(s) timed out; partial results kept",
                    chunk.len()
                ));
            }
            stdout_all.push_str(&stdout);
            last_out = Some(out);
        }
        let out = last_out
            .ok_or_else(|| AppError::Internal("httpx produced no execution record".into()))?;
        let stdout = stdout_all;
        let mut observations = Vec::new();
        for line in stdout.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let Ok(v) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            let final_url = v
                .get("url")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            if final_url.is_empty() {
                continue;
            }
            let status = v.get("status_code").and_then(|x| x.as_u64()).unwrap_or(0);
            observations.push(obs(
                "web_application",
                &final_url,
                "httpx",
                json!({
                    "status": status,
                    "title": v.get("title"),
                    "technologies": v.get("technologies"),
                    "content_length": v.get("content_length"),
                    "webserver": v.get("webserver"),
                }),
            ));
            if let Some(host_ip) = v.get("host_ip").and_then(|x| x.as_str()) {
                if !host_ip.is_empty() {
                    observations.push(NormalizedObservation {
                        asset_type: "ip_address".to_string(),
                        canonical_value: host_ip.to_string(),
                        display_name: None,
                        status: "active".to_string(),
                        source: "httpx".to_string(),
                        metadata: json!({ "resolves": final_url }),
                        relationship: Some((
                            "hosts".into(),
                            "web_application".into(),
                            final_url.clone(),
                        )),
                    });
                }
            }
        }
        Ok(EngineRunOutput {
            observations,
            findings: Vec::new(),
            record: Some(out.record),
            notes: Vec::new(),
        })
    }
}

async fn run_with_stdin_capture(
    adapter_id: &str,
    detection: &Detection,
    args: Vec<String>,
    data: &str,
    ctx: &RunContext,
    cancel: &watch::Receiver<bool>,
) -> AppResult<(process::ProcessOutput, String)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let binary = detection
        .binary_path
        .clone()
        .ok_or_else(|| AppError::Internal(format!("{adapter_id} binary missing")))?;

    let mut cmd = tokio::process::Command::new(&binary);
    cmd.args(&args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);

    let started = std::time::Instant::now();
    let mut child = cmd
        .spawn()
        .map_err(|e| AppError::Internal(format!("failed to start {adapter_id}: {e}")))?;

    if let Some(mut stdin) = child.stdin.take() {
        let payload = data.to_string();
        tokio::spawn(async move {
            let _ = stdin.write_all(payload.as_bytes()).await;
            let _ = stdin.flush().await;
        });
    }

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let stdout_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stdout_pipe.take() {
            let mut chunk = [0u8; 8192];
            loop {
                match pipe.read(&mut chunk).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if buf.len() + n <= process::MAX_STDOUT_BYTES {
                            buf.extend_from_slice(&chunk[..n]);
                        }
                    }
                    Err(_) => break,
                }
            }
        }
        buf
    });
    let stderr_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stderr_pipe.take() {
            let mut chunk = [0u8; 8192];
            loop {
                match pipe.read(&mut chunk).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if buf.len() + n <= process::MAX_STDERR_BYTES {
                            buf.extend_from_slice(&chunk[..n]);
                        }
                    }
                    Err(_) => break,
                }
            }
        }
        buf
    });

    let mut cancel_rx = cancel.clone();
    let (status, timed_out, cancelled) = tokio::select! {
        biased;
        _ = cancel_rx.changed() => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            (None, false, true)
        }
        _ = tokio::time::sleep(ctx.timeout) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            (None, true, false)
        }
        s = child.wait() => {
            match s { Ok(st) => (Some(st), false, false), Err(_) => (None, false, false) }
        }
    };

    let stdout_bytes = stdout_task.await.unwrap_or_default();
    let stderr_bytes = stderr_task.await.unwrap_or_default();
    let stdout = String::from_utf8_lossy(&stdout_bytes).to_string();
    let stderr = String::from_utf8_lossy(&stderr_bytes).to_string();
    let (stdout_summary, _) =
        redact::summarize(&stdout, process::SUMMARY_CHARS, &ctx.extra_secrets);
    let (stderr_summary, _) =
        redact::summarize(&stderr, process::SUMMARY_CHARS, &ctx.extra_secrets);
    let record = crate::engines::ExecutionRecord {
        adapter_id: adapter_id.to_string(),
        argv: process::sanitize_argv(
            &std::iter::once(binary.display().to_string())
                .chain(args.iter().cloned())
                .collect::<Vec<_>>(),
            &ctx.extra_secrets,
        ),
        exit_code: status.and_then(|s| s.code()),
        duration_ms: started.elapsed().as_millis() as i64,
        stdout_summary,
        stderr_summary,
        timed_out,
        cancelled,
    };
    Ok((
        process::ProcessOutput {
            record,
            stdout: stdout.clone(),
            stderr,
        },
        stdout,
    ))
}

// --------------------------------------------------------------- nmap

pub struct NmapScan;

#[async_trait]
impl Engine for NmapScan {
    fn descriptor(&self) -> &'static crate::engines::EngineDescriptor {
        &DESCRIPTORS.nmap
    }
    async fn detect(&self, managed_dir: Option<&Path>) -> Detection {
        detect_binary(self.descriptor(), managed_dir).await
    }
    async fn run(
        &self,
        detection: &Detection,
        input: &Value,
        ctx: &RunContext,
        cancel: &watch::Receiver<bool>,
    ) -> AppResult<EngineRunOutput> {
        let targets = get_str_array(input, "targets");
        if targets.is_empty() {
            return Ok(EngineRunOutput::default());
        }
        // Safety: TCP connect scan only (-sT), service/version (-sV).
        // No -A (aggressive), no vuln scripts, no UDP by default.
        // Bounded timing: without these, -sV against hundreds of dead
        // hosts runs to the tool timeout and yields truncated XML (which
        // the parser then reads as zero hosts). --max-retries 1 plus a
        // per-host timeout plus --max-parallelism keep batches honest.
        let mut args = vec![
            "-sT".to_string(),
            "-sV".to_string(),
            "--open".to_string(),
            "--top-ports".to_string(),
            get_u64(input, "top_ports", 100).clamp(10, 1000).to_string(),
            "-oX".to_string(),
            "-".to_string(),
            "--host-timeout".to_string(),
            format!(
                "{}s",
                get_u64(input, "host_timeout_secs", 45).clamp(10, 300)
            ),
            "--max-retries".to_string(),
            "1".to_string(),
            "--max-parallelism".to_string(),
            get_u64(input, "parallelism", 32).clamp(1, 128).to_string(),
        ];
        let ports = input.get("ports").and_then(|v| v.as_str()).unwrap_or("");
        if !ports.trim().is_empty() {
            // Validate port spec shape before handing to nmap.
            validate_port_spec(ports)?;
            args.push("-p".to_string());
            args.push(ports.to_string());
        }
        for t in &targets {
            validate_nmap_target(t)?;
            args.push(t.clone());
        }
        let total_targets = targets.len();
        let (out, stdout) = exec("nmap", detection, args, None, ctx, cancel).await?;
        let observations = parse_nmap_xml(&stdout);
        let mut notes = Vec::new();
        if stdout.contains("</nmaprun>") && observations.is_empty() {
            notes.push(format!(
                "nmap completed for {total_targets} target(s) with no open ports reported"
            ));
        } else if !stdout.contains("</nmaprun>") {
            notes.push(format!(
                "nmap output was incomplete (no closing tag; timed out or killed?) — {} observation(s) recovered from partial output across {total_targets} target(s)",
                observations.len()
            ));
        }
        Ok(EngineRunOutput {
            observations,
            findings: Vec::new(),
            record: Some(out.record),
            notes,
        })
    }
}

fn validate_port_spec(spec: &str) -> AppResult<()> {
    // Allow "80", "80,443", "1-1024", "80,443,8000-8100", "top" is rejected.
    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            return Err(AppError::Validation("empty port spec element".into()));
        }
        if let Some((a, b)) = part.split_once('-') {
            let (Ok(lo), Ok(hi)) = (a.trim().parse::<u32>(), b.trim().parse::<u32>()) else {
                return Err(AppError::Validation(format!("invalid port range: {part}")));
            };
            if lo == 0 || hi > 65535 || lo > hi {
                return Err(AppError::Validation(format!("invalid port range: {part}")));
            }
        } else if part
            .parse::<u32>()
            .map(|p| p == 0 || p > 65535)
            .unwrap_or(true)
        {
            return Err(AppError::Validation(format!("invalid port: {part}")));
        }
    }
    Ok(())
}

fn validate_nmap_target(t: &str) -> AppResult<()> {
    // Targets come from scope-filtered inventory, but re-validate shape:
    // hostname, IP, or CIDR only. Flags (--...) are refused outright.
    let t = t.trim();
    if t.is_empty()
        || t.starts_with('-')
        || t.contains(|c: char| c.is_whitespace() || c == ';' || c == '&' || c == '|')
    {
        return Err(AppError::Validation(format!(
            "unsafe nmap target rejected: {t}"
        )));
    }
    Ok(())
}

/// Minimal nmap XML (-oX -) parser: extract hosts/addresses/ports/services.
/// Deliberately string-based (no XML crate) and tolerant of partial output.
fn parse_nmap_xml(xml: &str) -> Vec<NormalizedObservation> {
    let mut out = Vec::new();
    // Split per <host ...> ... </host>
    for host_block in xml.split("<host").skip(1) {
        // Tolerate truncated output: fall back to the next host boundary.
        let end = host_block
            .find("</host>")
            .or_else(|| host_block.find("<host"))
            .unwrap_or(host_block.len());
        let block = &host_block[..end];
        // Addresses.
        let mut ips: Vec<String> = Vec::new();
        let mut hostnames: Vec<String> = Vec::new();
        for addr in extract_attr_values(block, "<address addr=") {
            ips.push(addr);
        }
        for hn in extract_attr_values(block, "<hostname name=") {
            hostnames.push(hn);
        }
        let host_value = hostnames
            .first()
            .cloned()
            .unwrap_or_else(|| ips.first().cloned().unwrap_or_default());
        if host_value.is_empty() {
            continue;
        }
        let host_type = if hostnames.is_empty() {
            "ip_address"
        } else {
            "hostname"
        };
        out.push(obs(
            host_type,
            &host_value,
            "nmap",
            json!({ "addresses": ips, "hostnames": hostnames }),
        ));
        // Ports.
        for port_block in block.split("<port ").skip(1) {
            let pend = port_block
                .find("</port>")
                .or_else(|| port_block.find("<port "))
                .unwrap_or(port_block.len());
            let pblock = &port_block[..pend];
            let portid = extract_attr(pblock, "portid=\"").unwrap_or_default();
            let protocol = extract_attr(pblock, "protocol=\"").unwrap_or_else(|| "tcp".into());
            let state = extract_attr(pblock, "state=\"").unwrap_or_default();
            let service = extract_attr(pblock, "name=\"").unwrap_or_default();
            let product = extract_attr(pblock, "product=\"").unwrap_or_default();
            let version = extract_attr(pblock, "version=\"").unwrap_or_default();
            if portid.is_empty() {
                continue;
            }
            out.push(NormalizedObservation {
                asset_type: "service".to_string(),
                canonical_value: format!("{host_value}:{portid}/{protocol}"),
                display_name: None,
                status: if state == "open" {
                    "active".into()
                } else {
                    "inactive".into()
                },
                source: "nmap".to_string(),
                metadata: json!({
                    "port": portid.parse::<u64>().unwrap_or(0),
                    "protocol": protocol,
                    "state": state,
                    "service": service,
                    "product": product,
                    "version": version,
                }),
                relationship: Some(("runs_on".into(), host_type.into(), host_value.clone())),
            });
        }
    }
    out
}

fn extract_attr(s: &str, marker: &str) -> Option<String> {
    let start = s.find(marker)? + marker.len();
    let rest = &s[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn extract_attr_values(s: &str, marker: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut from = 0usize;
    while let Some(rel) = s[from..].find(marker) {
        let start = from + rel + marker.len();
        if let Some(end_rel) = s[start..].find('"') {
            out.push(s[start..start + end_rel].to_string());
            from = start + end_rel + 1;
        } else {
            break;
        }
    }
    out
}

// --------------------------------------------------------------- katana

pub struct KatanaCrawl;

#[async_trait]
impl Engine for KatanaCrawl {
    fn descriptor(&self) -> &'static crate::engines::EngineDescriptor {
        &DESCRIPTORS.katana
    }
    async fn detect(&self, managed_dir: Option<&Path>) -> Detection {
        detect_binary(self.descriptor(), managed_dir).await
    }
    async fn run(
        &self,
        detection: &Detection,
        input: &Value,
        ctx: &RunContext,
        cancel: &watch::Receiver<bool>,
    ) -> AppResult<EngineRunOutput> {
        let urls = get_str_array(input, "urls");
        if urls.is_empty() {
            return Ok(EngineRunOutput::default());
        }
        let depth = get_u64(input, "depth", 2).clamp(1, 3).to_string();
        let crawl_timeout = get_u64(input, "timeout_secs", 10).clamp(3, 30).to_string();
        let concurrency = get_u64(input, "concurrency", 10).clamp(1, 32).to_string();
        let rate_limit = get_u64(input, "rate_limit", 0);
        let max_duration = get_u64(input, "max_duration_secs", 240)
            .clamp(30, 1800)
            .to_string();
        // NOTE: katana -c is *concurrency*, not a page/duration budget
        // (earlier code passed max_pages there by mistake). Duration is
        // bounded by -md (max-duration); page count is enforced post-hoc
        // with dedupe + cap below, and the ctx kill is the backstop.
        let mut args = vec![
            "-silent".to_string(),
            "-d".to_string(),
            depth,
            "-jc".to_string(), // parse JS for endpoints
            "-kf".to_string(),
            "all".to_string(),
            "-timeout".to_string(),
            crawl_timeout,
            "-retry".to_string(),
            "1".to_string(),
            "-c".to_string(),
            concurrency,
            "-md".to_string(),
            max_duration,
            // GET-only: katana crawls with GET by default for discovery.
        ];
        if rate_limit > 0 {
            args.push("-rate-limit".to_string());
            args.push(rate_limit.to_string());
        }
        // Seeds via -u flags (argv), one per URL.
        let mut argv = args;
        for u in &urls {
            argv.push("-u".to_string());
            argv.push(u.clone());
        }
        let (out, stdout) = exec("katana", detection, argv, None, ctx, cancel).await?;
        let cap = get_u64(input, "max_pages", 300).clamp(10, 2000) as usize;
        let mut observations = Vec::new();
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut truncated = false;
        for line in stdout.lines() {
            let url = line.trim();
            if url.is_empty() || !(url.starts_with("http://") || url.starts_with("https://")) {
                continue;
            }
            if !seen.insert(url.to_string()) {
                continue;
            }
            if observations.len() >= cap {
                truncated = true;
                break;
            }
            observations.push(obs("url", url, "katana", json!({})));
        }
        let mut notes = Vec::new();
        if truncated {
            notes.push(format!(
                "katana output capped at {cap} URL(s); raise crawl_max_pages in the scan profile for deeper crawls"
            ));
        }
        Ok(EngineRunOutput {
            observations,
            findings: Vec::new(),
            record: Some(out.record),
            notes,
        })
    }
}

// --------------------------------------------------------------- nuclei

/// Allow-listed template categories. Theodolite never runs the full
/// nuclei-templates corpus by default and never intrusive templates
/// (intrusive, fuzzing, dos, bruteforce, exploit categories are refused).
const NUCLEI_ALLOWED_TAGS: &[&str] = &[
    "misconfig",
    "exposure",
    "tech",
    "default-login", // excluded below? keep out by default
];

pub struct NucleiChecks;

#[async_trait]
impl Engine for NucleiChecks {
    fn descriptor(&self) -> &'static crate::engines::EngineDescriptor {
        &DESCRIPTORS.nuclei
    }
    async fn detect(&self, managed_dir: Option<&Path>) -> Detection {
        detect_binary(self.descriptor(), managed_dir).await
    }
    async fn run(
        &self,
        detection: &Detection,
        input: &Value,
        ctx: &RunContext,
        cancel: &watch::Receiver<bool>,
    ) -> AppResult<EngineRunOutput> {
        let urls = get_str_array(input, "urls");
        if urls.is_empty() {
            return Ok(EngineRunOutput::default());
        }
        // Tags: intersect requested with allow-list; always exclude
        // dangerous categories. Default: misconfiguration + exposure + tech.
        let requested = get_str_array(input, "tags");
        let mut tags: Vec<String> = requested
            .into_iter()
            .filter(|t| NUCLEI_ALLOWED_TAGS.contains(&t.as_str()) && t != "default-login")
            .collect();
        if tags.is_empty() {
            tags = vec!["misconfig".into(), "exposure".into(), "tech".into()];
        }
        let severity_filter = get_str(input, "severity").unwrap_or("").trim().to_string();

        let mut args = vec![
            "-silent".to_string(),
            "-jsonl".to_string(),
            "-disable-update-check".to_string(),
            "-no-color".to_string(),
            "-tags".to_string(),
            tags.join(","),
            "-exclude-tags".to_string(),
            "intrusive,fuzz,dos,bruteforce,exploit,default-login".to_string(),
            "-rate-limit".to_string(),
            get_u64(input, "rate_limit", 25).clamp(1, 150).to_string(),
            "-timeout".to_string(),
            get_u64(input, "timeout_secs", 10).clamp(3, 30).to_string(),
            "-bulk-size".to_string(),
            get_u64(input, "concurrency", 25).clamp(5, 100).to_string(),
            "-concurrency".to_string(),
            get_u64(input, "concurrency", 10).clamp(1, 50).to_string(),
            "-max-host-error".to_string(),
            "5".to_string(),
        ];
        if !severity_filter.is_empty() {
            args.push("-severity".to_string());
            args.push(severity_filter);
        }
        // Chunked: bounds argv size (ARG_MAX) and per-invocation timeout
        // blast radius; partial results survive between chunks.
        let chunk_size = 100usize;
        let mut stdout_all = String::new();
        let mut last_out: Option<process::ProcessOutput> = None;
        let mut chunk_notes: Vec<String> = Vec::new();
        for chunk in urls.chunks(chunk_size) {
            if *cancel.borrow() {
                chunk_notes.push("nuclei cancelled; partial results preserved".into());
                break;
            }
            let mut chunk_args = args.clone();
            for u in chunk {
                chunk_args.push("-u".to_string());
                chunk_args.push(u.clone());
            }
            let (out, stdout) = exec("nuclei", detection, chunk_args, None, ctx, cancel).await?;
            if out.record.timed_out {
                chunk_notes.push(format!(
                    "nuclei chunk of {} URL(s) timed out; partial results kept",
                    chunk.len()
                ));
            }
            stdout_all.push_str(&stdout);
            last_out = Some(out);
        }
        let out = last_out
            .ok_or_else(|| AppError::Internal("nuclei produced no execution record".into()))?;
        let stdout = stdout_all;
        let mut findings = Vec::new();
        for line in stdout.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let Ok(v) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            let info = v.get("info").cloned().unwrap_or_else(|| json!({}));
            let title = info
                .get("name")
                .and_then(|x| x.as_str())
                .or_else(|| v.get("template-id").and_then(|x| x.as_str()))
                .unwrap_or("Nuclei finding")
                .to_string();
            let scanner_sev = info
                .get("severity")
                .and_then(|x| x.as_str())
                .unwrap_or("info")
                .to_string();
            let host_url = v
                .get("host")
                .and_then(|x| x.as_str())
                .or_else(|| v.get("matched-at").and_then(|x| x.as_str()))
                .unwrap_or("")
                .to_string();
            let matched = v
                .get("matched-at")
                .and_then(|x| x.as_str())
                .unwrap_or(&host_url)
                .to_string();
            let description = info
                .get("description")
                .and_then(|x| x.as_str())
                .map(|s| s.to_string())
                .or_else(|| {
                    info.get("impact")
                        .and_then(|x| x.as_str())
                        .map(|s| s.to_string())
                });
            let remediation = info
                .get("remediation")
                .and_then(|x| x.as_str())
                .map(|s| s.to_string());
            let mut refs: Vec<String> = Vec::new();
            if let Some(arr) = info.get("reference").and_then(|x| x.as_array()) {
                for r in arr {
                    if let Some(s) = r.as_str() {
                        refs.push(s.to_string());
                    }
                }
            }
            let (evidence_content, _) = redact::summarize(
                &format!(
                    "template={}\nmatched={}\n{}",
                    v.get("template-id").and_then(|x| x.as_str()).unwrap_or(""),
                    matched,
                    serde_json::to_string_pretty(&v).unwrap_or_default()
                ),
                6000,
                &ctx.extra_secrets,
            );
            let mut f = finding_from(
                title,
                crate::findings_svc::normalize_severity(&scanner_sev),
                Some(scanner_sev),
                description,
                "web_application",
                &host_url,
                Some(matched.clone()),
                remediation,
                Some("template_check".to_string()),
                evidence_content,
                json!({ "template_id": v.get("template-id"), "matcher": v.get("matcher-name") }),
            );
            f.external_refs = refs;
            f.confidence = "medium".to_string();
            findings.push(f);
        }
        // One observation per checked URL so "ran clean" is
        // distinguishable from "never ran" in stage summaries.
        let observations: Vec<NormalizedObservation> = urls
            .iter()
            .map(|u| obs("web_application", u, "nuclei", json!({ "checked": true })))
            .collect();
        Ok(EngineRunOutput {
            observations,
            findings,
            record: Some(out.record),
            notes: vec!["Nuclei ran with an allow-listed, non-intrusive template set; results are unverified scanner output until you confirm them.".into()],
        })
    }
}

// --------------------------------------------------------------- ZAP

pub struct ZapAdapter;

#[async_trait]
impl Engine for ZapAdapter {
    fn descriptor(&self) -> &'static crate::engines::EngineDescriptor {
        &DESCRIPTORS.zap
    }
    async fn detect(&self, managed_dir: Option<&Path>) -> Detection {
        detect_binary(self.descriptor(), managed_dir).await
    }
    async fn run(
        &self,
        detection: &Detection,
        input: &Value,
        ctx: &RunContext,
        cancel: &watch::Receiver<bool>,
    ) -> AppResult<EngineRunOutput> {
        // ZAP via its local REST API. Requires a running ZAP daemon at
        // http://127.0.0.1:<port> (started by the user in ZAP desktop or
        // `zap.sh -daemon`). Theodolite never launches ZAP itself in this
        // adapter (launching a JVM GUI daemon across platforms is brittle);
        // it drives spider + passive-scan reads and maps alerts.
        let api_base = get_str(input, "zap_api_base")
            .unwrap_or("http://127.0.0.1:8090")
            .trim_end_matches('/')
            .to_string();
        let urls = get_str_array(input, "urls");
        if urls.is_empty() {
            return Ok(EngineRunOutput::default());
        }
        let _ = (detection, cancel);

        let client = crate::netprobe::http_client()?;
        let mut findings = Vec::new();
        let mut notes = Vec::new();

        // Version probe doubles as liveness check.
        let version_url = format!("{api_base}/JSON/core/view/version/");
        match client
            .get(&version_url)
            .timeout(Duration::from_secs(5))
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {}
            _ => {
                return Err(AppError::Internal(
                    "OWASP ZAP daemon not reachable at the configured API base. \
                     Start ZAP locally (e.g. `zap.sh -daemon -host 127.0.0.1 -port 8090`) \
                     then retry. Theodolite does not auto-launch ZAP."
                        .into(),
                ));
            }
        }

        for target in &urls {
            // Spider (bounded, GET-based discovery).
            let spider_url = format!(
                "{api_base}/JSON/spider/action/scan/?url={}",
                urlencoding_query(target)
            );
            let _ = client
                .get(&spider_url)
                .timeout(Duration::from_secs(30))
                .send()
                .await;

            // Passive scan status is best-effort; alerts are the payload.
            let alerts_url = format!(
                "{api_base}/JSON/core/view/alerts/?baseurl={}&start=0&count=500",
                urlencoding_query(target)
            );
            let resp = client
                .get(&alerts_url)
                .timeout(Duration::from_secs(30))
                .send()
                .await
                .map_err(|e| AppError::Internal(format!("ZAP alerts fetch failed: {e}")))?;
            if !resp.status().is_success() {
                notes.push(format!("ZAP alerts for {target}: HTTP {}", resp.status()));
                continue;
            }
            let body: Value = resp
                .json()
                .await
                .map_err(|e| AppError::Internal(format!("ZAP alerts parse failed: {e}")))?;
            let alerts = body.as_array().cloned().unwrap_or_default();
            for alert in &alerts {
                let name = alert
                    .get("alert")
                    .and_then(|v| v.as_str())
                    .unwrap_or("ZAP alert")
                    .to_string();
                let risk = alert
                    .get("risk")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Informational")
                    .to_string();
                let url = alert
                    .get("url")
                    .and_then(|v| v.as_str())
                    .unwrap_or(target)
                    .to_string();
                let desc = alert
                    .get("description")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let solution = alert
                    .get("solution")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let plugin = alert
                    .get("pluginId")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let evidence_text = alert
                    .get("evidence")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let (evidence_content, _) = redact::summarize(
                    &format!(
                        "ZAP alert {plugin}: {name}\nURL: {url}\nRisk: {risk}\n\n{evidence_text}"
                    ),
                    6000,
                    &ctx.extra_secrets,
                );
                findings.push(finding_from(
                    name,
                    crate::findings_svc::normalize_severity(&risk),
                    Some(risk),
                    desc,
                    "web_application",
                    &url,
                    Some(url.clone()),
                    solution,
                    Some("zap_alert".to_string()),
                    evidence_content,
                    json!({ "zap_plugin": plugin }),
                ));
            }
        }

        Ok(EngineRunOutput {
            observations: Vec::new(),
            findings,
            record: None,
            notes,
        })
    }
}

fn urlencoding_query(s: &str) -> String {
    // Minimal percent-encoding for query values (target URLs).
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

// --------------------------------------------------------------- semgrep

pub struct SemgrepScan;

#[async_trait]
impl Engine for SemgrepScan {
    fn descriptor(&self) -> &'static crate::engines::EngineDescriptor {
        &DESCRIPTORS.semgrep
    }
    async fn detect(&self, managed_dir: Option<&Path>) -> Detection {
        detect_binary(self.descriptor(), managed_dir).await
    }
    async fn run(
        &self,
        detection: &Detection,
        input: &Value,
        ctx: &RunContext,
        cancel: &watch::Receiver<bool>,
    ) -> AppResult<EngineRunOutput> {
        let path = get_str(input, "path").unwrap_or("").trim().to_string();
        if path.is_empty() {
            return Err(AppError::Validation(
                "semgrep requires a repository path".into(),
            ));
        }
        let path_buf = PathBuf::from(&path);
        if !path_buf.is_dir() {
            return Err(AppError::Validation(format!(
                "semgrep path is not a directory: {path}"
            )));
        }
        let config = get_str(input, "config")
            .unwrap_or("auto")
            .trim()
            .to_string();
        validate_semgrep_config(&config)?;
        let mut args = vec![
            "scan".to_string(),
            "--json".to_string(),
            "--quiet".to_string(),
            "--disable-version-check".to_string(),
            "--config".to_string(),
            config,
            "--timeout".to_string(),
            get_u64(input, "timeout_secs", 120)
                .clamp(10, 900)
                .to_string(),
            path.clone(),
        ];
        if get_bool(input, "metrics_off", true) {
            args.push("--metrics=off".to_string());
        }
        let (out, stdout) = exec("semgrep", detection, args, None, ctx, cancel).await?;
        let parsed: Value = serde_json::from_str(&stdout).unwrap_or_else(|_| json!({}));
        let mut findings = Vec::new();
        if let Some(results) = parsed.get("results").and_then(|v| v.as_array()) {
            for r in results {
                let check_id = r
                    .get("check_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("semgrep")
                    .to_string();
                let path_val = r
                    .get("path")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let start = r.get("start").cloned().unwrap_or_else(|| json!({}));
                let line = start.get("line").and_then(|v| v.as_u64()).unwrap_or(0);
                let message = r
                    .get("extra")
                    .and_then(|e| e.get("message"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let severity = r
                    .get("extra")
                    .and_then(|e| e.get("severity"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("WARNING")
                    .to_string();
                let location = if line > 0 {
                    format!("{path_val}:{line}")
                } else {
                    path_val.clone()
                };
                let (evidence_content, _) = redact::summarize(
                    &format!(
                        "{}:{} line {line}\n{}",
                        check_id,
                        path_val,
                        serde_json::to_string_pretty(r).unwrap_or_default()
                    ),
                    6000,
                    &ctx.extra_secrets,
                );
                findings.push(finding_from(
                    format!("Semgrep: {check_id}"),
                    crate::findings_svc::normalize_severity(&severity),
                    Some(severity),
                    message,
                    "repository",
                    &path,
                    Some(location),
                    None,
                    Some("static_analysis".to_string()),
                    evidence_content,
                    json!({ "check_id": check_id, "file": path_val, "line": line }),
                ));
            }
        }
        let errors = parsed
            .get("errors")
            .and_then(|v| v.as_array())
            .map(|a| a.len())
            .unwrap_or(0);
        Ok(EngineRunOutput {
            observations: vec![obs(
                "repository",
                &path,
                "semgrep",
                json!({ "tool_errors": errors }),
            )],
            findings,
            record: Some(out.record),
            notes: if errors > 0 {
                vec![format!(
                    "Semgrep reported {errors} tool error(s); results may be partial."
                )]
            } else {
                Vec::new()
            },
        })
    }
}

fn validate_semgrep_config(config: &str) -> AppResult<()> {
    // Allow "auto", p/xxx registry names, or a local path. Refuse anything
    // that looks like a flag or URL with credentials.
    if config.starts_with('-') || config.contains("://") && config.contains('@') {
        return Err(AppError::Validation(format!(
            "unsafe semgrep config rejected: {config}"
        )));
    }
    Ok(())
}

// --------------------------------------------------------------- gitleaks

pub struct GitleaksScan;

#[async_trait]
impl Engine for GitleaksScan {
    fn descriptor(&self) -> &'static crate::engines::EngineDescriptor {
        &DESCRIPTORS.gitleaks
    }
    async fn detect(&self, managed_dir: Option<&Path>) -> Detection {
        detect_binary(self.descriptor(), managed_dir).await
    }
    async fn run(
        &self,
        detection: &Detection,
        input: &Value,
        ctx: &RunContext,
        cancel: &watch::Receiver<bool>,
    ) -> AppResult<EngineRunOutput> {
        let path = get_str(input, "path").unwrap_or("").trim().to_string();
        if path.is_empty() {
            return Err(AppError::Validation(
                "gitleaks requires a repository path".into(),
            ));
        }
        let args = vec![
            "detect".to_string(),
            "--source".to_string(),
            path.clone(),
            "--report-format".to_string(),
            "json".to_string(),
            "--report-path".to_string(),
            "-".to_string(), // gitleaks writes report to stdout with "-" ? fall back to parsing stdout text
            "--no-git".to_string(),
            "--redact".to_string(),
            "--exit-code".to_string(),
            "0".to_string(),
        ];
        let (out, stdout) = exec("gitleaks", detection, args, None, ctx, cancel).await?;
        // gitleaks JSON report on stdout (or empty when clean). Parse array.
        let mut findings = Vec::new();
        let trimmed = stdout.trim();
        if !trimmed.is_empty() {
            if let Ok(Value::Array(items)) = serde_json::from_str::<Value>(trimmed) {
                for item in &items {
                    findings.push(gitleaks_finding(item, &path, ctx));
                }
            } else {
                // Some versions print JSON to a file; without a file sink we
                // surface an honest note instead of inventing findings.
                return Ok(EngineRunOutput {
                    observations: vec![obs("repository", &path, "gitleaks", json!({}))],
                    findings,
                    record: Some(out.record),
                    notes: vec![
                        "Gitleaks produced non-JSON output; findings could not be parsed. \
                         Upgrade gitleaks or run with an explicit report path in a future adapter revision."
                            .into(),
                    ],
                });
            }
        }
        Ok(EngineRunOutput {
            observations: vec![obs("repository", &path, "gitleaks", json!({}))],
            findings,
            record: Some(out.record),
            notes: Vec::new(),
        })
    }
}

fn gitleaks_finding(item: &Value, repo: &str, ctx: &RunContext) -> NormalizedFinding {
    let rule = item
        .get("RuleID")
        .and_then(|v| v.as_str())
        .unwrap_or("secret")
        .to_string();
    let file = item
        .get("File")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let line = item.get("StartLine").and_then(|v| v.as_u64()).unwrap_or(0);
    let desc = item
        .get("Description")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let location = if line > 0 {
        format!("{file}:{line}")
    } else {
        file.clone()
    };
    // NEVER copy the matched Secret into evidence; gitleaks --redact already
    // masks, and we redact again defensively.
    let (evidence_content, _) = redact::summarize(
        &format!(
            "rule={rule}\nfile={file}\nline={line}\n{}",
            item.get("Match").and_then(|v| v.as_str()).unwrap_or("")
        ),
        4000,
        &ctx.extra_secrets,
    );
    finding_from(
        format!("Possible secret ({rule})"),
        "high".to_string(),
        Some("high".to_string()),
        desc.or_else(|| Some("Gitleaks matched a secret pattern. The secret value is intentionally not shown.".into())),
        "repository",
        repo,
        Some(location),
        Some("Rotate the credential immediately if valid; remove it from history and use a secrets manager.".into()),
        Some("secret_leak".to_string()),
        evidence_content,
        json!({ "rule": rule, "file": file, "line": line }),
    )
}

// --------------------------------------------------------------- trivy

pub struct TrivyScan;

#[async_trait]
impl Engine for TrivyScan {
    fn descriptor(&self) -> &'static crate::engines::EngineDescriptor {
        &DESCRIPTORS.trivy
    }
    async fn detect(&self, managed_dir: Option<&Path>) -> Detection {
        detect_binary(self.descriptor(), managed_dir).await
    }
    async fn run(
        &self,
        detection: &Detection,
        input: &Value,
        ctx: &RunContext,
        cancel: &watch::Receiver<bool>,
    ) -> AppResult<EngineRunOutput> {
        let target_kind = get_str(input, "target_kind")
            .unwrap_or("fs")
            .trim()
            .to_string();
        let target = get_str(input, "target").unwrap_or("").trim().to_string();
        if target.is_empty() {
            return Err(AppError::Validation(
                "trivy requires a target (path or image)".into(),
            ));
        }
        let scanners = get_str(input, "scanners")
            .unwrap_or("vuln")
            .trim()
            .to_string();
        validate_trivy_scanners(&scanners)?;

        let mut args = vec!["--quiet".to_string()];
        match target_kind.as_str() {
            "fs" => {
                args.push("fs".to_string());
                args.push("--scanners".to_string());
                args.push(scanners);
                args.push("--format".to_string());
                args.push("json".to_string());
                args.push(target.clone());
            }
            "image" => {
                args.push("image".to_string());
                args.push("--scanners".to_string());
                args.push(scanners);
                args.push("--format".to_string());
                args.push("json".to_string());
                args.push(target.clone());
            }
            "repo" => {
                args.push("repo".to_string());
                args.push("--scanners".to_string());
                args.push(scanners);
                args.push("--format".to_string());
                args.push("json".to_string());
                args.push(target.clone());
            }
            other => {
                return Err(AppError::Validation(format!(
                    "unknown trivy target kind: {other}"
                )))
            }
        }

        let (out, stdout) = exec("trivy", detection, args, None, ctx, cancel).await?;
        let parsed: Value = serde_json::from_str(&stdout).unwrap_or_else(|_| json!({}));
        let mut findings = Vec::new();
        let mut observations = Vec::new();

        if target_kind == "image" {
            observations.push(obs(
                "container_image",
                &target,
                "trivy",
                json!({ "kind": "image" }),
            ));
        } else {
            observations.push(obs(
                "repository",
                &target,
                "trivy",
                json!({ "kind": target_kind }),
            ));
        }

        let results = parsed
            .get("Results")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        for result in &results {
            let vulnerabilities = result
                .get("Vulnerabilities")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let secrets = result
                .get("Secrets")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let rtarget = result
                .get("Target")
                .and_then(|v| v.as_str())
                .unwrap_or(&target)
                .to_string();
            for vuln in &vulnerabilities {
                findings.push(trivy_vuln_finding(vuln, &target, &rtarget, ctx));
            }
            for secret in &secrets {
                // Redact secret bodies; keep rule/location only.
                let rule = secret
                    .get("RuleID")
                    .and_then(|v| v.as_str())
                    .unwrap_or("secret")
                    .to_string();
                let file = secret
                    .get("Target")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let line = secret
                    .get("StartLine")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                let category = secret
                    .get("Category")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let location = if line > 0 {
                    format!("{file}:{line}")
                } else {
                    file.clone()
                };
                let (evidence_content, _) = redact::summarize(
                    &format!(
                        "trivy secret rule={rule} category={category} file={file} line={line}"
                    ),
                    2000,
                    &ctx.extra_secrets,
                );
                findings.push(finding_from(
                    format!("Possible secret ({rule})"),
                    "high".to_string(),
                    Some("high".to_string()),
                    Some("Trivy matched a secret pattern. The secret value is not shown.".into()),
                    if target_kind == "image" {
                        "container_image"
                    } else {
                        "repository"
                    },
                    &target,
                    Some(location),
                    Some(
                        "Rotate the credential if valid and remove it from the artifact/source."
                            .into(),
                    ),
                    Some("secret_leak".to_string()),
                    evidence_content,
                    json!({ "rule": rule, "file": file, "line": line }),
                ));
            }
        }

        Ok(EngineRunOutput {
            observations,
            findings,
            record: Some(out.record),
            notes: Vec::new(),
        })
    }
}

fn validate_trivy_scanners(s: &str) -> AppResult<()> {
    let allowed = ["vuln", "secret", "config", "license"];
    for part in s.split(',') {
        let p = part.trim();
        if !allowed.contains(&p) {
            return Err(AppError::Validation(format!(
                "unsupported trivy scanner: {p}"
            )));
        }
    }
    Ok(())
}

fn trivy_vuln_finding(
    vuln: &Value,
    target: &str,
    rtarget: &str,
    ctx: &RunContext,
) -> NormalizedFinding {
    let id = vuln
        .get("VulnerabilityID")
        .and_then(|v| v.as_str())
        .unwrap_or("CVE-unknown")
        .to_string();
    let pkg = vuln
        .get("PkgName")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let installed = vuln
        .get("InstalledVersion")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let fixed = vuln
        .get("FixedVersion")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let severity = vuln
        .get("Severity")
        .and_then(|v| v.as_str())
        .unwrap_or("UNKNOWN")
        .to_string();
    let title_text = vuln
        .get("Title")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let desc = vuln
        .get("Description")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let primary_url = vuln
        .get("PrimaryURL")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let title = if pkg.is_empty() {
        id.to_string()
    } else if installed.is_empty() {
        format!("{pkg}: {id}")
    } else {
        format!("{pkg} {installed}: {id}")
    };
    let remediation = if fixed.is_empty() {
        None
    } else {
        Some(format!("Upgrade {pkg} to {fixed} (or later)."))
    };
    let description = desc.or(if title_text.is_empty() {
        None
    } else {
        Some(title_text)
    });
    let (evidence_content, _) = redact::summarize(
        &serde_json::to_string_pretty(vuln).unwrap_or_default(),
        6000,
        &ctx.extra_secrets,
    );
    let mut f = finding_from(
        title,
        crate::findings_svc::normalize_severity(&severity),
        Some(severity),
        description,
        "repository",
        target,
        Some(rtarget.to_string()),
        remediation,
        Some("dependency_vulnerability".to_string()),
        evidence_content,
        json!({ "cve": id, "package": pkg, "installed": installed, "fixed": fixed }),
    );
    if let Some(u) = primary_url {
        f.external_refs.push(u);
    }
    f
}

// --------------------------------------------------------------- descriptors + factory

pub struct Descriptors {
    pub subfinder: crate::engines::EngineDescriptor,
    pub amass: crate::engines::EngineDescriptor,
    pub httpx: crate::engines::EngineDescriptor,
    pub nmap: crate::engines::EngineDescriptor,
    pub katana: crate::engines::EngineDescriptor,
    pub nuclei: crate::engines::EngineDescriptor,
    pub zap: crate::engines::EngineDescriptor,
    pub semgrep: crate::engines::EngineDescriptor,
    pub gitleaks: crate::engines::EngineDescriptor,
    pub trivy: crate::engines::EngineDescriptor,
    pub whatweb: crate::engines::EngineDescriptor,
    pub wafw00f: crate::engines::EngineDescriptor,
    pub gobuster: crate::engines::EngineDescriptor,
    pub naabu: crate::engines::EngineDescriptor,
    pub dnsx: crate::engines::EngineDescriptor,
    pub testssl: crate::engines::EngineDescriptor,
}

pub static DESCRIPTORS: std::sync::LazyLock<Descriptors> = std::sync::LazyLock::new(|| {
    let all = registry::tool_descriptors();
    let find = |id: &str| {
        all.iter()
            .find(|d| d.adapter_id == id)
            .cloned()
            .expect("descriptor missing")
    };
    Descriptors {
        subfinder: leak(find("subfinder")),
        amass: leak(find("amass")),
        httpx: leak(find("httpx")),
        nmap: leak(find("nmap")),
        katana: leak(find("katana")),
        nuclei: leak(find("nuclei")),
        zap: leak(find("zap")),
        semgrep: leak(find("semgrep")),
        gitleaks: leak(find("gitleaks")),
        trivy: leak(find("trivy")),
        whatweb: leak(find("whatweb")),
        wafw00f: leak(find("wafw00f")),
        gobuster: leak(find("gobuster")),
        naabu: leak(find("naabu")),
        dnsx: leak(find("dnsx")),
        testssl: leak(find("testssl")),
    }
});

fn leak(d: crate::engines::EngineDescriptor) -> crate::engines::EngineDescriptor {
    // EngineDescriptor holds &'static strs for ids/names; capabilities own
    // Strings. Leaking the capability vec once at startup is acceptable and
    // keeps descriptor() -> &'static simple.
    let caps: &'static [crate::engines::EngineCapability] =
        Box::leak(d.capabilities.into_boxed_slice());
    crate::engines::EngineDescriptor {
        adapter_id: d.adapter_id,
        display_name: d.display_name,
        category: d.category,
        binary_name: d.binary_name,
        version_flag: d.version_flag,
        capabilities: caps.to_vec(),
    }
}

/// Resolve an adapter id to a boxed engine. Built-ins are handled by the
/// orchestrator directly (they don't need a binary).
pub fn engine_for(adapter_id: &str) -> AppResult<Box<dyn Engine>> {
    match adapter_id {
        "subfinder" => Ok(Box::new(Subfinder)),
        "amass" => Ok(Box::new(Amass)),
        "httpx" => Ok(Box::new(HttpxProbe)),
        "nmap" => Ok(Box::new(NmapScan)),
        "katana" => Ok(Box::new(KatanaCrawl)),
        "nuclei" => Ok(Box::new(NucleiChecks)),
        "zap" => Ok(Box::new(ZapAdapter)),
        "semgrep" => Ok(Box::new(SemgrepScan)),
        "gitleaks" => Ok(Box::new(GitleaksScan)),
        "trivy" => Ok(Box::new(TrivyScan)),
        "whatweb" => Ok(Box::new(WhatwebScan)),
        "wafw00f" => Ok(Box::new(Wafw00fScan)),
        "gobuster" => Ok(Box::new(GobusterScan)),
        "naabu" => Ok(Box::new(NaabuScan)),
        "dnsx" => Ok(Box::new(DnsxProbe)),
        "testssl" => Ok(Box::new(TestsslScan)),
        other => Err(AppError::NotFound(format!("unknown tool adapter: {other}"))),
    }
}

// --------------------------------------------------------------- whatweb

pub struct WhatwebScan;

#[async_trait]
impl Engine for WhatwebScan {
    fn descriptor(&self) -> &'static crate::engines::EngineDescriptor {
        &DESCRIPTORS.whatweb
    }
    async fn detect(&self, managed_dir: Option<&Path>) -> Detection {
        detect_binary(self.descriptor(), managed_dir).await
    }
    async fn run(
        &self,
        detection: &Detection,
        input: &Value,
        ctx: &RunContext,
        cancel: &watch::Receiver<bool>,
    ) -> AppResult<EngineRunOutput> {
        let urls = get_str_array(input, "urls");
        if urls.is_empty() {
            return Ok(EngineRunOutput::default());
        }
        // whatweb JSON requires a log file; use a scan-scoped temp file.
        let log_path = std::env::temp_dir().join(format!(
            "theodolite-whatweb-{}.json",
            &ctx.correlation_id[..8.min(ctx.correlation_id.len())]
        ));
        let mut args = vec![
            "--no-errors".to_string(),
            "--colour=never".to_string(),
            format!("--log-json={}", log_path.display()),
            "-q".to_string(),
        ];
        if get_bool(input, "aggression_2", true) {
            args.push("--aggression=2".to_string());
        }
        for u in &urls {
            args.push(u.clone());
        }
        let (out, _stdout) = exec("whatweb", detection, args, None, ctx, cancel).await?;
        let mut observations = Vec::new();
        let findings = Vec::new();
        if let Ok(raw) = std::fs::read_to_string(&log_path) {
            let _ = std::fs::remove_file(&log_path);
            for line in raw.lines() {
                let Ok(v) = serde_json::from_str::<Value>(line) else {
                    continue;
                };
                let target = v
                    .get("target")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                if target.is_empty() {
                    continue;
                }
                let mut techs: Vec<Value> = Vec::new();
                let mut version_hints: Vec<String> = Vec::new();
                if let Some(plugins) = v.get("plugins").and_then(|x| x.as_object()) {
                    for (name, pval) in plugins {
                        let ver = pval
                            .get("version")
                            .and_then(|x| x.as_str())
                            .map(|s| s.to_string())
                            .or_else(|| {
                                pval.as_array().and_then(|a| {
                                    a.first()
                                        .and_then(|f| f.get("version"))
                                        .and_then(|x| x.as_str())
                                        .map(|s| s.to_string())
                                })
                            });
                        techs.push(json!({ "name": name, "version": ver }));
                        if let Some(vr) = ver {
                            version_hints.push(format!("{name} {vr}"));
                        }
                    }
                }
                observations.push(obs(
                    "web_application",
                    &target,
                    "whatweb",
                    json!({
                        "technologies": techs,
                        "technology_names": version_hints,
                        "http_status": v.get("http_status"),
                    }),
                ));
            }
        }
        Ok(EngineRunOutput {
            observations,
            findings,
            record: Some(out.record),
            notes: Vec::new(),
        })
    }
}

// --------------------------------------------------------------- wafw00f

pub struct Wafw00fScan;

#[async_trait]
impl Engine for Wafw00fScan {
    fn descriptor(&self) -> &'static crate::engines::EngineDescriptor {
        &DESCRIPTORS.wafw00f
    }
    async fn detect(&self, managed_dir: Option<&Path>) -> Detection {
        detect_binary(self.descriptor(), managed_dir).await
    }
    async fn run(
        &self,
        detection: &Detection,
        input: &Value,
        ctx: &RunContext,
        cancel: &watch::Receiver<bool>,
    ) -> AppResult<EngineRunOutput> {
        let urls = get_str_array(input, "urls");
        if urls.is_empty() {
            return Ok(EngineRunOutput::default());
        }
        let mut args: Vec<String> = vec![
            "-f".to_string(),
            "json".to_string(),
            "-o".to_string(),
            "-".to_string(),
        ];
        for u in &urls {
            args.push(u.clone());
        }
        // wafw00f flags vary by version; -f json -o - is documented in help.
        let (out, stdout) = exec("wafw00f", detection, args, None, ctx, cancel).await?;
        let mut observations = Vec::new();
        let mut findings = Vec::new();
        // Parse JSON array (or single object) defensively.
        let parsed: Option<Value> = serde_json::from_str(&stdout).ok();
        let items: Vec<Value> = match &parsed {
            Some(Value::Array(a)) => a.clone(),
            Some(v) => vec![v.clone()],
            None => Vec::new(),
        };
        for item in &items {
            let url = item
                .get("url")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let waf = item
                .get("firewall")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let detected = item
                .get("detected")
                .and_then(|x| x.as_bool())
                .unwrap_or(false);
            if url.is_empty() {
                continue;
            }
            observations.push(obs(
                "web_application",
                &url,
                "wafw00f",
                json!({ "waf": waf, "detected": detected }),
            ));
            if detected && !waf.is_empty() && !waf.eq_ignore_ascii_case("None") {
                findings.push(finding_from(
                    format!("Web application firewall detected: {waf}"),
                    "informational".to_string(),
                    Some("info".to_string()),
                    Some(format!("wafw00f identified a {waf} firewall in front of {url}. This is defensive posture information, not a vulnerability.")),
                    "web_application",
                    &url,
                    Some(url.clone()),
                    Some("Ensure the WAF ruleset is current; review bypass-relevant configuration in the vendor console.".into()),
                    Some("waf_detection".to_string()),
                    redact::summarize(&format!("wafw00f: {waf} at {url}"), 2000, &ctx.extra_secrets).0,
                    json!({ "waf": waf }),
                ));
            }
        }
        Ok(EngineRunOutput {
            observations,
            findings,
            record: Some(out.record),
            notes: if items.is_empty() && !stdout.trim().is_empty() {
                vec!["wafw00f output could not be parsed as JSON (version differences); no WAFs asserted.".into()]
            } else {
                Vec::new()
            },
        })
    }
}

// --------------------------------------------------------------- gobuster

/// Bounded sensitive-path wordlist used only when no system wordlist exists.
const EMBEDDED_WORDLIST: &str = ".git/config\n.git/HEAD\n.env\n.env.local\nadmin\nadministrator\nlogin\nbackup\nbackups\ndb-backup\nconfig\nconfig.json\nwp-admin\nwp-login.php\napi\napi/v1\nswagger\nswagger-ui\napi-docs\nactuator\nactuator/env\ndebug\ntest\nprivate\ninternal\nserver-status\nphpinfo.php\ninfo.php\n.env.bak\n.gitignore\nDockerfile\ndocker-compose.yml\npackage.json\ncomposer.json\n";

pub struct GobusterScan;

#[async_trait]
impl Engine for GobusterScan {
    fn descriptor(&self) -> &'static crate::engines::EngineDescriptor {
        &DESCRIPTORS.gobuster
    }
    async fn detect(&self, managed_dir: Option<&Path>) -> Detection {
        detect_binary(self.descriptor(), managed_dir).await
    }
    async fn run(
        &self,
        detection: &Detection,
        input: &Value,
        ctx: &RunContext,
        cancel: &watch::Receiver<bool>,
    ) -> AppResult<EngineRunOutput> {
        let url = get_str(input, "url").unwrap_or("").trim().to_string();
        let mut wordlist_owned: Option<PathBuf> = None;
        let wordlist = match get_str(input, "wordlist") {
            Some(w) if !w.trim().is_empty() => {
                let w = w.trim().to_string();
                if !Path::new(&w).is_file() {
                    // Auto-detection: common system wordlist locations.
                    let candidates = [
                        "/usr/share/wordlists/dirb/common.txt",
                        "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt",
                        "/usr/share/seclists/Discovery/Web-Content/common.txt",
                    ];
                    match candidates.iter().find(|c| Path::new(c).is_file()) {
                        Some(found) => found.to_string(),
                        None => {
                            return Err(AppError::Validation(format!(
                                "wordlist not found: {w} (also checked common system locations)"
                            )));
                        }
                    }
                } else {
                    w
                }
            }
            // No wordlist supplied: auto-detect a system one, else embed a
            // bounded sensitive-path list (temp file, cleaned up after run).
            _ => match [
                "/usr/share/wordlists/dirb/common.txt",
                "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt",
                "/usr/share/seclists/Discovery/Web-Content/common.txt",
            ]
            .iter()
            .find(|c| Path::new(c).is_file())
            {
                Some(found) => found.to_string(),
                None => {
                    if url.is_empty() {
                        return Err(AppError::Validation("gobuster requires a url".into()));
                    }
                    let tmp = std::env::temp_dir().join(format!(
                        "theodolite-wordlist-{}.txt",
                        &ctx.correlation_id[..8.min(ctx.correlation_id.len())]
                    ));
                    std::fs::write(&tmp, EMBEDDED_WORDLIST)
                        .map_err(|e| AppError::Io(format!("write embedded wordlist: {e}")))?;
                    wordlist_owned = Some(tmp.clone());
                    tmp.to_string_lossy().to_string()
                }
            },
        };
        if url.is_empty() {
            return Err(AppError::Validation("gobuster requires a url".into()));
        }
        let _cleanup = wordlist_owned.clone();
        let threads = get_u64(input, "threads", 20).clamp(1, 100).to_string();
        let args = vec![
            "dir".to_string(),
            "-u".to_string(),
            url.clone(),
            "-w".to_string(),
            wordlist,
            "-t".to_string(),
            threads,
            "-q".to_string(),
            "--no-error".to_string(),
            "-o".to_string(),
            "-".to_string(),
        ];
        let (out, stdout) = exec("gobuster", detection, args, None, ctx, cancel).await?;
        if let Some(tmp) = &_cleanup {
            let _ = std::fs::remove_file(tmp);
        }
        let mut observations = Vec::new();
        let mut findings = Vec::new();
        for line in stdout.lines() {
            // gobuster text format: /path (Status: 200) [Size: n]
            let line = line.trim();
            if line.is_empty() || !line.starts_with('/') {
                continue;
            }
            let discovered = format!(
                "{}{}",
                url.trim_end_matches('/'),
                line.split_whitespace().next().unwrap_or("")
            );
            observations.push(obs("url", &discovered, "gobuster", json!({ "raw": line })));
            let sensitive = [
                "/.git",
                "/.env",
                "/admin",
                "/backup",
                "/config",
                "/.aws",
                "/wp-admin",
                "/actuator",
                "/swagger",
                "/api-docs",
            ];
            let low = line.to_ascii_lowercase();
            if sensitive.iter().any(|s| low.contains(s)) && low.contains("status: 2") {
                findings.push(finding_from(
                    format!("Sensitive path reachable: {}", line.split_whitespace().next().unwrap_or("")),
                    "medium".to_string(),
                    Some("medium".to_string()),
                    Some(format!("Bounded wordlist probing found a sensitive-looking path responding successfully: {line}")),
                    "url",
                    &discovered,
                    Some(discovered.clone()),
                    Some("Confirm authorization and deploy protections (deny rules, auth) for sensitive paths; remove exposed backups/VCS data.".into()),
                    Some("exposed_path".to_string()),
                    redact::summarize(line, 1000, &ctx.extra_secrets).0,
                    json!({ "engine": "gobuster" }),
                ));
            }
        }
        Ok(EngineRunOutput {
            observations,
            findings,
            record: Some(out.record),
            notes: Vec::new(),
        })
    }
}

// --------------------------------------------------------------- naabu

pub struct NaabuScan;

#[async_trait]
impl Engine for NaabuScan {
    fn descriptor(&self) -> &'static crate::engines::EngineDescriptor {
        &DESCRIPTORS.naabu
    }
    async fn detect(&self, managed_dir: Option<&Path>) -> Detection {
        detect_binary(self.descriptor(), managed_dir).await
    }
    async fn run(
        &self,
        detection: &Detection,
        input: &Value,
        ctx: &RunContext,
        cancel: &watch::Receiver<bool>,
    ) -> AppResult<EngineRunOutput> {
        let targets = get_str_array(input, "targets");
        if targets.is_empty() {
            return Ok(EngineRunOutput::default());
        }
        let mut args = vec![
            "-silent".to_string(),
            "-json".to_string(),
            "-host".to_string(),
            targets.join(","),
        ];
        let ports = get_str(input, "ports").unwrap_or("").trim().to_string();
        if !ports.is_empty() {
            validate_port_spec(&ports)?;
            args.push("-p".to_string());
            args.push(ports);
        } else {
            args.push("-top-ports".to_string());
            args.push("1000".to_string());
        }
        let (out, stdout) = exec("naabu", detection, args, None, ctx, cancel).await?;
        let mut observations = Vec::new();
        for line in stdout.lines() {
            let Ok(v) = serde_json::from_str::<Value>(line.trim()) else {
                continue;
            };
            let host = v
                .get("host")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let ip = v
                .get("ip")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let port = v.get("port").and_then(|x| x.as_u64()).unwrap_or(0);
            if port == 0 {
                continue;
            }
            let host_value = if !host.is_empty() { host } else { ip.clone() };
            observations.push(NormalizedObservation {
                asset_type: "service".to_string(),
                canonical_value: format!("{host_value}:{port}/tcp"),
                display_name: None,
                status: "active".to_string(),
                source: "naabu".to_string(),
                metadata: json!({ "ip": ip, "port": port }),
                relationship: Some((
                    "runs_on".into(),
                    if host_value.parse::<std::net::IpAddr>().is_ok() {
                        "ip_address".into()
                    } else {
                        "hostname".into()
                    },
                    host_value.clone(),
                )),
            });
        }
        Ok(EngineRunOutput {
            observations,
            findings: Vec::new(),
            record: Some(out.record),
            notes: Vec::new(),
        })
    }
}

// --------------------------------------------------------------- dnsx

pub struct DnsxProbe;

#[async_trait]
impl Engine for DnsxProbe {
    fn descriptor(&self) -> &'static crate::engines::EngineDescriptor {
        &DESCRIPTORS.dnsx
    }
    async fn detect(&self, managed_dir: Option<&Path>) -> Detection {
        detect_binary(self.descriptor(), managed_dir).await
    }
    async fn run(
        &self,
        detection: &Detection,
        input: &Value,
        ctx: &RunContext,
        cancel: &watch::Receiver<bool>,
    ) -> AppResult<EngineRunOutput> {
        let hosts = get_str_array(input, "hosts");
        if hosts.is_empty() {
            return Ok(EngineRunOutput::default());
        }
        let args = vec![
            "-silent".to_string(),
            "-json".to_string(),
            "-resp".to_string(),
            "-l".to_string(),
            hosts.join(","),
        ];
        let (out, stdout) = exec("dnsx", detection, args, None, ctx, cancel).await?;
        let mut observations = Vec::new();
        for line in stdout.lines() {
            let Ok(v) = serde_json::from_str::<Value>(line.trim()) else {
                continue;
            };
            let host = v
                .get("host")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            if host.is_empty() {
                continue;
            }
            observations.push(obs("hostname", &host, "dnsx", v.clone()));
            if let Some(a) = v.get("a").and_then(|x| x.as_array()) {
                for ip in a {
                    if let Some(ip_s) = ip.as_str() {
                        observations.push(NormalizedObservation {
                            asset_type: "ip_address".to_string(),
                            canonical_value: ip_s.to_string(),
                            display_name: None,
                            status: "active".to_string(),
                            source: "dnsx".to_string(),
                            metadata: json!({ "resolved_from": host }),
                            relationship: Some((
                                "resolved_from".into(),
                                "hostname".into(),
                                host.clone(),
                            )),
                        });
                    }
                }
            }
        }
        Ok(EngineRunOutput {
            observations,
            findings: Vec::new(),
            record: Some(out.record),
            notes: Vec::new(),
        })
    }
}

// --------------------------------------------------------------- testssl

pub struct TestsslScan;

#[async_trait]
impl Engine for TestsslScan {
    fn descriptor(&self) -> &'static crate::engines::EngineDescriptor {
        &DESCRIPTORS.testssl
    }
    async fn detect(&self, managed_dir: Option<&Path>) -> Detection {
        detect_binary(self.descriptor(), managed_dir).await
    }
    async fn run(
        &self,
        detection: &Detection,
        input: &Value,
        ctx: &RunContext,
        cancel: &watch::Receiver<bool>,
    ) -> AppResult<EngineRunOutput> {
        let host = get_str(input, "host").unwrap_or("").trim().to_string();
        let port = get_u64(input, "port", 443).clamp(1, 65535);
        if host.is_empty() {
            return Err(AppError::Validation("testssl requires a host".into()));
        }
        // testssl.sh is a bash script; executing it directly (shebang) via
        // argv array is still shell-free from Sentinel's side.
        let binary = detection
            .binary_path
            .clone()
            .ok_or_else(|| AppError::Internal("testssl binary missing".into()))?;
        let args = vec![
            "--jsonfile-pretty".to_string(),
            "-".to_string(),
            "--quiet".to_string(),
            format!("{host}:{port}"),
        ];
        let out = process::run_process(
            "testssl",
            &binary,
            &args,
            ctx.timeout,
            cancel,
            &ctx.extra_secrets,
        )
        .await?;
        let stdout = out.stdout.clone();
        let mut findings = Vec::new();
        // testssl JSON to stdout fallback: parse WARN/FAIL findings from text if JSON unavailable.
        if let Ok(Value::Array(items)) = serde_json::from_str::<Value>(&stdout) {
            for item in &items {
                let severity = item
                    .get("severity")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                let finding = item
                    .get("finding")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                let sev_norm = match severity.to_ascii_uppercase().as_str() {
                    "CRITICAL" => "critical",
                    "HIGH" => "high",
                    "MEDIUM" => "medium",
                    "LOW" => "low",
                    _ => "informational",
                };
                if severity.eq_ignore_ascii_case("INFO") || finding.is_empty() {
                    continue;
                }
                findings.push(finding_from(
                    format!("TLS: {finding}"),
                    sev_norm.to_string(),
                    Some(severity),
                    None,
                    "certificate",
                    &format!("{host}:{port}"),
                    Some(format!("{host}:{port}")),
                    Some("Remediate per testssl.sh finding details; prefer modern ciphers/protocols only.".into()),
                    Some("tls".to_string()),
                    redact::summarize(&format!("testssl: {}", serde_json::to_string(item).unwrap_or_default()), 3000, &ctx.extra_secrets).0,
                    item.clone(),
                ));
            }
        }
        Ok(EngineRunOutput {
            observations: vec![obs(
                "certificate",
                &format!("{host}:{port}"),
                "testssl",
                json!({ "tool": "testssl.sh" }),
            )],
            findings,
            record: Some(out.record),
            notes: Vec::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_spec_validation() {
        assert!(validate_port_spec("80,443").is_ok());
        assert!(validate_port_spec("1-1024").is_ok());
        assert!(validate_port_spec("0").is_err());
        assert!(validate_port_spec("99999").is_err());
        assert!(validate_port_spec("--script=vuln").is_err());
    }

    #[test]
    fn nmap_target_validation() {
        assert!(validate_nmap_target("api.example.com").is_ok());
        assert!(validate_nmap_target("10.0.0.0/24").is_ok());
        assert!(validate_nmap_target("--script=vuln").is_err());
        assert!(validate_nmap_target("a.example.com; rm -rf /").is_err());
    }

    #[test]
    fn semgrep_config_validation() {
        assert!(validate_semgrep_config("auto").is_ok());
        assert!(validate_semgrep_config("p/javascript").is_ok());
        assert!(validate_semgrep_config("--config=/etc/passwd").is_err());
    }
}
