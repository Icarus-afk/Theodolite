//! Engine registry: descriptors for every supported external tool, detection
//! fan-out, and the built-in (in-process) probe names used by scan profiles.
//!
//! Adapters are constructed lazily in `crate::engines::adapters`. The registry
//! keeps *metadata* here so the Tool Manager can list engines even before any
//! adapter code runs, and so services can resolve an adapter id to its
//! descriptor without instantiating engines.

use std::path::Path;
use std::time::Duration;

use crate::engines::process;
use crate::engines::{Detection, EngineCapability, EngineDescriptor, ToolSource, ToolStatus};

/// All external tools Theodolite knows how to drive (PRD §6.10).
pub fn tool_descriptors() -> Vec<EngineDescriptor> {
    vec![
        EngineDescriptor {
            adapter_id: "subfinder",
            display_name: "Subfinder",
            category: "subdomain_discovery",
            binary_name: "subfinder",
            version_flag: "-version",
            capabilities: vec![cap(
                "passive_subdomains",
                "Passive subdomain enumeration",
                "Collects subdomains from public passive sources for a domain.",
            )],
        },
        EngineDescriptor {
            adapter_id: "amass",
            display_name: "Amass",
            category: "subdomain_discovery",
            binary_name: "amass",
            version_flag: "-version",
            capabilities: vec![cap(
                "passive_subdomains",
                "Passive subdomain enumeration",
                "OWASP Amass passive enumeration (enum -passive).",
            )],
        },
        EngineDescriptor {
            adapter_id: "httpx",
            display_name: "Httpx",
            category: "http_probing",
            binary_name: "httpx",
            version_flag: "-version",
            capabilities: vec![cap(
                "http_probe",
                "HTTP/HTTPS probing",
                "Probes URLs/hosts and reports status, title, tech, TLS.",
            )],
        },
        EngineDescriptor {
            adapter_id: "nmap",
            display_name: "Nmap",
            category: "port_discovery",
            binary_name: "nmap",
            version_flag: "--version",
            capabilities: vec![cap(
                "port_service_scan",
                "Port & service discovery",
                "TCP connect scan with service/version detection (no vuln scripts).",
            )],
        },
        EngineDescriptor {
            adapter_id: "katana",
            display_name: "Katana",
            category: "web_crawling",
            binary_name: "katana",
            version_flag: "-version",
            capabilities: vec![cap(
                "web_crawl",
                "Web crawling",
                "Crawls in-scope web applications for endpoints (GET only).",
            )],
        },
        EngineDescriptor {
            adapter_id: "nuclei",
            display_name: "Nuclei",
            category: "template_checks",
            binary_name: "nuclei",
            version_flag: "-version",
            capabilities: vec![cap(
                "template_checks",
                "Template-based checks",
                "Runs allow-listed, non-intrusive Nuclei templates.",
            )],
        },
        EngineDescriptor {
            adapter_id: "whatweb",
            display_name: "WhatWeb",
            category: "technology_fingerprinting",
            binary_name: "whatweb",
            version_flag: "--version",
            capabilities: vec![cap(
                "tech_fingerprint",
                "Technology fingerprinting",
                "Identifies CMS, frameworks, servers, and versions (plugins).",
            )],
        },
        EngineDescriptor {
            adapter_id: "wafw00f",
            display_name: "WAFW00F",
            category: "waf_detection",
            binary_name: "wafw00f",
            version_flag: "--version",
            capabilities: vec![cap(
                "waf_detection",
                "WAF detection",
                "Identifies web application firewalls in front of targets.",
            )],
        },
        EngineDescriptor {
            adapter_id: "gobuster",
            display_name: "Gobuster",
            category: "content_discovery",
            binary_name: "gobuster",
            version_flag: "-v",
            capabilities: vec![cap(
                "content_discovery",
                "Content discovery",
                "Bounded directory brute-forcing with a supplied wordlist (GET only).",
            )],
        },
        EngineDescriptor {
            adapter_id: "naabu",
            display_name: "Naabu",
            category: "port_discovery",
            binary_name: "naabu",
            version_flag: "-version",
            capabilities: vec![cap(
                "fast_port_scan",
                "Fast port scanning",
                "ProjectDiscovery port scanner (JSON output).",
            )],
        },
        EngineDescriptor {
            adapter_id: "dnsx",
            display_name: "Dnsx",
            category: "dns_resolution",
            binary_name: "dnsx",
            version_flag: "-version",
            capabilities: vec![cap(
                "dns_resolution",
                "DNS resolution",
                "Bulk DNS probing with JSON responses.",
            )],
        },
        EngineDescriptor {
            adapter_id: "testssl",
            display_name: "testssl.sh",
            category: "tls_assessment",
            binary_name: "testssl.sh",
            version_flag: "--version",
            capabilities: vec![cap(
                "tls_deep_assessment",
                "Deep TLS assessment",
                "testssl.sh cipher/protocol/vulnerability checks.",
            )],
        },
        EngineDescriptor {
            adapter_id: "zap",
            display_name: "OWASP ZAP",
            category: "web_application_testing",
            binary_name: "zap.sh",
            version_flag: "-version",
            capabilities: vec![cap(
                "zap_spider_alerts",
                "ZAP spider + passive alerts",
                "Drives a local ZAP daemon via its API (spider + passive scan).",
            )],
        },
        EngineDescriptor {
            adapter_id: "semgrep",
            display_name: "Semgrep",
            category: "static_analysis",
            binary_name: "semgrep",
            version_flag: "--version",
            capabilities: vec![cap(
                "static_analysis",
                "Static analysis",
                "Runs Semgrep rulesets locally on authorized repositories.",
            )],
        },
        EngineDescriptor {
            adapter_id: "gitleaks",
            display_name: "Gitleaks",
            category: "secret_detection",
            binary_name: "gitleaks",
            version_flag: "version",
            capabilities: vec![cap(
                "secret_detection",
                "Secret detection",
                "Scans repositories/history for committed secrets (redacted).",
            )],
        },
        EngineDescriptor {
            adapter_id: "trivy",
            display_name: "Trivy",
            category: "dependency_container_scanning",
            binary_name: "trivy",
            version_flag: "--version",
            capabilities: vec![cap(
                "dependency_container_scan",
                "Dependency & container scanning",
                "Scans local repos/images for known vulnerabilities.",
            )],
        },
    ]
}

fn cap(id: &str, label: &str, description: &str) -> EngineCapability {
    EngineCapability {
        id: id.to_string(),
        label: label.to_string(),
        description: description.to_string(),
    }
}

/// Verified-install specs for managed tools. URLs are pinned vendor release
/// locations with **pinned SHA-256 hashes** (verified 2026-12-13 against each
/// vendor's published `*_checksums.txt`, except katana/naabu which publish no
/// checksum file — their hashes pin the exact downloaded archive bytes).
/// Installs fail closed on any mismatch, before extraction/execution.
/// Architecture-aware: the amd64 asset is selected on x86_64 and the
/// arm64 asset on aarch64; other architectures return `None` (manual install).
/// Tools without a single honest pinned artifact return `None` — the UI then
/// directs users to their OS package manager instead of downloading
/// unverified binaries.
pub fn download_spec(adapter_id: &str) -> Option<crate::engines::ToolDownloadSpec> {
    use crate::engines::ToolDownloadSpec;
    let arch = std::env::consts::ARCH;
    match adapter_id {
        "subfinder" => {
            let (url, sha) = match arch {
                "x86_64" => ("https://github.com/projectdiscovery/subfinder/releases/download/v2.6.6/subfinder_2.6.6_linux_amd64.zip", "6fda32fe1f5750e63fa07c112b1b615d033e425c6dc6659ed8ec61035eb8eba2"),
                "aarch64" => ("https://github.com/projectdiscovery/subfinder/releases/download/v2.6.6/subfinder_2.6.6_linux_arm64.zip", "3e3a08f7656e57824d7efc93703249ec46bbf5e716b0f287ec8947fa3a2bc9eb"),
                _ => return None,
            };
            Some(ToolDownloadSpec {
                display_name: "Subfinder",
                archive_url: url.to_string(),
                sha256: Some(sha.to_string()),
                binary_in_archive: "subfinder".to_string(),
                version_flag: "-version",
            })
        }
        "httpx" => {
            let (url, sha) = match arch {
                "x86_64" => ("https://github.com/projectdiscovery/httpx/releases/download/v1.6.9/httpx_1.6.9_linux_amd64.zip", "c8d36461b5d736e88c3f9104fed15f2112eb7263dbda35fd08aa5a771bddfb5f"),
                _ => return None,
            };
            Some(ToolDownloadSpec {
                display_name: "Httpx",
                archive_url: url.to_string(),
                sha256: Some(sha.to_string()),
                binary_in_archive: "httpx".to_string(),
                version_flag: "-version",
            })
        }
        "nuclei" => {
            let (url, sha) = match arch {
                "x86_64" => ("https://github.com/projectdiscovery/nuclei/releases/download/v3.3.0/nuclei_3.3.0_linux_amd64.zip", "235f264d32e47e1ccf58d534e2eb4d0d4eeb47f1cae1ebb30a584b8b52565202"),
                _ => return None,
            };
            Some(ToolDownloadSpec {
                display_name: "Nuclei",
                archive_url: url.to_string(),
                sha256: Some(sha.to_string()),
                binary_in_archive: "nuclei".to_string(),
                version_flag: "-version",
            })
        }
        "katana" => {
            // Katana publishes no checksum file; hash pins the downloaded
            // v1.1.0 linux_amd64 archive bytes directly.
            let (url, sha) = match arch {
                "x86_64" => ("https://github.com/projectdiscovery/katana/releases/download/v1.1.0/katana_1.1.0_linux_amd64.zip", "a3af74515c79b0a3e877eab280987b7247161978c49fcad428f00f9452c5bd56"),
                _ => return None,
            };
            Some(ToolDownloadSpec {
                display_name: "Katana",
                archive_url: url.to_string(),
                sha256: Some(sha.to_string()),
                binary_in_archive: "katana".to_string(),
                version_flag: "-version",
            })
        }
        "naabu" => {
            // Naabu publishes no checksum file; hash pins the downloaded
            // v2.3.3 linux_amd64 archive bytes directly.
            let (url, sha) = match arch {
                "x86_64" => ("https://github.com/projectdiscovery/naabu/releases/download/v2.3.3/naabu_2.3.3_linux_amd64.zip", "f002c39cff7ba82c1473154702d9daf6f863128419170c026084f0bd4afb18c8"),
                _ => return None,
            };
            Some(ToolDownloadSpec {
                display_name: "Naabu",
                archive_url: url.to_string(),
                sha256: Some(sha.to_string()),
                binary_in_archive: "naabu".to_string(),
                version_flag: "-version",
            })
        }
        "dnsx" => {
            let (url, sha) = match arch {
                "x86_64" => ("https://github.com/projectdiscovery/dnsx/releases/download/v1.2.1/dnsx_1.2.1_linux_amd64.zip", "7ff88172c1b108d0ccb25a315bcf3f267be4b9d360586b7e9f8799ad89727478"),
                _ => return None,
            };
            Some(ToolDownloadSpec {
                display_name: "Dnsx",
                archive_url: url.to_string(),
                sha256: Some(sha.to_string()),
                binary_in_archive: "dnsx".to_string(),
                version_flag: "-version",
            })
        }
        "gitleaks" => {
            let (url, sha) = match arch {
                "x86_64" => ("https://github.com/gitleaks/gitleaks/releases/download/v8.21.2/gitleaks_8.21.2_linux_x64.tar.gz", "5bc41815076e6ed6ef8fbecc9d9b75bcae31f39029ceb55da08086315316e3ba"),
                _ => return None,
            };
            Some(ToolDownloadSpec {
                display_name: "Gitleaks",
                archive_url: url.to_string(),
                sha256: Some(sha.to_string()),
                binary_in_archive: "gitleaks".to_string(),
                version_flag: "version",
            })
        }
        // Amass, Nmap, ZAP, Semgrep, Trivy, WhatWeb, Gobuster, testssl.sh:
        // channels vary too much
        // across platforms for one honest pinned artifact. Detected on PATH
        // instead; Tool Manager shows "manual install" guidance.
        _ => None,
    }
}

pub fn descriptor_for(adapter_id: &str) -> Option<EngineDescriptor> {
    tool_descriptors()
        .into_iter()
        .find(|d| d.adapter_id == adapter_id)
}

/// Adapter IDs understood by the scan orchestrator, in display order.
pub const ADAPTER_IDS: &[&str] = &[
    "subfinder",
    "amass",
    "httpx",
    "nmap",
    "katana",
    "nuclei",
    "zap",
    "semgrep",
    "gitleaks",
    "trivy",
    "whatweb",
    "wafw00f",
    "gobuster",
    "naabu",
    "dnsx",
    "testssl",
];

/// Built-in engines (in-process, no binary). These probe names appear in
/// scan profiles:
/// * `builtin:dns` — DNS resolution/records via Hickory
/// * `builtin:http` — controlled HTTP(S) probing + security checks
/// * `builtin:tls` — certificate inspection via rustls
/// * `builtin:crawl` — bounded same-scope GET crawler
/// * `builtin:webchecks` — header/cookie/CORS/CSP/TLS finding generation
pub const BUILTIN_ENGINES: &[&str] = &[
    "builtin:dns",
    "builtin:http",
    "builtin:tls",
    "builtin:crawl",
    "builtin:webchecks",
];

/// Detect every known tool against PATH + managed dir (with timeouts).
pub async fn detect_all(managed_dir: Option<&Path>) -> Vec<(EngineDescriptor, Detection)> {
    // Parallel probes (was 16 serial version spawns, up to ~160s worst case).
    let managed_owned: Option<std::path::PathBuf> = managed_dir.map(|p| p.to_path_buf());
    let mut handles = Vec::new();
    for descriptor in tool_descriptors() {
        let managed_c = managed_owned.clone();
        handles.push(tokio::spawn(async move {
            let managed_ref = managed_c.as_deref();
            detect_one(&descriptor, managed_ref).await
        }));
    }
    let mut out = Vec::new();
    for h in handles {
        if let Ok(pair) = h.await {
            out.push(pair);
        }
    }
    out.sort_by(|a, b| a.0.adapter_id.cmp(&b.0.adapter_id));
    out
}

async fn detect_one(
    descriptor: &EngineDescriptor,
    managed_dir: Option<&Path>,
) -> (EngineDescriptor, Detection) {
    let descriptor = descriptor.clone();
    {
        // ZAP's binary is zap.sh on Unix, zap.bat on Windows; fall back to zap.
        let mut found = process::find_binary(descriptor.binary_name, managed_dir);
        if found.is_none() && descriptor.adapter_id == "zap" {
            found = process::find_binary("zap", managed_dir);
        }
        let detection = match found {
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
        };
        (descriptor, detection)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_covers_prd_tools() {
        let ids: Vec<&str> = ADAPTER_IDS.to_vec();
        for expected in [
            "subfinder",
            "amass",
            "httpx",
            "nmap",
            "katana",
            "nuclei",
            "zap",
            "semgrep",
            "gitleaks",
            "trivy",
        ] {
            assert!(ids.contains(&expected), "missing adapter {expected}");
            assert!(descriptor_for(expected).is_some());
        }
        assert_eq!(tool_descriptors().len(), 16);
    }
}
