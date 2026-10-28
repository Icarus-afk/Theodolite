//! Scanner adapter framework (PRD §4.5, §6.10, §10.6).
//!
//! Every external tool lives behind an adapter implementing [`Engine`]:
//! detection, version reporting, execution, output parsing, and mapping to
//! Theodolite's normalized models. Scanner-specific schemas never leak into the
//! UI or services. Adapters must:
//!
//! * execute via argument arrays only (never a shell string),
//! * be safe to run when the binary is missing (report `Missing`, don't
//!   panic),
//! * honour timeouts and cancellation,
//! * return normalized observations/findings, never raw tool types.

pub mod adapters;
pub mod builtins;
pub mod process;
pub mod registry;

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{AppError, AppResult};

/// Where an installed tool came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ToolSource {
    SystemPath,
    Managed,
    Manual,
    Unknown,
}

impl ToolSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            ToolSource::SystemPath => "system_path",
            ToolSource::Managed => "managed",
            ToolSource::Manual => "manual",
            ToolSource::Unknown => "unknown",
        }
    }
}

/// Detection outcome for one adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolStatus {
    Installed,
    Missing,
    Incompatible,
    Unknown,
}

impl ToolStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            ToolStatus::Installed => "installed",
            ToolStatus::Missing => "missing",
            ToolStatus::Incompatible => "incompatible",
            ToolStatus::Unknown => "unknown",
        }
    }

    pub fn parse(s: &str) -> AppResult<Self> {
        match s {
            "installed" => Ok(ToolStatus::Installed),
            "missing" => Ok(ToolStatus::Missing),
            "incompatible" => Ok(ToolStatus::Incompatible),
            _ => Ok(ToolStatus::Unknown),
        }
    }
}

/// Normalized capability metadata advertised by an adapter.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineCapability {
    pub id: String,
    pub label: String,
    pub description: String,
}

/// Static adapter metadata (PRD §10.6).
#[derive(Debug, Clone)]
pub struct EngineDescriptor {
    pub adapter_id: &'static str,
    pub display_name: &'static str,
    pub category: &'static str,
    pub binary_name: &'static str,
    /// CLI flags used to print the version.
    pub version_flag: &'static str,
    pub capabilities: Vec<EngineCapability>,
}

/// Result of probing the environment for a tool binary.
#[derive(Debug, Clone)]
pub struct Detection {
    pub status: ToolStatus,
    pub binary_path: Option<PathBuf>,
    pub version: Option<String>,
    pub source: ToolSource,
}

/// A normalized observation produced by an adapter (or built-in engine).
/// Services persist these as assets/observations/findings; adapters never
/// touch SQL directly beyond what `services` does with this shape.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NormalizedObservation {
    /// Asset type: domain | hostname | ip_address | web_application | url |
    /// api_endpoint | service | certificate | repository | container_image
    pub asset_type: String,
    pub canonical_value: String,
    pub display_name: Option<String>,
    /// `active` | `inactive` | `unknown`
    pub status: String,
    pub source: String,
    pub metadata: Value,
    /// Optional relationship: (relation, other asset type, other value).
    pub relationship: Option<(String, String, String)>,
}

/// A normalized finding produced by an adapter.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NormalizedFinding {
    pub title: String,
    pub description: Option<String>,
    pub category: Option<String>,
    /// informational|low|medium|high|critical (Theodolite-normalized)
    pub severity: String,
    /// Raw severity string from the tool, preserved for correlation.
    pub scanner_severity: Option<String>,
    pub confidence: String,
    pub affected_asset_type: Option<String>,
    pub affected_asset_value: Option<String>,
    pub location: Option<String>,
    pub remediation: Option<String>,
    pub external_refs: Vec<String>,
    /// Evidence payloads (already redacted by the adapter/runner).
    pub evidence: Vec<Value>,
    pub metadata: Value,
}

/// Execution context handed to adapters.
#[derive(Debug, Clone)]
pub struct RunContext {
    pub scan_id: Option<String>,
    pub correlation_id: String,
    pub timeout: Duration,
    pub extra_secrets: Vec<String>,
}

impl Default for RunContext {
    fn default() -> Self {
        RunContext {
            scan_id: None,
            correlation_id: uuid::Uuid::new_v4().to_string(),
            timeout: Duration::from_secs(300),
            extra_secrets: Vec::new(),
        }
    }
}

/// Rich execution result captured for `tool_executions`.
#[derive(Debug, Clone)]
pub struct ExecutionRecord {
    pub adapter_id: String,
    pub argv: Vec<String>,
    pub exit_code: Option<i32>,
    pub duration_ms: i64,
    pub stdout_summary: String,
    pub stderr_summary: String,
    pub timed_out: bool,
    pub cancelled: bool,
}

/// The adapter contract. Implementations: subfinder, amass, httpx-probe,
/// nmap, katana, nuclei, zap, semgrep, gitleaks, trivy (and built-ins noted
/// in the registry).
#[async_trait]
pub trait Engine: Send + Sync {
    fn descriptor(&self) -> &'static EngineDescriptor;

    /// Probe PATH (and the managed-tools dir) for the binary + version.
    async fn detect(&self, managed_dir: Option<&std::path::Path>) -> Detection;

    /// Run the tool for the given input. Input shape is adapter-specific
    /// JSON; output is normalized. Returning `NormalizedFinding`s with
    /// `asset_type = "__none__"` is not used — use separate vecs honestly.
    async fn run(
        &self,
        detection: &Detection,
        input: &Value,
        ctx: &RunContext,
        cancel: &tokio::sync::watch::Receiver<bool>,
    ) -> AppResult<EngineRunOutput>;
}

#[derive(Debug, Default, Clone)]
pub struct EngineRunOutput {
    pub observations: Vec<NormalizedObservation>,
    pub findings: Vec<NormalizedFinding>,
    pub record: Option<ExecutionRecord>,
    /// Non-fatal notes surfaced to the user (e.g. "tool output truncated").
    pub notes: Vec<String>,
}

/// Verified download spec for a managed tool install. URLs are pinned in
/// code (never accepted from the frontend) and checksums are verified
/// before extraction/execution.
#[derive(Debug, Clone)]
pub struct ToolDownloadSpec {
    pub display_name: &'static str,
    pub archive_url: String,
    /// Pinned SHA-256 hex of the archive (required; installs refuse without
    /// one). Verified against the vendor's published checksums at pin time.
    pub sha256: Option<String>,
    /// Path of the binary inside the archive (or file name for raw downloads).
    pub binary_in_archive: String,
    pub version_flag: &'static str,
}

/// Build the standard "tool not available" error with an actionable message.
pub fn missing_tool_error(adapter_id: &str, binary: &str) -> AppError {
    AppError::Internal(format!(
        "tool '{adapter_id}' ({binary}) is not installed or not on PATH; \
         install it or disable this stage in the scan profile"
    ))
}

/// Common config parsing helpers shared by adapters.
pub fn get_str<'a>(obj: &'a Value, key: &str) -> Option<&'a str> {
    obj.get(key).and_then(|v| v.as_str())
}

pub fn get_bool(obj: &Value, key: &str, default: bool) -> bool {
    obj.get(key).and_then(|v| v.as_bool()).unwrap_or(default)
}

pub fn get_u64(obj: &Value, key: &str, default: u64) -> u64 {
    obj.get(key).and_then(|v| v.as_u64()).unwrap_or(default)
}

pub fn get_str_array(obj: &Value, key: &str) -> Vec<String> {
    obj.get(key)
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

pub fn config_object(input: &Value) -> HashMap<String, Value> {
    input
        .as_object()
        .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
        .unwrap_or_default()
}
