//! Domain models exchanged with the frontend over Tauri commands.
//! Field names are camelCase on the wire (serde rename_all) to match the
//! TypeScript types in `src/lib/api/types.ts`.

use serde::{Deserialize, Serialize};

use crate::scope::{RuleEffect, ScopeKind, ScopeRule, ScopeVerdict};

// ------------------------------------------------------------------ profiles

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalProfile {
    pub id: String,
    pub name: String,
    pub avatar_color: String,
    /// Data URI (data:image/...;base64,...) when a photo is set.
    pub avatar_url: Option<String>,
    pub has_password: bool,
    pub is_default: bool,
    pub created_at: String,
    pub updated_at: String,
}

// ------------------------------------------------------------------ workspaces

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Workspace {
    pub id: String,
    pub profile_id: String,
    pub name: String,
    pub description: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

// ------------------------------------------------------------------ projects

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProjectStatus {
    Active,
    Archived,
}

impl ProjectStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            ProjectStatus::Active => "active",
            ProjectStatus::Archived => "archived",
        }
    }

    pub fn parse(s: &str) -> crate::error::AppResult<Self> {
        match s {
            "active" => Ok(ProjectStatus::Active),
            "archived" => Ok(ProjectStatus::Archived),
            other => Err(crate::error::AppError::Validation(format!(
                "unknown project status: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Project {
    pub id: String,
    pub workspace_id: String,
    pub profile_id: String,
    pub name: String,
    pub slug: String,
    pub description: Option<String>,
    pub tags: Vec<String>,
    pub status: ProjectStatus,
    pub archived_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

// ------------------------------------------------------------------ scope

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopeRuleDto {
    pub id: String,
    pub project_id: String,
    pub kind: ScopeKind,
    pub value: String,
    pub effect: RuleEffect,
    pub label: Option<String>,
    pub warnings: Vec<String>,
    pub created_at: String,
    pub updated_at: String,
}

impl From<&ScopeRule> for ScopeRuleDto {
    fn from(rule: &ScopeRule) -> Self {
        ScopeRuleDto {
            id: rule.id.clone(),
            project_id: rule.project_id.clone(),
            kind: rule.kind,
            value: rule.value.clone(),
            effect: rule.effect,
            label: rule.label.clone(),
            warnings: crate::scope::rule_warnings(rule),
            created_at: rule.created_at.clone(),
            updated_at: rule.updated_at.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopeRevision {
    pub id: String,
    pub project_id: String,
    pub revision: i64,
    pub rules: Vec<ScopeRule>,
    pub rules_hash: String,
    pub created_by: Option<String>,
    pub created_at: String,
}

/// One row of the "effective scope" preview (PRD §6.2).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EffectiveScopeEntry {
    pub rule_id: String,
    pub kind: ScopeKind,
    pub value: String,
    pub effect: RuleEffect,
    pub label: Option<String>,
    pub description: String,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EffectiveScope {
    pub project_id: String,
    pub allow_count: usize,
    pub deny_count: usize,
    pub entries: Vec<EffectiveScopeEntry>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopePreview {
    pub target: String,
    pub verdict: ScopeVerdict,
    pub reason: String,
    pub matched_allow_rule_id: Option<String>,
    pub matched_deny_rule_id: Option<String>,
}

// ------------------------------------------------------------------ overview

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OverviewCounts {
    pub workspace_count: usize,
    pub project_count: usize,
    pub asset_count: usize,
    pub findings_total: usize,
    pub findings_by_severity: SeverityCounts,
    pub findings_by_status: FindingStatusCounts,
    pub scan_count: usize,
    pub failed_scan_count: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SeverityCounts {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub informational: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FindingStatusCounts {
    pub new: usize,
    pub confirmed: usize,
    pub false_positive: usize,
    pub accepted_risk: usize,
    pub fixed: usize,
    pub reopened: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecentScan {
    pub id: String,
    pub project_id: String,
    pub project_name: String,
    pub status: String,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecentChange {
    /// e.g. "project_created", "scope_updated", "asset_discovered"
    pub kind: String,
    pub message: String,
    pub project_id: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Overview {
    pub counts: OverviewCounts,
    pub recent_scans: Vec<RecentScan>,
    pub recent_changes: Vec<RecentChange>,
    pub tools_needing_attention: usize,
}

// ------------------------------------------------------------------ settings

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Settings {
    pub active_profile_id: Option<String>,
    pub theme: String, // "light" | "dark" | "system"
    pub sidebar_collapsed: bool,
    pub telemetry_enabled: bool, // always false in Phase 1; stored for future opt-in
}

// ------------------------------------------------------------------ search

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchResultItem {
    pub kind: String, // "workspace" | "project" | "scope_rule" | "finding" | "asset" | "scan"
    pub id: String,
    pub title: String,
    pub subtitle: String,
    pub project_id: Option<String>,
    pub workspace_id: Option<String>,
}

// ================================================================== Phase 2: scans & assets

pub type JsonValue = serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanProfile {
    pub id: String,
    pub project_id: Option<String>,
    pub name: String,
    pub is_builtin: bool,
    pub config: JsonValue,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Scan {
    pub id: String,
    pub project_id: String,
    pub profile_id: Option<String>,
    pub profile_snapshot: JsonValue,
    pub scope_revision: Option<i64>,
    pub scope_snapshot: JsonValue,
    pub initiated_by: Option<String>,
    pub correlation_id: String,
    pub status: String,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub summary: JsonValue,
    pub error_details: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanStage {
    pub id: String,
    pub scan_id: String,
    pub stage_key: String,
    pub status: String,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub details: JsonValue,
    pub error_details: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Asset {
    pub id: String,
    pub project_id: String,
    pub asset_type: String,
    pub canonical_value: String,
    pub display_name: Option<String>,
    pub status: String,
    #[serde(default)]
    pub finding_count: i64,
    pub first_seen_at: String,
    pub last_seen_at: String,
    pub discovery_source: Option<String>,
    pub metadata: JsonValue,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssetObservation {
    pub id: String,
    pub asset_id: String,
    pub scan_id: Option<String>,
    pub source: String,
    pub observed_at: String,
    pub payload: JsonValue,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssetRelationship {
    pub id: String,
    pub project_id: String,
    pub from_asset_id: String,
    pub to_asset_id: String,
    pub relation: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssetDetail {
    pub asset: Asset,
    pub observations: Vec<AssetObservation>,
    pub relationships: Vec<AssetRelationship>,
    pub related_assets: Vec<Asset>,
}

// ================================================================== Phase 2/6: tools

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolInstallation {
    pub id: String,
    pub adapter_id: String,
    pub display_name: String,
    pub binary_path: Option<String>,
    pub version: Option<String>,
    pub source: Option<String>,
    pub status: String,
    pub last_checked_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolExecution {
    pub id: String,
    pub scan_id: Option<String>,
    pub adapter_id: String,
    pub correlation_id: String,
    pub command_argv: JsonValue,
    pub exit_code: Option<i64>,
    pub duration_ms: Option<i64>,
    pub stdout_summary: Option<String>,
    pub stderr_summary: Option<String>,
    pub started_at: String,
    pub finished_at: Option<String>,
}

// ================================================================== Phase 3/4: findings & evidence

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub id: String,
    pub project_id: String,
    pub asset_id: Option<String>,
    pub fingerprint: String,
    pub title: String,
    pub description: Option<String>,
    pub category: Option<String>,
    pub severity: String,
    pub scanner_severity: Option<String>,
    pub confidence: String,
    pub status: String,
    pub location: Option<String>,
    pub remediation: Option<String>,
    pub external_refs: Vec<String>,
    pub first_detected_at: String,
    pub last_detected_at: String,
    pub fixed_at: Option<String>,
    pub reopened_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FindingObservation {
    pub id: String,
    pub finding_id: String,
    pub scan_id: Option<String>,
    pub source: String,
    pub scanner_severity: Option<String>,
    pub observed_at: String,
    pub payload: JsonValue,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Evidence {
    pub id: String,
    pub finding_id: Option<String>,
    pub asset_id: Option<String>,
    pub evidence_type: String,
    pub source_adapter: Option<String>,
    pub collected_at: String,
    pub content: Option<String>,
    pub artifact_path: Option<String>,
    pub content_hash: Option<String>,
    pub redaction_metadata: JsonValue,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FindingStatusHistoryEntry {
    pub id: String,
    pub finding_id: String,
    pub from_status: Option<String>,
    pub to_status: String,
    pub changed_by: Option<String>,
    pub note: Option<String>,
    pub created_at: String,
}

/// Facet counts for findings lists at scale: computed server-side over
/// the filtered scope so the UI never has to page through everything.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FindingFacets {
    pub total: i64,
    pub by_severity: SeverityCounts,
    pub by_status: FindingStatusCounts,
    pub by_category: Vec<FacetCount>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FacetCount {
    pub key: String,
    pub count: i64,
}

/// Facet counts for assets lists (by type/status, with-findings subset).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssetFacets {
    pub total: i64,
    pub by_type: Vec<FacetCount>,
    pub by_status: Vec<FacetCount>,
    pub with_findings: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FindingDetail {
    pub finding: Finding,
    pub observations: Vec<FindingObservation>,
    pub evidence: Vec<Evidence>,
    pub status_history: Vec<FindingStatusHistoryEntry>,
    pub asset: Option<Asset>,
}

// ================================================================== Phase 5: monitoring, reports, notifications

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MonitoringRule {
    pub id: String,
    pub project_id: String,
    pub profile_id: Option<String>,
    pub name: String,
    pub schedule: String,
    pub cron_expression: Option<String>,
    pub enabled: bool,
    pub last_run_at: Option<String>,
    pub next_run_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MonitoringEvent {
    pub id: String,
    pub project_id: String,
    pub rule_id: Option<String>,
    pub event_type: String,
    pub asset_id: Option<String>,
    pub details: JsonValue,
    pub acknowledged: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub id: String,
    pub project_id: String,
    pub scan_id: Option<String>,
    pub title: String,
    pub format: String,
    pub artifact_path: Option<String>,
    pub content_snapshot: Option<String>,
    pub generated_by: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Notification {
    pub id: String,
    pub profile_id: Option<String>,
    pub project_id: Option<String>,
    pub kind: String,
    pub title: String,
    pub body: Option<String>,
    pub entity_type: Option<String>,
    pub entity_id: Option<String>,
    pub acknowledged: bool,
    pub created_at: String,
}

// ================================================================== Phase 6: credentials (metadata only)

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialEntry {
    pub id: String,
    pub project_id: String,
    pub profile_id: Option<String>,
    pub label: String,
    pub kind: String,
    pub created_at: String,
    pub updated_at: String,
}

// ================================================================== Diagnostics / backup

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticsBundle {
    pub app_version: String,
    pub database_path: String,
    pub counts: JsonValue,
    pub recent_audit: Vec<JsonValue>,
    pub generated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupResult {
    pub path: String,
    pub bytes: i64,
    pub tables: i64,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanLog {
    pub id: String,
    pub scan_id: String,
    pub project_id: String,
    pub stage_key: String,
    pub level: String,
    pub message: String,
    pub created_at: String,
}
