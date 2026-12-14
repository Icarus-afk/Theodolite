//! Tauri command surface.
//!
//! Commands are intentionally thin: they extract state, coerce wire strings
//! (`kind`, `effect`, `status`) into typed enums with validation, delegate to
//! `services`, and map errors to the structured `ApiError` shape. All
//! business rules — including scope enforcement — live in the services and
//! `scope` modules (PRD §10.3).

use std::sync::Arc;

use serde::Deserialize;
use tauri::State;

use crate::credentials;
use crate::cve_svc::{self, CveLookupResult};
use crate::db::Database;
use crate::error::{ApiError, AppError, AppResult};
use crate::findings_svc;
use crate::fingerprint::Technology;
use crate::models::{
    Asset, AssetDetail, AssetFacets, BackupResult, CredentialEntry, DiagnosticsBundle,
    EffectiveScope, Evidence, Finding, FindingDetail, FindingFacets, LocalProfile, MonitoringEvent,
    MonitoringRule, Notification, Overview, Project, Report, Scan, ScanProfile, ScanStage,
    ScopePreview, ScopeRevision, ScopeRuleDto, SearchResultItem, Settings, ToolExecution,
    ToolInstallation, Workspace,
};
use crate::monitoring_svc;
use crate::orchestrator::{self, ScanRegistry};
use crate::reports_svc;
use crate::scans_svc;
use crate::scope::{RuleEffect, ScopeKind};
use crate::services;
use crate::tools_svc;

pub struct AppState {
    pub db: Arc<Database>,
    pub scan_registry: Arc<ScanRegistry>,
}

type CmdResult<T> = Result<T, ApiError>;

fn map_err<T>(r: AppResult<T>) -> CmdResult<T> {
    r.map_err(|e| e.to_api_error())
}

// ------------------------------------------------------------------ profiles

#[tauri::command]
pub async fn list_profiles(state: State<'_, AppState>) -> CmdResult<Vec<LocalProfile>> {
    map_err(services::list_profiles(&state.db.pool).await)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateProfileInput {
    pub name: String,
}

#[tauri::command]
pub async fn create_profile(
    state: State<'_, AppState>,
    input: CreateProfileInput,
) -> CmdResult<LocalProfile> {
    map_err(services::create_profile(&state.db.pool, &input.name).await)
}

#[tauri::command]
pub async fn set_default_profile(
    state: State<'_, AppState>,
    id: String,
) -> CmdResult<LocalProfile> {
    map_err(services::set_default_profile(&state.db.pool, &id).await)
}

#[tauri::command]
pub async fn delete_profile(state: State<'_, AppState>, id: String) -> CmdResult<()> {
    map_err(services::delete_profile(&state.db.pool, &id).await)
}

// ------------------------------------------------------------------ workspaces

#[tauri::command]
pub async fn list_workspaces(
    state: State<'_, AppState>,
    profile_id: String,
) -> CmdResult<Vec<Workspace>> {
    map_err(services::list_workspaces(&state.db.pool, &profile_id).await)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateWorkspaceInput {
    pub profile_id: String,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
}

#[tauri::command]
pub async fn create_workspace(
    state: State<'_, AppState>,
    input: CreateWorkspaceInput,
) -> CmdResult<Workspace> {
    map_err(
        services::create_workspace(
            &state.db.pool,
            &input.profile_id,
            &input.name,
            input.description.as_deref(),
        )
        .await,
    )
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateWorkspaceInput {
    pub profile_id: String,
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    /// `None` = leave unchanged; `Some(None)` = clear; `Some(Some(v))` = set.
    #[serde(default)]
    pub description: Option<Option<String>>,
}

#[tauri::command]
pub async fn update_workspace(
    state: State<'_, AppState>,
    input: UpdateWorkspaceInput,
) -> CmdResult<Workspace> {
    map_err(
        services::update_workspace(
            &state.db.pool,
            &input.profile_id,
            &input.id,
            input.name.as_deref(),
            input.description.as_ref().map(|d| d.as_deref()),
        )
        .await,
    )
}

#[tauri::command]
pub async fn delete_workspace(
    state: State<'_, AppState>,
    profile_id: String,
    id: String,
) -> CmdResult<()> {
    map_err(services::delete_workspace(&state.db.pool, &profile_id, &id).await)
}

// ------------------------------------------------------------------ projects

#[tauri::command]
pub async fn list_projects(
    state: State<'_, AppState>,
    profile_id: String,
) -> CmdResult<Vec<Project>> {
    map_err(services::list_projects(&state.db.pool, &profile_id).await)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateProjectInput {
    pub profile_id: String,
    pub workspace_id: String,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
}

#[tauri::command]
pub async fn create_project(
    state: State<'_, AppState>,
    input: CreateProjectInput,
) -> CmdResult<Project> {
    map_err(
        services::create_project(
            &state.db.pool,
            &input.profile_id,
            &input.workspace_id,
            &input.name,
            input.description.as_deref(),
            &input.tags,
        )
        .await,
    )
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateProjectInput {
    pub profile_id: String,
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<Option<String>>,
    #[serde(default)]
    pub tags: Option<Vec<String>>,
}

#[tauri::command]
pub async fn update_project(
    state: State<'_, AppState>,
    input: UpdateProjectInput,
) -> CmdResult<Project> {
    map_err(
        services::update_project(
            &state.db.pool,
            &input.profile_id,
            &input.id,
            input.name.as_deref(),
            input.description.as_ref().map(|d| d.as_deref()),
            input.tags.as_deref(),
        )
        .await,
    )
}

#[tauri::command]
pub async fn archive_project(
    state: State<'_, AppState>,
    profile_id: String,
    id: String,
) -> CmdResult<Project> {
    map_err(services::archive_project(&state.db.pool, &profile_id, &id).await)
}

#[tauri::command]
pub async fn restore_project(
    state: State<'_, AppState>,
    profile_id: String,
    id: String,
) -> CmdResult<Project> {
    map_err(services::restore_project(&state.db.pool, &profile_id, &id).await)
}

#[tauri::command]
pub async fn delete_project(
    state: State<'_, AppState>,
    profile_id: String,
    id: String,
) -> CmdResult<()> {
    map_err(services::delete_project(&state.db.pool, &profile_id, &id).await)
}

// ------------------------------------------------------------------ scope

#[tauri::command]
pub async fn list_scope_rules(
    state: State<'_, AppState>,
    profile_id: String,
    project_id: String,
) -> CmdResult<Vec<ScopeRuleDto>> {
    map_err(services::list_scope_rules(&state.db.pool, &profile_id, &project_id).await)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AddScopeRuleInput {
    pub profile_id: String,
    pub project_id: String,
    pub kind: String,
    pub value: String,
    #[serde(default = "default_effect")]
    pub effect: String,
    #[serde(default)]
    pub label: Option<String>,
}

fn default_effect() -> String {
    "allow".to_string()
}

#[tauri::command]
pub async fn add_scope_rule(
    state: State<'_, AppState>,
    input: AddScopeRuleInput,
) -> CmdResult<ScopeRuleDto> {
    let kind = ScopeKind::parse(&input.kind).map_err(|e| e.to_api_error())?;
    let effect = RuleEffect::parse(&input.effect).map_err(|e| e.to_api_error())?;
    map_err(
        services::add_scope_rule(
            &state.db.pool,
            &input.profile_id,
            &input.project_id,
            kind,
            &input.value,
            effect,
            input.label.as_deref(),
        )
        .await,
    )
}

#[tauri::command]
pub async fn delete_scope_rule(
    state: State<'_, AppState>,
    profile_id: String,
    project_id: String,
    rule_id: String,
) -> CmdResult<()> {
    map_err(services::delete_scope_rule(&state.db.pool, &profile_id, &project_id, &rule_id).await)
}

#[tauri::command]
pub async fn list_scope_revisions(
    state: State<'_, AppState>,
    profile_id: String,
    project_id: String,
) -> CmdResult<Vec<ScopeRevision>> {
    map_err(services::list_scope_revisions(&state.db.pool, &profile_id, &project_id).await)
}

#[tauri::command]
pub async fn get_effective_scope(
    state: State<'_, AppState>,
    profile_id: String,
    project_id: String,
) -> CmdResult<EffectiveScope> {
    map_err(services::effective_scope(&state.db.pool, &profile_id, &project_id).await)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreviewScopeInput {
    pub profile_id: String,
    pub project_id: String,
    pub target: String,
}

#[tauri::command]
pub async fn preview_scope(
    state: State<'_, AppState>,
    input: PreviewScopeInput,
) -> CmdResult<ScopePreview> {
    map_err(
        services::preview_scope(
            &state.db.pool,
            &input.profile_id,
            &input.project_id,
            &input.target,
        )
        .await,
    )
}

// ------------------------------------------------------------------ overview / settings / search

#[tauri::command]
pub async fn get_overview(
    state: State<'_, AppState>,
    profile_id: String,
    project_id: Option<String>,
    workspace_id: Option<String>,
) -> CmdResult<Overview> {
    map_err(
        services::overview(
            &state.db.pool,
            &profile_id,
            project_id.as_deref(),
            workspace_id.as_deref(),
        )
        .await,
    )
}

#[tauri::command]
pub async fn get_settings(state: State<'_, AppState>) -> CmdResult<Settings> {
    map_err(services::get_settings(&state.db.pool).await)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateSettingsInput {
    #[serde(default)]
    pub active_profile_id: Option<Option<String>>,
    #[serde(default)]
    pub theme: Option<String>,
    #[serde(default)]
    pub sidebar_collapsed: Option<bool>,
    #[serde(default)]
    pub telemetry_enabled: Option<bool>,
}

#[tauri::command]
pub async fn update_settings(
    state: State<'_, AppState>,
    input: UpdateSettingsInput,
) -> CmdResult<Settings> {
    map_err(
        services::update_settings(
            &state.db.pool,
            input.active_profile_id,
            input.theme,
            input.sidebar_collapsed,
            input.telemetry_enabled,
        )
        .await,
    )
}

#[tauri::command]
pub async fn global_search(
    state: State<'_, AppState>,
    profile_id: String,
    query: String,
    workspace_id: Option<String>,
) -> CmdResult<Vec<SearchResultItem>> {
    map_err(
        crate::search_svc::global_search(
            &state.db.pool,
            &profile_id,
            &query,
            workspace_id.as_deref(),
        )
        .await,
    )
}

#[tauri::command]
pub async fn app_info(state: State<'_, AppState>) -> CmdResult<AppInfo> {
    Ok(AppInfo {
        version: env!("CARGO_PKG_VERSION").to_string(),
        database_path: state.db.path.to_string_lossy().to_string(),
    })
}

#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppInfo {
    pub version: String,
    pub database_path: String,
}

pub fn handler() -> impl Fn(tauri::ipc::Invoke<tauri::Wry>) -> bool + Send + Sync + 'static {
    tauri::generate_handler![
        list_profiles,
        create_profile,
        set_default_profile,
        delete_profile,
        list_workspaces,
        create_workspace,
        update_workspace,
        delete_workspace,
        list_projects,
        create_project,
        update_project,
        archive_project,
        restore_project,
        delete_project,
        list_scope_rules,
        add_scope_rule,
        delete_scope_rule,
        list_scope_revisions,
        get_effective_scope,
        preview_scope,
        get_overview,
        get_settings,
        update_settings,
        global_search,
        app_info,
        list_scan_profiles_cmd,
        create_scan_profile_cmd,
        list_scans_cmd,
        get_scan_cmd,
        get_scan_stages_cmd,
        start_scan_cmd,
        cancel_scan_cmd,
        cancel_all_scans_cmd,
        list_assets_cmd,
        asset_facets_cmd,
        get_asset_cmd,
        get_asset_detail_cmd,
        set_asset_status_cmd,
        list_findings_cmd,
        finding_facets_cmd,
        bulk_set_finding_status_cmd,
        get_finding_cmd,
        get_finding_detail_cmd,
        set_finding_status_cmd,
        add_finding_note_cmd,
        retest_finding_cmd,
        list_tools_cmd,
        detect_tools_cmd,
        list_tool_executions_cmd,
        install_tool_cmd,
        remove_tool_cmd,
        create_monitoring_rule_cmd,
        list_monitoring_rules_cmd,
        set_monitoring_rule_enabled_cmd,
        delete_monitoring_rule_cmd,
        list_monitoring_events_cmd,
        acknowledge_monitoring_event_cmd,
        list_notifications_cmd,
        acknowledge_notification_cmd,
        notification_count_cmd,
        generate_report_cmd,
        list_reports_cmd,
        get_report_cmd,
        export_report_cmd,
        create_backup_cmd,
        validate_backup_cmd,
        stage_restore_cmd,
        get_diagnostics_cmd,
        create_credential_cmd,
        list_credentials_cmd,
        delete_credential_cmd,
        run_code_scan_cmd,
        lookup_cves_cmd,
        list_technologies_cmd,
        cve_last_checked_cmd,
        cve_last_status_cmd,
        set_nvd_api_key_cmd,
        set_password_cmd,
        clear_password_cmd,
        unlock_profile_cmd,
        lock_profile_cmd,
        profile_auth_state_cmd,
        set_avatar_cmd,
        clear_avatar_cmd,
        get_scan_logs_cmd,
        get_scheduler_status_cmd,
        install_scheduler_cmd,
        remove_scheduler_cmd,
        get_nvd_key_status_cmd
    ]
}

#[allow(dead_code)]
fn _unused(_: AppError) {}

// ================================================================== Phases 2-6 commands
//
// AppState below carries the shared ScanRegistry (cancellation) alongside
// the database. The tuple field `.0` remains the Database for all Phase 1
// commands; `.scan_registry` is additive.

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartScanInput {
    pub profile_id: String,
    pub project_id: String,
    pub scan_profile: String,
    #[serde(default)]
    pub stages: Option<Vec<String>>,
    /// Must be true: UI confirms scope authorization first.
    pub confirmed: bool,
    #[serde(default)]
    pub credential_id: Option<String>,
    #[serde(default)]
    pub is_retest: bool,
    #[serde(default)]
    pub retest_source_prefix: Option<String>,
    #[serde(default)]
    pub config: Option<serde_json::Value>,
}

#[tauri::command]
pub async fn list_scan_profiles_cmd(
    state: State<'_, AppState>,
    profile_id: String,
    project_id: Option<String>,
) -> CmdResult<Vec<ScanProfile>> {
    map_err(scans_svc::list_scan_profiles(&state.db.pool, &profile_id, project_id.as_deref()).await)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateScanProfileInput {
    pub profile_id: String,
    pub project_id: String,
    pub name: String,
    pub config: serde_json::Value,
}

#[tauri::command]
pub async fn create_scan_profile_cmd(
    state: State<'_, AppState>,
    input: CreateScanProfileInput,
) -> CmdResult<ScanProfile> {
    map_err(
        scans_svc::create_custom_profile(
            &state.db.pool,
            &input.profile_id,
            &input.project_id,
            &input.name,
            input.config,
        )
        .await,
    )
}

#[tauri::command]
pub async fn list_scans_cmd(
    state: State<'_, AppState>,
    profile_id: String,
    project_id: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
) -> CmdResult<(Vec<Scan>, i64)> {
    map_err(
        scans_svc::list_scans(
            &state.db.pool,
            &profile_id,
            project_id.as_deref(),
            limit.unwrap_or(50),
            offset.unwrap_or(0),
        )
        .await,
    )
}

#[tauri::command]
pub async fn get_scan_cmd(
    state: State<'_, AppState>,
    profile_id: String,
    scan_id: String,
) -> CmdResult<Scan> {
    map_err(scans_svc::get_scan(&state.db.pool, &profile_id, &scan_id).await)
}

#[tauri::command]
pub async fn get_scan_stages_cmd(
    state: State<'_, AppState>,
    profile_id: String,
    scan_id: String,
) -> CmdResult<Vec<ScanStage>> {
    // Ownership check first.
    map_err(scans_svc::get_scan(&state.db.pool, &profile_id, &scan_id).await)?;
    map_err(scans_svc::list_scan_stages(&state.db.pool, &scan_id).await)
}

#[tauri::command]
pub async fn start_scan_cmd(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    input: StartScanInput,
) -> CmdResult<serde_json::Value> {
    // Resolve authenticated-testing credential (keychain) into an in-process
    // auth label + literal secret for redaction. Never sent to the frontend.
    let (auth_label, mut extra_secrets) = match &input.credential_id {
        Some(cid) => {
            let (kind, encoded, secret) =
                credentials::resolve_credential_header(&state.db.pool, cid)
                    .await
                    .map_err(|e| e.to_api_error())?;
            let _ = kind;
            (Some(encoded), vec![secret])
        }
        None => (None, Vec::new()),
    };
    if let Some(cid) = &input.credential_id {
        let secs = credentials::credential_secrets(&state.db.pool, cid).await;
        extra_secrets.extend(secs);
    }

    let handle = app.clone();
    let sink: orchestrator::ProgressSink = Arc::new(move |event| {
        use tauri::Emitter;
        let _ = handle.emit("scan-progress", event);
    });

    map_err(
        orchestrator::start_scan(
            state.db.pool.clone(),
            state.scan_registry.clone(),
            &input.profile_id,
            &input.project_id,
            &input.scan_profile,
            input.stages.clone(),
            input.confirmed,
            extra_secrets,
            auth_label,
            input.is_retest,
            input.retest_source_prefix.clone(),
            Some(sink),
            input.config.clone(),
        )
        .await,
    )
}

#[tauri::command]
pub async fn cancel_scan_cmd(
    state: State<'_, AppState>,
    profile_id: String,
    scan_id: String,
) -> CmdResult<serde_json::Value> {
    map_err(
        orchestrator::cancel_scan(&state.db.pool, &state.scan_registry, &profile_id, &scan_id)
            .await,
    )
}

#[tauri::command]
pub async fn cancel_all_scans_cmd(state: State<'_, AppState>) -> CmdResult<usize> {
    Ok(orchestrator::cancel_all_scans(&state.scan_registry).await)
}

// ------------------------------------------------------------------ assets

#[tauri::command]
#[allow(clippy::too_many_arguments)] // Tauri IPC parameters
pub async fn list_assets_cmd(
    state: State<'_, AppState>,
    profile_id: String,
    project_id: String,
    asset_type: Option<String>,
    status: Option<String>,
    query: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
    sort: Option<String>,
    with_findings: Option<bool>,
) -> CmdResult<(Vec<Asset>, i64)> {
    map_err(
        crate::assets_svc::list_assets_with_options(
            &state.db.pool,
            &profile_id,
            &project_id,
            asset_type.as_deref(),
            status.as_deref(),
            query.as_deref().unwrap_or(""),
            limit.unwrap_or(100),
            offset.unwrap_or(0),
            sort.as_deref().unwrap_or("last_seen"),
            with_findings.unwrap_or(false),
        )
        .await,
    )
}

#[tauri::command]
pub async fn asset_facets_cmd(
    state: State<'_, AppState>,
    profile_id: String,
    project_id: String,
) -> CmdResult<AssetFacets> {
    map_err(crate::assets_svc::asset_facets(&state.db.pool, &profile_id, &project_id).await)
}

#[tauri::command]
pub async fn get_asset_cmd(
    state: State<'_, AppState>,
    profile_id: String,
    asset_id: String,
) -> CmdResult<Asset> {
    map_err(crate::assets_svc::get_asset(&state.db.pool, &profile_id, &asset_id).await)
}

#[tauri::command]
pub async fn get_asset_detail_cmd(
    state: State<'_, AppState>,
    profile_id: String,
    asset_id: String,
) -> CmdResult<AssetDetail> {
    map_err(crate::assets_svc::asset_detail(&state.db.pool, &profile_id, &asset_id).await)
}

#[tauri::command]
pub async fn set_asset_status_cmd(
    state: State<'_, AppState>,
    profile_id: String,
    asset_id: String,
    status: String,
) -> CmdResult<Asset> {
    map_err(
        crate::assets_svc::set_asset_status(&state.db.pool, &profile_id, &asset_id, &status).await,
    )
}

// ------------------------------------------------------------------ findings

#[tauri::command]
#[allow(clippy::too_many_arguments)] // Tauri IPC parameters
pub async fn list_findings_cmd(
    state: State<'_, AppState>,
    profile_id: String,
    project_id: Option<String>,
    severity: Option<String>,
    status: Option<String>,
    query: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
    category: Option<String>,
) -> CmdResult<(Vec<Finding>, i64)> {
    map_err(
        findings_svc::list_findings_filtered(
            &state.db.pool,
            &profile_id,
            project_id.as_deref(),
            severity.as_deref(),
            status.as_deref(),
            category.as_deref(),
            query.as_deref().unwrap_or(""),
            limit.unwrap_or(100),
            offset.unwrap_or(0),
        )
        .await,
    )
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn finding_facets_cmd(
    state: State<'_, AppState>,
    profile_id: String,
    project_id: Option<String>,
    severity: Option<String>,
    status: Option<String>,
    query: Option<String>,
    category: Option<String>,
) -> CmdResult<FindingFacets> {
    map_err(
        findings_svc::finding_facets_filtered(
            &state.db.pool,
            &profile_id,
            project_id.as_deref(),
            severity.as_deref(),
            status.as_deref(),
            category.as_deref(),
            query.as_deref().unwrap_or(""),
        )
        .await,
    )
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BulkSetFindingStatusInput {
    pub profile_id: String,
    pub finding_ids: Vec<String>,
    pub status: String,
    #[serde(default)]
    pub note: Option<String>,
}

#[tauri::command]
pub async fn bulk_set_finding_status_cmd(
    state: State<'_, AppState>,
    input: BulkSetFindingStatusInput,
) -> CmdResult<usize> {
    map_err(
        findings_svc::bulk_set_finding_status(
            &state.db.pool,
            &input.profile_id,
            &input.finding_ids,
            &input.status,
            input.note.as_deref(),
        )
        .await,
    )
}

#[tauri::command]
pub async fn get_finding_cmd(
    state: State<'_, AppState>,
    profile_id: String,
    finding_id: String,
) -> CmdResult<Finding> {
    map_err(findings_svc::get_finding(&state.db.pool, &profile_id, &finding_id).await)
}

#[tauri::command]
pub async fn get_finding_detail_cmd(
    state: State<'_, AppState>,
    profile_id: String,
    finding_id: String,
) -> CmdResult<FindingDetail> {
    map_err(findings_svc::finding_detail(&state.db.pool, &profile_id, &finding_id).await)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SetFindingStatusInput {
    pub profile_id: String,
    pub finding_id: String,
    pub status: String,
    #[serde(default)]
    pub note: Option<String>,
}

#[tauri::command]
pub async fn set_finding_status_cmd(
    state: State<'_, AppState>,
    input: SetFindingStatusInput,
) -> CmdResult<Finding> {
    map_err(
        findings_svc::set_finding_status(
            &state.db.pool,
            &input.profile_id,
            &input.finding_id,
            &input.status,
            input.note.as_deref(),
        )
        .await,
    )
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AddFindingNoteInput {
    pub profile_id: String,
    pub finding_id: String,
    pub note: String,
}

#[tauri::command]
pub async fn add_finding_note_cmd(
    state: State<'_, AppState>,
    input: AddFindingNoteInput,
) -> CmdResult<Finding> {
    map_err(
        findings_svc::add_finding_note(
            &state.db.pool,
            &input.profile_id,
            &input.finding_id,
            &input.note,
        )
        .await,
    )
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RetestFindingInput {
    pub profile_id: String,
    pub project_id: String,
    pub scan_profile: String,
    #[serde(default)]
    pub stages: Option<Vec<String>>,
    pub confirmed: bool,
    #[serde(default)]
    pub credential_id: Option<String>,
}

#[tauri::command]
pub async fn retest_finding_cmd(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    input: RetestFindingInput,
) -> CmdResult<serde_json::Value> {
    let (auth_label, mut extra_secrets) = match &input.credential_id {
        Some(cid) => {
            let (_, encoded, secret) = credentials::resolve_credential_header(&state.db.pool, cid)
                .await
                .map_err(|e| e.to_api_error())?;
            (Some(encoded), vec![secret])
        }
        None => (None, Vec::new()),
    };
    if let Some(cid) = &input.credential_id {
        extra_secrets.extend(credentials::credential_secrets(&state.db.pool, cid).await);
    }
    let handle = app.clone();
    let sink: orchestrator::ProgressSink = Arc::new(move |event| {
        use tauri::Emitter;
        let _ = handle.emit("scan-progress", event);
    });
    map_err(
        orchestrator::start_scan(
            state.db.pool.clone(),
            state.scan_registry.clone(),
            &input.profile_id,
            &input.project_id,
            &input.scan_profile,
            input.stages.clone(),
            input.confirmed,
            extra_secrets,
            auth_label,
            true,
            None,
            Some(sink),
            None,
        )
        .await,
    )
}

// ------------------------------------------------------------------ tools

#[tauri::command]
pub async fn list_tools_cmd(state: State<'_, AppState>) -> CmdResult<Vec<ToolInstallation>> {
    map_err(tools_svc::list_tools(&state.db.pool).await)
}

#[tauri::command]
pub async fn detect_tools_cmd(state: State<'_, AppState>) -> CmdResult<Vec<ToolInstallation>> {
    map_err(tools_svc::detect_and_persist(&state.db.pool).await)
}

#[tauri::command]
pub async fn list_tool_executions_cmd(
    state: State<'_, AppState>,
    adapter_id: Option<String>,
    limit: Option<i64>,
) -> CmdResult<Vec<ToolExecution>> {
    map_err(
        tools_svc::list_executions(&state.db.pool, adapter_id.as_deref(), limit.unwrap_or(50))
            .await,
    )
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallToolInput {
    pub profile_id: String,
    pub adapter_id: String,
}

#[tauri::command]
pub async fn install_tool_cmd(
    state: State<'_, AppState>,
    input: InstallToolInput,
) -> CmdResult<ToolInstallation> {
    let spec = crate::engines::registry::download_spec(&input.adapter_id).ok_or_else(|| {
        AppError::NotFound(format!(
            "no verified download available for: {}",
            input.adapter_id
        ))
        .to_api_error()
    })?;
    map_err(
        tools_svc::install_tool_verified(
            &state.db.pool,
            &input.profile_id,
            &input.adapter_id,
            &spec,
        )
        .await,
    )
}

#[tauri::command]
pub async fn remove_tool_cmd(
    state: State<'_, AppState>,
    profile_id: String,
    adapter_id: String,
) -> CmdResult<()> {
    map_err(tools_svc::remove_managed_tool(&state.db.pool, &profile_id, &adapter_id).await)
}

// ------------------------------------------------------------------ monitoring

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateMonitoringRuleInput {
    pub profile_id: String,
    pub project_id: String,
    pub name: String,
    pub schedule: String,
    #[serde(default)]
    pub cron_expression: Option<String>,
    #[serde(default)]
    pub scan_profile_key: Option<String>,
}

#[tauri::command]
pub async fn create_monitoring_rule_cmd(
    state: State<'_, AppState>,
    input: CreateMonitoringRuleInput,
) -> CmdResult<MonitoringRule> {
    map_err(
        monitoring_svc::create_rule(
            &state.db.pool,
            &input.profile_id,
            &input.project_id,
            &input.name,
            &input.schedule,
            input.cron_expression.as_deref(),
            input.scan_profile_key.as_deref(),
        )
        .await,
    )
}

#[tauri::command]
pub async fn list_monitoring_rules_cmd(
    state: State<'_, AppState>,
    profile_id: String,
    project_id: String,
) -> CmdResult<Vec<MonitoringRule>> {
    map_err(monitoring_svc::list_rules(&state.db.pool, &profile_id, &project_id).await)
}

#[tauri::command]
pub async fn set_monitoring_rule_enabled_cmd(
    state: State<'_, AppState>,
    profile_id: String,
    rule_id: String,
    enabled: bool,
) -> CmdResult<MonitoringRule> {
    map_err(monitoring_svc::set_rule_enabled(&state.db.pool, &profile_id, &rule_id, enabled).await)
}

#[tauri::command]
pub async fn delete_monitoring_rule_cmd(
    state: State<'_, AppState>,
    profile_id: String,
    rule_id: String,
) -> CmdResult<()> {
    map_err(monitoring_svc::delete_rule(&state.db.pool, &profile_id, &rule_id).await)
}

#[tauri::command]
pub async fn list_monitoring_events_cmd(
    state: State<'_, AppState>,
    profile_id: String,
    project_id: String,
    limit: Option<i64>,
) -> CmdResult<Vec<MonitoringEvent>> {
    map_err(
        monitoring_svc::list_events(
            &state.db.pool,
            &profile_id,
            &project_id,
            limit.unwrap_or(100),
        )
        .await,
    )
}

#[tauri::command]
pub async fn acknowledge_monitoring_event_cmd(
    state: State<'_, AppState>,
    profile_id: String,
    event_id: String,
) -> CmdResult<()> {
    map_err(monitoring_svc::acknowledge_event(&state.db.pool, &profile_id, &event_id).await)
}

#[tauri::command]
pub async fn list_notifications_cmd(
    state: State<'_, AppState>,
    profile_id: String,
    unread_only: Option<bool>,
    limit: Option<i64>,
) -> CmdResult<Vec<Notification>> {
    map_err(
        monitoring_svc::list_notifications(
            &state.db.pool,
            &profile_id,
            unread_only.unwrap_or(false),
            limit.unwrap_or(50),
        )
        .await,
    )
}

#[tauri::command]
pub async fn acknowledge_notification_cmd(
    state: State<'_, AppState>,
    profile_id: String,
    notification_id: String,
) -> CmdResult<()> {
    map_err(
        monitoring_svc::acknowledge_notification(&state.db.pool, &profile_id, &notification_id)
            .await,
    )
}

#[tauri::command]
pub async fn notification_count_cmd(
    state: State<'_, AppState>,
    profile_id: String,
) -> CmdResult<i64> {
    map_err(monitoring_svc::unacknowledged_count(&state.db.pool, &profile_id).await)
}

// ------------------------------------------------------------------ reports / backup / diagnostics

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GenerateReportInput {
    pub profile_id: String,
    pub project_id: String,
    #[serde(default)]
    pub scan_id: Option<String>,
    pub format: String,
    #[serde(default)]
    pub title: Option<String>,
}

#[tauri::command]
pub async fn generate_report_cmd(
    state: State<'_, AppState>,
    input: GenerateReportInput,
) -> CmdResult<Report> {
    map_err(
        reports_svc::generate_report(
            &state.db.pool,
            &input.profile_id,
            &input.project_id,
            input.scan_id.as_deref(),
            &input.format,
            input.title.as_deref(),
        )
        .await,
    )
}

#[tauri::command]
pub async fn list_reports_cmd(
    state: State<'_, AppState>,
    profile_id: String,
    project_id: String,
) -> CmdResult<Vec<Report>> {
    map_err(reports_svc::list_reports(&state.db.pool, &profile_id, &project_id).await)
}

#[tauri::command]
pub async fn get_report_cmd(
    state: State<'_, AppState>,
    profile_id: String,
    report_id: String,
) -> CmdResult<Report> {
    map_err(reports_svc::get_report(&state.db.pool, &profile_id, &report_id).await)
}

#[tauri::command]
pub async fn export_report_cmd(
    state: State<'_, AppState>,
    profile_id: String,
    report_id: String,
    path: String,
) -> CmdResult<String> {
    map_err(
        reports_svc::export_report_file(
            &state.db.pool,
            &profile_id,
            &report_id,
            std::path::Path::new(&path),
        )
        .await,
    )
}

#[tauri::command]
pub async fn create_backup_cmd(state: State<'_, AppState>) -> CmdResult<BackupResult> {
    map_err(reports_svc::create_backup(&state.db.pool).await)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidateBackupInput {
    pub path: String,
}

#[tauri::command]
pub async fn validate_backup_cmd(input: ValidateBackupInput) -> CmdResult<String> {
    map_err(reports_svc::validate_backup_file(std::path::Path::new(&input.path)).await)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreBackupInput {
    pub path: String,
}

/// Stage a restore: validate candidate + safety-backup current DB.
/// The actual file swap happens at the next app launch via
/// `apply_restore_at_startup` (the live pool holds the file open).
/// Returns instructions + paths for the UI to confirm + restart.
#[tauri::command]
pub async fn stage_restore_cmd(
    state: State<'_, AppState>,
    input: RestoreBackupInput,
) -> CmdResult<serde_json::Value> {
    let staged = reports_svc::stage_restore(&state.db.path, std::path::Path::new(&input.path))
        .await
        .map_err(|e| e.to_api_error())?;
    // Persist the staged path for startup application.
    let marker = crate::db::app_data_dir()
        .map_err(|e| e.to_api_error())?
        .join("restore-pending.json");
    let payload = serde_json::json!({
        "staged_path": staged.staged_path.to_string_lossy(),
        "pre_restore_backup": staged.pre_restore_backup.to_string_lossy(),
        "validation": staged.validation,
    });
    std::fs::write(&marker, payload.to_string())
        .map_err(|e| AppError::Io(e.to_string()).to_api_error())?;
    Ok(payload)
}

#[tauri::command]
pub async fn get_diagnostics_cmd(state: State<'_, AppState>) -> CmdResult<DiagnosticsBundle> {
    map_err(reports_svc::diagnostics(&state.db.pool, &state.db.path).await)
}

// ------------------------------------------------------------------ credentials

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateCredentialInput {
    pub profile_id: String,
    pub project_id: String,
    pub label: String,
    pub kind: String,
    pub secret: String,
}

#[tauri::command]
pub async fn create_credential_cmd(
    state: State<'_, AppState>,
    input: CreateCredentialInput,
) -> CmdResult<CredentialEntry> {
    map_err(
        credentials::create_credential(
            &state.db.pool,
            &input.profile_id,
            &input.project_id,
            &input.label,
            &input.kind,
            &input.secret,
        )
        .await,
    )
}

#[tauri::command]
pub async fn list_credentials_cmd(
    state: State<'_, AppState>,
    profile_id: String,
    project_id: String,
) -> CmdResult<Vec<CredentialEntry>> {
    map_err(credentials::list_credentials(&state.db.pool, &profile_id, &project_id).await)
}

#[tauri::command]
pub async fn delete_credential_cmd(
    state: State<'_, AppState>,
    profile_id: String,
    credential_id: String,
) -> CmdResult<()> {
    map_err(credentials::delete_credential(&state.db.pool, &profile_id, &credential_id).await)
}

// ------------------------------------------------------------------ code security (Phase 6)

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CodeScanInput {
    pub profile_id: String,
    pub project_id: String,
    pub path: String,
    /// semgrep | gitleaks | trivy_fs | trivy_image
    pub tool: String,
    #[serde(default)]
    pub config: Option<String>,
    #[serde(default)]
    pub scanners: Option<String>,
    pub confirmed: bool,
}

#[tauri::command]
pub async fn run_code_scan_cmd(
    state: State<'_, AppState>,
    input: CodeScanInput,
) -> CmdResult<serde_json::Value> {
    if !input.confirmed {
        return Err(AppError::Validation(
            "confirmation required before running a code scan".into(),
        )
        .to_api_error());
    }
    // Repository scope gate: the path must match an allow repository rule
    // (verbatim) and no deny rule.
    let rules = crate::services::fetch_rules(&state.db.pool, &input.project_id)
        .await
        .map_err(|e| e.to_api_error())?;
    let verdict = crate::scope::evaluate(&rules, &input.path);
    if !verdict.verdict.is_allowed() {
        return Err(AppError::Forbidden(format!(
            "repository path is not in authorized scope: {}",
            verdict.reason
        ))
        .to_api_error());
    }
    // Project existence / profile ownership.
    crate::services::get_project(&state.db.pool, &input.profile_id, &input.project_id)
        .await
        .map_err(|e| e.to_api_error())?;

    let correlation_id = uuid::Uuid::new_v4().to_string();
    let ctx = crate::engines::RunContext {
        scan_id: None,
        correlation_id: correlation_id.clone(),
        timeout: std::time::Duration::from_secs(600),
        extra_secrets: Vec::new(),
    };
    let (_, cancel_rx) = tokio::sync::watch::channel(false);

    let (adapter_id, payload) = match input.tool.as_str() {
        "semgrep" => (
            "semgrep",
            serde_json::json!({ "path": input.path, "config": input.config.clone().unwrap_or_else(|| "auto".into()) }),
        ),
        "gitleaks" => ("gitleaks", serde_json::json!({ "path": input.path })),
        "trivy_fs" => (
            "trivy",
            serde_json::json!({ "target_kind": "fs", "target": input.path, "scanners": input.scanners.clone().unwrap_or_else(|| "vuln,secret".into()) }),
        ),
        "trivy_image" => (
            "trivy",
            serde_json::json!({ "target_kind": "image", "target": input.path, "scanners": input.scanners.clone().unwrap_or_else(|| "vuln,secret".into()) }),
        ),
        other => {
            return Err(
                AppError::Validation(format!("unknown code scan tool: {other}")).to_api_error(),
            );
        }
    };

    let engine = crate::engines::adapters::engine_for(adapter_id).map_err(|e| e.to_api_error())?;
    let managed = tools_svc::managed_tools_dir().ok();
    let detection = engine.detect(managed.as_deref()).await;
    if detection.status != crate::engines::ToolStatus::Installed {
        return Err(crate::engines::missing_tool_error(adapter_id, adapter_id).to_api_error());
    }
    let out = engine
        .run(&detection, &payload, &ctx, &cancel_rx)
        .await
        .map_err(|e| e.to_api_error())?;

    if let Some(record) = &out.record {
        let _ = tools_svc::record_execution(&state.db.pool, None, &correlation_id, record).await;
    }

    let mut findings_created = 0usize;
    let mut observations = 0usize;
    for o in &out.observations {
        crate::assets_svc::upsert_asset(
            &state.db.pool,
            &input.project_id,
            None,
            &crate::assets_svc::UpsertInput {
                asset_type: o.asset_type.clone(),
                canonical_value: o.canonical_value.clone(),
                display_name: o.display_name.clone(),
                status: o.status.clone(),
                source: o.source.clone(),
                metadata: o.metadata.clone(),
                relationship: o.relationship.clone(),
            },
        )
        .await
        .map_err(|e| e.to_api_error())?;
        observations += 1;
    }
    for f in &out.findings {
        findings_svc::ingest_finding(&state.db.pool, &input.project_id, None, adapter_id, f, None)
            .await
            .map_err(|e| e.to_api_error())?;
        findings_created += 1;
    }

    let _ = crate::services::audit(
        &state.db.pool,
        Some(&input.profile_id),
        "code_scan.completed",
        Some("project"),
        Some(&input.project_id),
        serde_json::json!({ "tool": input.tool, "findings": findings_created, "observations": observations }),
    )
    .await;

    Ok(serde_json::json!({
        "tool": input.tool,
        "correlation_id": correlation_id,
        "findings": findings_created,
        "observations": observations,
        "notes": out.notes,
    }))
}

#[allow(dead_code)]
fn _phase_unused(_: Evidence) {}

// ------------------------------------------------------------------ CVE intelligence (online)

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LookupCvesInput {
    pub profile_id: String,
    pub project_id: String,
}

#[tauri::command]
pub async fn lookup_cves_cmd(
    state: State<'_, AppState>,
    input: LookupCvesInput,
) -> CmdResult<CveLookupResult> {
    // NVD key (optional): settings-stored, never logged, never returned.
    // Auto-detection fallback: NVD_API_KEY env var when no key is saved.
    let nvd_key = crate::services::get_setting(&state.db.pool, "nvd_api_key")
        .await
        .ok()
        .flatten()
        .and_then(|v| v.as_str().map(|s| s.to_string()))
        .filter(|k| !k.trim().is_empty())
        .or_else(|| {
            std::env::var("NVD_API_KEY")
                .ok()
                .filter(|k| !k.trim().is_empty())
        });
    map_err(
        cve_svc::lookup_project_cves(
            &state.db.pool,
            &input.profile_id,
            &input.project_id,
            nvd_key.as_deref(),
        )
        .await,
    )
}

#[tauri::command]
pub async fn list_technologies_cmd(
    state: State<'_, AppState>,
    profile_id: String,
    project_id: String,
) -> CmdResult<Vec<Technology>> {
    crate::services::get_project(&state.db.pool, &profile_id, &project_id)
        .await
        .map_err(|e| e.to_api_error())?;
    Ok(cve_svc::collect_technologies(&state.db.pool, &project_id).await)
}

#[tauri::command]
pub async fn cve_last_checked_cmd(
    state: State<'_, AppState>,
    profile_id: String,
    project_id: String,
) -> CmdResult<Option<String>> {
    crate::services::get_project(&state.db.pool, &profile_id, &project_id)
        .await
        .map_err(|e| e.to_api_error())?;
    Ok(cve_svc::last_checked_at(&state.db.pool, &project_id).await)
}

#[tauri::command]
pub async fn cve_last_status_cmd(
    state: State<'_, AppState>,
    profile_id: String,
    project_id: String,
) -> CmdResult<serde_json::Value> {
    crate::services::get_project(&state.db.pool, &profile_id, &project_id)
        .await
        .map_err(|e| e.to_api_error())?;
    Ok(
        match cve_svc::last_lookup_status(&state.db.pool, &project_id).await {
            Some((osv, nvd)) => serde_json::json!({ "osvAvailable": osv, "nvdAvailable": nvd }),
            None => serde_json::json!({ "osvAvailable": false, "nvdAvailable": false }),
        },
    )
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SetNvdKeyInput {
    pub profile_id: String,
    /// Empty string clears the key.
    pub api_key: String,
}

#[tauri::command]
pub async fn set_nvd_api_key_cmd(
    state: State<'_, AppState>,
    input: SetNvdKeyInput,
) -> CmdResult<()> {
    crate::services::get_profile(&state.db.pool, &input.profile_id)
        .await
        .map_err(|e| e.to_api_error())?;
    let key = input.api_key.trim().to_string();
    let value = if key.is_empty() {
        serde_json::json!(null)
    } else {
        serde_json::json!(key)
    };
    crate::services::set_setting(&state.db.pool, "nvd_api_key", &value)
        .await
        .map_err(|e| e.to_api_error())?;
    let _ = crate::services::audit(
        &state.db.pool,
        Some(&input.profile_id),
        if key.is_empty() {
            "nvd_key.cleared"
        } else {
            "nvd_key.updated"
        },
        Some("settings"),
        Some("nvd_api_key"),
        serde_json::json!({}),
    )
    .await;
    Ok(())
}

// ------------------------------------------------------------------ auth (password + avatar)

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SetPasswordInput {
    pub profile_id: String,
    pub password: String,
    #[serde(default)]
    pub current_password: Option<String>,
}

#[tauri::command]
pub async fn set_password_cmd(
    state: State<'_, AppState>,
    input: SetPasswordInput,
) -> CmdResult<()> {
    // Setting/changing requires the profile to exist (and current password
    // verified inside the service when one is already set).
    map_err(
        crate::auth_svc::set_password(
            &state.db.pool,
            &input.profile_id,
            &input.password,
            input.current_password.as_deref(),
        )
        .await,
    )
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClearPasswordInput {
    pub profile_id: String,
    pub current_password: String,
}

#[tauri::command]
pub async fn clear_password_cmd(
    state: State<'_, AppState>,
    input: ClearPasswordInput,
) -> CmdResult<()> {
    map_err(
        crate::auth_svc::clear_password(&state.db.pool, &input.profile_id, &input.current_password)
            .await,
    )
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnlockProfileInput {
    pub profile_id: String,
    pub password: String,
}

#[tauri::command]
pub async fn unlock_profile_cmd(
    state: State<'_, AppState>,
    input: UnlockProfileInput,
) -> CmdResult<bool> {
    map_err(crate::auth_svc::try_unlock(&state.db.pool, &input.profile_id, &input.password).await)
}

#[tauri::command]
pub async fn lock_profile_cmd(state: State<'_, AppState>, profile_id: String) -> CmdResult<()> {
    map_err(crate::auth_svc::lock(&state.db.pool, &profile_id).await)
}

#[tauri::command]
pub async fn profile_auth_state_cmd(
    state: State<'_, AppState>,
    profile_id: String,
) -> CmdResult<serde_json::Value> {
    let has = crate::auth_svc::has_password(&state.db.pool, &profile_id)
        .await
        .map_err(|e| e.to_api_error())?;
    let unlocked = crate::auth_svc::is_unlocked(&state.db.pool, &profile_id)
        .await
        .map_err(|e| e.to_api_error())?;
    Ok(serde_json::json!({ "hasPassword": has, "unlocked": unlocked }))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SetAvatarInput {
    pub profile_id: String,
    /// Base64 image data (or data URI). Frontend downscales to ≤512px first.
    pub image_base64: String,
}

#[tauri::command]
pub async fn set_avatar_cmd(
    state: State<'_, AppState>,
    input: SetAvatarInput,
) -> CmdResult<String> {
    map_err(
        crate::auth_svc::set_avatar(&state.db.pool, &input.profile_id, &input.image_base64).await,
    )
}

#[tauri::command]
pub async fn clear_avatar_cmd(state: State<'_, AppState>, profile_id: String) -> CmdResult<()> {
    map_err(crate::auth_svc::clear_avatar(&state.db.pool, &profile_id).await)
}

// ------------------------------------------------------------------ scan logs

#[tauri::command]
pub async fn get_scan_logs_cmd(
    state: State<'_, AppState>,
    profile_id: String,
    scan_id: String,
    limit: Option<i64>,
) -> CmdResult<Vec<crate::models::ScanLog>> {
    scans_svc::get_scan(&state.db.pool, &profile_id, &scan_id)
        .await
        .map_err(|e| e.to_api_error())?;
    map_err(scans_svc::list_logs(&state.db.pool, &scan_id, limit.unwrap_or(2000)).await)
}

// ------------------------------------------------------------------ robust scheduling (OS timer)

#[tauri::command]
pub async fn get_scheduler_status_cmd(
    state: State<'_, AppState>,
) -> CmdResult<crate::scheduler_svc::SchedulerStatus> {
    map_err(crate::scheduler_svc::scheduler_status(&state.db.pool).await)
}

#[tauri::command]
pub async fn install_scheduler_cmd(
    state: State<'_, AppState>,
    profile_id: String,
) -> CmdResult<crate::scheduler_svc::SchedulerStatus> {
    map_err(crate::scheduler_svc::install_scheduler(&state.db.pool, &profile_id).await)
}

#[tauri::command]
pub async fn remove_scheduler_cmd(state: State<'_, AppState>, profile_id: String) -> CmdResult<()> {
    map_err(crate::scheduler_svc::remove_scheduler(&state.db.pool, &profile_id).await)
}

#[tauri::command]
pub async fn get_nvd_key_status_cmd(
    state: State<'_, AppState>,
    profile_id: String,
) -> CmdResult<serde_json::Value> {
    crate::services::get_profile(&state.db.pool, &profile_id)
        .await
        .map_err(|e| e.to_api_error())?;
    let saved = crate::services::get_setting(&state.db.pool, "nvd_api_key")
        .await
        .ok()
        .flatten()
        .and_then(|v| v.as_str().map(|s| s.to_string()))
        .filter(|k| !k.trim().is_empty());
    let from_env = std::env::var("NVD_API_KEY")
        .ok()
        .filter(|k| !k.trim().is_empty());
    let mask = |k: &str| -> String {
        let t = k.trim();
        if t.len() <= 8 {
            "••••".to_string()
        } else {
            format!("{}••••{}", &t[..4], &t[t.len() - 4..])
        }
    };
    Ok(match (saved, from_env) {
        (Some(k), _) => {
            serde_json::json!({ "saved": true, "source": "settings", "masked": mask(&k) })
        }
        (None, Some(k)) => {
            serde_json::json!({ "saved": true, "source": "environment", "masked": mask(&k) })
        }
        _ => serde_json::json!({ "saved": false, "source": "none", "masked": null }),
    })
}
