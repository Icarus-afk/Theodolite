/**
 * Typed Tauri command wrappers (PRD 10.3).
 *
 * The webview never talks to scanners or the shell directly; every call
 * goes through one of these functions into the Rust core, which validates
 * inputs and enforces scope. Errors arrive as structured `ApiError`s and
 * are re-thrown as `ApiClientError` so components can branch on `code`.
 */
import { invoke } from "@tauri-apps/api/core";
import {
  ApiClientError,
  type ApiError,
  type Asset,
  type AssetDetail,
  type AssetFacets,
  type FindingFacets,
  type BackupResult,
  type CredentialEntry,
  type ProfileAuthState,
  type ScanLog,
  type SchedulerStatus,
  type CveLookupResult,
  type Technology,
  type DiagnosticsBundle,
  type Finding,
  type FindingDetail,
  type MonitoringEvent,
  type MonitoringRule,
  type Notification,
  type Report,
  type Scan,
  type ScanProfile,
  type ScanStage,
  type ToolExecution,
  type ToolInstallation,
  type AppInfo,
  type EffectiveScope,
  type LocalProfile,
  type Overview,
  type Project,
  type RuleEffect,
  type ScopeKind,
  type ScopePreview,
  type ScopeRevision,
  type ScopeRule,
  type SearchResultItem,
  type Settings,
  type ThemePreference,
  type Workspace,
} from "./types";

async function call<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  try {
    return await invoke<T>(cmd, args);
  } catch (err) {
    const e = err as ApiError;
    if (e && typeof e === "object" && "code" in e && "message" in e) {
      throw new ApiClientError(e);
    }
    throw new ApiClientError({
      code: "internal_error",
      message: err instanceof Error ? err.message : String(err),
    });
  }
}

// ------------------------------------------------------------------ profiles

export const listProfiles = () => call<LocalProfile[]>("list_profiles");

export const createProfile = (name: string) =>
  call<LocalProfile>("create_profile", { input: { name } });

export const setDefaultProfile = (id: string) =>
  call<LocalProfile>("set_default_profile", { id });

export const deleteProfile = (id: string) => call<void>("delete_profile", { id });

// ------------------------------------------------------------------ workspaces

export const listWorkspaces = (profileId: string) =>
  call<Workspace[]>("list_workspaces", { profileId });

export const createWorkspace = (
  profileId: string,
  name: string,
  description?: string | null,
) =>
  call<Workspace>("create_workspace", {
    input: { profileId, name, description: description ?? null },
  });

export const updateWorkspace = (
  profileId: string,
  id: string,
  patch: { name?: string; description?: string | null },
) =>
  call<Workspace>("update_workspace", {
    input: {
      profileId,
      id,
      name: patch.name ?? null,
      description:
        patch.description === undefined ? undefined : patch.description,
    },
  });

export const deleteWorkspace = (profileId: string, id: string) =>
  call<void>("delete_workspace", { profileId, id });

// ------------------------------------------------------------------ projects

export const listProjects = (profileId: string) =>
  call<Project[]>("list_projects", { profileId });

export const createProject = (
  profileId: string,
  workspaceId: string,
  name: string,
  description: string | null,
  tags: string[],
) =>
  call<Project>("create_project", {
    input: { profileId, workspaceId, name, description, tags },
  });

export const updateProject = (
  profileId: string,
  id: string,
  patch: { name?: string; description?: string | null; tags?: string[] },
) =>
  call<Project>("update_project", {
    input: {
      profileId,
      id,
      name: patch.name ?? null,
      description:
        patch.description === undefined ? undefined : patch.description,
      tags: patch.tags ?? null,
    },
  });

export const archiveProject = (profileId: string, id: string) =>
  call<Project>("archive_project", { profileId, id });

export const restoreProject = (profileId: string, id: string) =>
  call<Project>("restore_project", { profileId, id });

export const deleteProject = (profileId: string, id: string) =>
  call<void>("delete_project", { profileId, id });

// ------------------------------------------------------------------ scope

export const listScopeRules = (profileId: string, projectId: string) =>
  call<ScopeRule[]>("list_scope_rules", { profileId, projectId });

export const addScopeRule = (
  profileId: string,
  projectId: string,
  kind: ScopeKind,
  value: string,
  effect: RuleEffect,
  label?: string | null,
) =>
  call<ScopeRule>("add_scope_rule", {
    input: { profileId, projectId, kind, value, effect, label: label ?? null },
  });

export const deleteScopeRule = (
  profileId: string,
  projectId: string,
  ruleId: string,
) => call<void>("delete_scope_rule", { profileId, projectId, ruleId });

export const listScopeRevisions = (profileId: string, projectId: string) =>
  call<ScopeRevision[]>("list_scope_revisions", { profileId, projectId });

export const getEffectiveScope = (profileId: string, projectId: string) =>
  call<EffectiveScope>("get_effective_scope", { profileId, projectId });

export const previewScope = (profileId: string, projectId: string, target: string) =>
  call<ScopePreview>("preview_scope", {
    input: { profileId, projectId, target },
  });

// ------------------------------------------------------------------ overview / settings / search

export const getOverview = (
  profileId: string,
  projectId?: string | null,
  workspaceId?: string | null,
) =>
  call<Overview>("get_overview", {
    profileId,
    projectId: projectId ?? null,
    workspaceId: workspaceId ?? null,
  });

export const getSettings = () => call<Settings>("get_settings");

export const updateSettings = (patch: {
  activeProfileId?: string | null;
  theme?: ThemePreference;
  sidebarCollapsed?: boolean;
  telemetryEnabled?: boolean;
}) =>
  call<Settings>("update_settings", {
    input: {
      activeProfileId:
        patch.activeProfileId === undefined
          ? undefined
          : patch.activeProfileId,
      theme: patch.theme ?? null,
      sidebarCollapsed: patch.sidebarCollapsed ?? null,
      telemetryEnabled: patch.telemetryEnabled ?? null,
    },
  });

export const globalSearch = (
  profileId: string,
  query: string,
  workspaceId?: string | null,
) =>
  call<SearchResultItem[]>("global_search", {
    profileId,
    query,
    workspaceId: workspaceId ?? null,
  });

export const getAppInfo = () => call<AppInfo>("app_info");

// ------------------------------------------------------------------ Phase 2+: scans

export const listScanProfiles = (profileId: string, projectId?: string | null) =>
  call<ScanProfile[]>("list_scan_profiles_cmd", { profileId, projectId: projectId ?? null });

export const createScanProfile = (
  profileId: string,
  projectId: string,
  name: string,
  config: Record<string, unknown>,
) =>
  call<ScanProfile>("create_scan_profile_cmd", {
    input: { profileId, projectId, name, config },
  });

export const listScans = (
  profileId: string,
  projectId?: string | null,
  limit = 50,
  offset = 0,
) =>
  call<[Scan[], number]>("list_scans_cmd", {
    profileId,
    projectId: projectId ?? null,
    limit,
    offset,
  });

export const getScan = (profileId: string, scanId: string) =>
  call<Scan>("get_scan_cmd", { profileId, scanId });

export const getScanStages = (profileId: string, scanId: string) =>
  call<ScanStage[]>("get_scan_stages_cmd", { profileId, scanId });

export const startScan = (input: {
  profileId: string;
  projectId: string;
  scanProfile: string;
  stages?: string[] | null;
  confirmed: boolean;
  credentialId?: string | null;
  isRetest?: boolean;
  retestSourcePrefix?: string | null;
  config?: Record<string, unknown> | null;
}) =>
  call<Record<string, unknown>>("start_scan_cmd", {
    input: {
      profileId: input.profileId,
      projectId: input.projectId,
      scanProfile: input.scanProfile,
      stages: input.stages ?? null,
      confirmed: input.confirmed,
      credentialId: input.credentialId ?? null,
      isRetest: input.isRetest ?? false,
      retestSourcePrefix: input.retestSourcePrefix ?? null,
      config: input.config ?? null,
    },
  });

export const cancelScan = (profileId: string, scanId: string) =>
  call<Record<string, unknown>>("cancel_scan_cmd", { profileId, scanId });

export const cancelAllScans = () => call<number>("cancel_all_scans_cmd");

// ------------------------------------------------------------------ assets

export const listAssets = (
  profileId: string,
  projectId: string,
  opts?: {
    assetType?: string | null;
    status?: string | null;
    query?: string;
    limit?: number;
    offset?: number;
    sort?: string | null;
    withFindings?: boolean | null;
  },
) =>
  call<[Asset[], number]>("list_assets_cmd", {
    profileId,
    projectId,
    assetType: opts?.assetType ?? null,
    status: opts?.status ?? null,
    query: opts?.query ?? "",
    limit: opts?.limit ?? 100,
    offset: opts?.offset ?? 0,
    sort: opts?.sort ?? null,
    withFindings: opts?.withFindings ?? null,
  });

export const getAssetFacets = (profileId: string, projectId: string) =>
  call<AssetFacets>("asset_facets_cmd", { profileId, projectId });

export const getAsset = (profileId: string, assetId: string) =>
  call<Asset>("get_asset_cmd", { profileId, assetId });

export const getAssetDetail = (profileId: string, assetId: string) =>
  call<AssetDetail>("get_asset_detail_cmd", { profileId, assetId });

export const setAssetStatus = (profileId: string, assetId: string, status: string) =>
  call<Asset>("set_asset_status_cmd", { profileId, assetId, status });

// ------------------------------------------------------------------ findings

export const listFindings = (
  profileId: string,
  opts?: {
    projectId?: string | null;
    severity?: string | null;
    status?: string | null;
    query?: string;
    limit?: number;
    offset?: number;
    category?: string | null;
  },
) =>
  call<[Finding[], number]>("list_findings_cmd", {
    profileId,
    projectId: opts?.projectId ?? null,
    severity: opts?.severity ?? null,
    status: opts?.status ?? null,
    query: opts?.query ?? "",
    limit: opts?.limit ?? 100,
    offset: opts?.offset ?? 0,
    category: opts?.category ?? null,
  });

export const getFindingFacets = (
  profileId: string,
  opts?: {
    projectId?: string | null;
    severity?: string | null;
    status?: string | null;
    query?: string;
    category?: string | null;
  },
) =>
  call<FindingFacets>("finding_facets_cmd", {
    profileId,
    projectId: opts?.projectId ?? null,
    severity: opts?.severity ?? null,
    status: opts?.status ?? null,
    query: opts?.query ?? "",
    category: opts?.category ?? null,
  });

export const bulkSetFindingStatus = (
  profileId: string,
  findingIds: string[],
  status: string,
  note?: string | null,
) =>
  call<number>("bulk_set_finding_status_cmd", {
    input: { profileId, findingIds, status, note: note ?? null },
  });

export const getFinding = (profileId: string, findingId: string) =>
  call<Finding>("get_finding_cmd", { profileId, findingId });

export const getFindingDetail = (profileId: string, findingId: string) =>
  call<FindingDetail>("get_finding_detail_cmd", { profileId, findingId });

export const setFindingStatus = (
  profileId: string,
  findingId: string,
  status: string,
  note?: string | null,
) =>
  call<Finding>("set_finding_status_cmd", {
    input: { profileId, findingId, status, note: note ?? null },
  });

export const addFindingNote = (profileId: string, findingId: string, note: string) =>
  call<Finding>("add_finding_note_cmd", {
    input: { profileId, findingId, note },
  });

export const retestFinding = (input: {
  profileId: string;
  projectId: string;
  scanProfile: string;
  stages?: string[] | null;
  confirmed: boolean;
  credentialId?: string | null;
}) =>
  call<Record<string, unknown>>("retest_finding_cmd", {
    input: {
      profileId: input.profileId,
      projectId: input.projectId,
      scanProfile: input.scanProfile,
      stages: input.stages ?? null,
      confirmed: input.confirmed,
      credentialId: input.credentialId ?? null,
    },
  });

// ------------------------------------------------------------------ tools

export const listTools = () => call<ToolInstallation[]>("list_tools_cmd");

export const detectTools = () => call<ToolInstallation[]>("detect_tools_cmd");

export const listToolExecutions = (adapterId?: string | null, limit = 50) =>
  call<ToolExecution[]>("list_tool_executions_cmd", {
    adapterId: adapterId ?? null,
    limit,
  });

export const installTool = (profileId: string, adapterId: string) =>
  call<ToolInstallation>("install_tool_cmd", {
    input: { profileId, adapterId },
  });

export const removeTool = (profileId: string, adapterId: string) =>
  call<void>("remove_tool_cmd", { profileId, adapterId });

// ------------------------------------------------------------------ monitoring

export const createMonitoringRule = (input: {
  profileId: string;
  projectId: string;
  name: string;
  schedule: string;
  cronExpression?: string | null;
  scanProfileKey?: string | null;
}) =>
  call<MonitoringRule>("create_monitoring_rule_cmd", {
    input: {
      profileId: input.profileId,
      projectId: input.projectId,
      name: input.name,
      schedule: input.schedule,
      cronExpression: input.cronExpression ?? null,
      scanProfileKey: input.scanProfileKey ?? null,
    },
  });

export const listMonitoringRules = (profileId: string, projectId: string) =>
  call<MonitoringRule[]>("list_monitoring_rules_cmd", { profileId, projectId });

export const setMonitoringRuleEnabled = (
  profileId: string,
  ruleId: string,
  enabled: boolean,
) =>
  call<MonitoringRule>("set_monitoring_rule_enabled_cmd", {
    profileId,
    ruleId,
    enabled,
  });

export const deleteMonitoringRule = (profileId: string, ruleId: string) =>
  call<void>("delete_monitoring_rule_cmd", { profileId, ruleId });

export const listMonitoringEvents = (
  profileId: string,
  projectId: string,
  limit = 100,
) =>
  call<MonitoringEvent[]>("list_monitoring_events_cmd", {
    profileId,
    projectId,
    limit,
  });

export const acknowledgeMonitoringEvent = (profileId: string, eventId: string) =>
  call<void>("acknowledge_monitoring_event_cmd", { profileId, eventId });

export const listNotifications = (
  profileId: string,
  unreadOnly = false,
  limit = 50,
) =>
  call<Notification[]>("list_notifications_cmd", {
    profileId,
    unreadOnly,
    limit,
  });

export const acknowledgeNotification = (profileId: string, notificationId: string) =>
  call<void>("acknowledge_notification_cmd", { profileId, notificationId });

export const notificationCount = (profileId: string) =>
  call<number>("notification_count_cmd", { profileId });

// ------------------------------------------------------------------ reports / backup / diagnostics

export const generateReport = (input: {
  profileId: string;
  projectId: string;
  scanId?: string | null;
  format: string;
  title?: string | null;
}) =>
  call<Report>("generate_report_cmd", {
    input: {
      profileId: input.profileId,
      projectId: input.projectId,
      scanId: input.scanId ?? null,
      format: input.format,
      title: input.title ?? null,
    },
  });

export const listReports = (profileId: string, projectId: string) =>
  call<Report[]>("list_reports_cmd", { profileId, projectId });

export const getReport = (profileId: string, reportId: string) =>
  call<Report>("get_report_cmd", { profileId, reportId });

export const exportReport = (profileId: string, reportId: string, path: string) =>
  call<string>("export_report_cmd", { profileId, reportId, path });

export const createBackup = () => call<BackupResult>("create_backup_cmd");

export const validateBackup = (path: string) =>
  call<string>("validate_backup_cmd", { input: { path } });

export const stageRestore = (path: string) =>
  call<Record<string, unknown>>("stage_restore_cmd", { input: { path } });

export const getDiagnostics = () => call<DiagnosticsBundle>("get_diagnostics_cmd");

// ------------------------------------------------------------------ credentials

export const createCredential = (input: {
  profileId: string;
  projectId: string;
  label: string;
  kind: string;
  secret: string;
}) =>
  call<CredentialEntry>("create_credential_cmd", { input });

export const listCredentials = (profileId: string, projectId: string) =>
  call<CredentialEntry[]>("list_credentials_cmd", { profileId, projectId });

export const deleteCredential = (profileId: string, credentialId: string) =>
  call<void>("delete_credential_cmd", { profileId, credentialId });

// ------------------------------------------------------------------ code security

export const runCodeScan = (input: {
  profileId: string;
  projectId: string;
  path: string;
  tool: string;
  config?: string | null;
  scanners?: string | null;
  confirmed: boolean;
}) =>
  call<Record<string, unknown>>("run_code_scan_cmd", { input });

// ------------------------------------------------------------------ CVE intelligence

export const lookupCves = (profileId: string, projectId: string) =>
  call<CveLookupResult>("lookup_cves_cmd", {
    input: { profileId, projectId },
  });

export const listTechnologies = (profileId: string, projectId: string) =>
  call<Technology[]>("list_technologies_cmd", { profileId, projectId });

export const getCveLastStatus = (profileId: string, projectId: string) =>
  call<{ osvAvailable: boolean; nvdAvailable: boolean }>("cve_last_status_cmd", {
    profileId,
    projectId,
  });

export const cveLastChecked = (profileId: string, projectId: string) =>
  call<string | null>("cve_last_checked_cmd", { profileId, projectId });

export const setNvdApiKey = (profileId: string, apiKey: string) =>
  call<void>("set_nvd_api_key_cmd", { input: { profileId, apiKey } });

// ------------------------------------------------------------------ auth + scan logs

export type { ScanLog, ProfileAuthState };

export const setPassword = (profileId: string, password: string, currentPassword?: string | null) =>
  call<void>("set_password_cmd", {
    input: { profileId, password, currentPassword: currentPassword ?? null },
  });

export const clearPassword = (profileId: string, currentPassword: string) =>
  call<void>("clear_password_cmd", { input: { profileId, currentPassword } });

export const unlockProfile = (profileId: string, password: string) =>
  call<boolean>("unlock_profile_cmd", { input: { profileId, password } });

export const lockProfile = (profileId: string) =>
  call<void>("lock_profile_cmd", { profileId });

export const profileAuthState = (profileId: string) =>
  call<ProfileAuthState>("profile_auth_state_cmd", { profileId });

export const setAvatar = (profileId: string, imageBase64: string) =>
  call<string>("set_avatar_cmd", { input: { profileId, imageBase64 } });

export const clearAvatar = (profileId: string) =>
  call<void>("clear_avatar_cmd", { profileId });

export const getScanLogs = (profileId: string, scanId: string, limit = 2000) => {
  if (!scanId) return Promise.resolve([] as ScanLog[]);
  return call<ScanLog[]>("get_scan_logs_cmd", { profileId, scanId, limit });
};

// ------------------------------------------------------------------ robust scheduling

export const getSchedulerStatus = () =>
  call<SchedulerStatus>("get_scheduler_status_cmd");

export const installScheduler = (profileId: string) =>
  call<SchedulerStatus>("install_scheduler_cmd", { profileId });

export const removeScheduler = (profileId: string) =>
  call<void>("remove_scheduler_cmd", { profileId });

export interface NvdKeyStatus {
  saved: boolean;
  source: "settings" | "environment" | "none";
  masked: string | null;
}

export const getNvdKeyStatus = (profileId: string) =>
  call<NvdKeyStatus>("get_nvd_key_status_cmd", { profileId });
