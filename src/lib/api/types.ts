/**
 * Wire types for the Rust core. These mirror `src-tauri/src/models.rs`
 * exactly (camelCase). Keep the two in sync when adding commands.
 */

export interface ApiError {
  code: string;
  message: string;
  details?: string;
}

/** Thrown by invoke wrappers; carries the structured Rust error. */
export class ApiClientError extends Error {
  readonly code: string;
  readonly details?: string;

  constructor(err: ApiError) {
    super(err.message);
    this.name = "ApiClientError";
    this.code = err.code;
    this.details = err.details;
  }
}

export function toApiError(err: unknown): ApiError {
  if (err instanceof ApiClientError) {
    return { code: err.code, message: err.message, details: err.details };
  }
  if (
    err !== null &&
    typeof err === "object" &&
    "code" in err &&
    "message" in err
  ) {
    const e = err as { code?: string; message?: string; details?: string };
    if (typeof e.code === "string" && typeof e.message === "string") {
      return { code: e.code, message: e.message, details: e.details };
    }
  }
  if (err instanceof Error) {
    return { code: "internal_error", message: err.message };
  }
  return { code: "internal_error", message: String(err) };
}

// ------------------------------------------------------------------ domain

export interface LocalProfile {
  id: string;
  name: string;
  avatarColor: string;
  avatarUrl: string | null;
  hasPassword: boolean;
  isDefault: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface Workspace {
  id: string;
  profileId: string;
  name: string;
  description: string | null;
  createdAt: string;
  updatedAt: string;
}

export type ProjectStatus = "active" | "archived";

export interface Project {
  id: string;
  workspaceId: string;
  profileId: string;
  name: string;
  slug: string;
  description: string | null;
  tags: string[];
  status: ProjectStatus;
  archivedAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export type ScopeKind =
  | "domain"
  | "hostname"
  | "ip_address"
  | "cidr"
  | "url"
  | "repository";

export type RuleEffect = "allow" | "deny";

export interface ScopeRule {
  id: string;
  projectId: string;
  kind: ScopeKind;
  value: string;
  effect: RuleEffect;
  label: string | null;
  warnings: string[];
  createdAt: string;
  updatedAt: string;
}

/** Stored snapshot rule (scope_revisions.snapshot). */
export interface StoredScopeRule {
  id: string;
  project_id: string;
  kind: ScopeKind;
  value: string;
  effect: RuleEffect;
  label: string | null;
  created_at: string;
  updated_at: string;
}

export interface ScopeRevision {
  id: string;
  projectId: string;
  revision: number;
  rules: StoredScopeRule[];
  rulesHash: string;
  createdBy: string | null;
  createdAt: string;
}

export interface EffectiveScopeEntry {
  ruleId: string;
  kind: ScopeKind;
  value: string;
  effect: RuleEffect;
  label: string | null;
  description: string;
  warnings: string[];
}

export interface EffectiveScope {
  projectId: string;
  allowCount: number;
  denyCount: number;
  entries: EffectiveScopeEntry[];
  warnings: string[];
}

export type ScopeVerdict = "allow" | "deny" | "no_match" | "invalid_target";

export interface ScopePreview {
  target: string;
  verdict: ScopeVerdict;
  reason: string;
  matchedAllowRuleId: string | null;
  matchedDenyRuleId: string | null;
}

export interface SeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  informational: number;
}

export interface FindingStatusCounts {
  new: number;
  confirmed: number;
  falsePositive: number;
  acceptedRisk: number;
  fixed: number;
  reopened: number;
}

export interface OverviewCounts {
  workspaceCount: number;
  projectCount: number;
  assetCount: number;
  findingsTotal: number;
  findingsBySeverity: SeverityCounts;
  findingsByStatus: FindingStatusCounts;
  scanCount: number;
  failedScanCount: number;
}

export interface RecentScan {
  id: string;
  projectId: string;
  projectName: string;
  status: string;
  startedAt: string | null;
  finishedAt: string | null;
  createdAt: string;
}

export interface RecentChange {
  kind: string;
  message: string;
  projectId: string | null;
  createdAt: string;
}

export interface Overview {
  counts: OverviewCounts;
  recentScans: RecentScan[];
  recentChanges: RecentChange[];
  toolsNeedingAttention: number;
}

export type ThemePreference = "light" | "dark" | "system";

export interface Settings {
  activeProfileId: string | null;
  theme: ThemePreference;
  sidebarCollapsed: boolean;
  telemetryEnabled: boolean;
}

export interface SearchResultItem {
  kind: "workspace" | "project" | "scope_rule" | "finding" | "asset" | "scan";
  id: string;
  title: string;
  subtitle: string;
  projectId: string | null;
  workspaceId: string | null;
}

export interface AppInfo {
  version: string;
  databasePath: string;
}

// ------------------------------------------------------------------ Phase 2+: scans, assets, findings, tools

export interface ScanProfile {
  id: string;
  projectId: string | null;
  name: string;
  isBuiltin: boolean;
  config: Record<string, unknown>;
  createdAt: string;
  updatedAt: string;
}

export interface Scan {
  id: string;
  projectId: string;
  profileId: string | null;
  profileSnapshot: Record<string, unknown>;
  scopeRevision: number | null;
  scopeSnapshot: unknown[];
  initiatedBy: string | null;
  correlationId: string;
  status: string;
  startedAt: string | null;
  finishedAt: string | null;
  summary: Record<string, unknown>;
  errorDetails: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface ScanStage {
  id: string;
  scanId: string;
  stageKey: string;
  status: string;
  startedAt: string | null;
  finishedAt: string | null;
  details: Record<string, unknown>;
  errorDetails: string | null;
}

export interface ScanProgressEvent {
  scanId: string;
  correlationId: string;
  stageKey: string;
  status: string;
  message: string;
  counts: Record<string, unknown>;
}

export interface Asset {
  id: string;
  projectId: string;
  assetType: string;
  canonicalValue: string;
  displayName: string | null;
  status: string;
  findingCount: number;
  firstSeenAt: string;
  lastSeenAt: string;
  discoverySource: string | null;
  metadata: Record<string, unknown>;
  createdAt: string;
  updatedAt: string;
}

export interface AssetObservation {
  id: string;
  assetId: string;
  scanId: string | null;
  source: string;
  observedAt: string;
  payload: Record<string, unknown>;
}

export interface AssetRelationship {
  id: string;
  projectId: string;
  fromAssetId: string;
  toAssetId: string;
  relation: string;
  createdAt: string;
}

export interface AssetDetail {
  asset: Asset;
  observations: AssetObservation[];
  relationships: AssetRelationship[];
  relatedAssets: Asset[];
}

export type Severity = "critical" | "high" | "medium" | "low" | "informational";
export type FindingStatus =
  | "new"
  | "confirmed"
  | "false_positive"
  | "accepted_risk"
  | "fixed"
  | "reopened";

export interface Finding {
  id: string;
  projectId: string;
  assetId: string | null;
  fingerprint: string;
  title: string;
  description: string | null;
  category: string | null;
  severity: Severity;
  scannerSeverity: string | null;
  confidence: string;
  status: FindingStatus;
  location: string | null;
  remediation: string | null;
  externalRefs: string[];
  firstDetectedAt: string;
  lastDetectedAt: string;
  fixedAt: string | null;
  reopenedAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface FindingObservation {
  id: string;
  findingId: string;
  scanId: string | null;
  source: string;
  scannerSeverity: string | null;
  observedAt: string;
  payload: Record<string, unknown>;
}

export interface Evidence {
  id: string;
  findingId: string | null;
  assetId: string | null;
  evidenceType: string;
  sourceAdapter: string | null;
  collectedAt: string;
  content: string | null;
  artifactPath: string | null;
  contentHash: string | null;
  redactionMetadata: Record<string, unknown>;
  createdAt: string;
}

export interface FindingStatusHistoryEntry {
  id: string;
  findingId: string;
  fromStatus: string | null;
  toStatus: string;
  changedBy: string | null;
  note: string | null;
  createdAt: string;
}

export interface FacetCount {
  key: string;
  count: number;
}

export interface FindingFacets {
  total: number;
  bySeverity: SeverityCounts;
  byStatus: FindingStatusCounts;
  byCategory: FacetCount[];
}

export interface AssetFacets {
  total: number;
  byType: FacetCount[];
  byStatus: FacetCount[];
  withFindings: number;
}

export interface FindingDetail {
  finding: Finding;
  observations: FindingObservation[];
  evidence: Evidence[];
  statusHistory: FindingStatusHistoryEntry[];
  asset: Asset | null;
}

export interface ToolInstallation {
  id: string;
  adapterId: string;
  displayName: string;
  binaryPath: string | null;
  version: string | null;
  source: string | null;
  status: string;
  lastCheckedAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface ToolExecution {
  id: string;
  scanId: string | null;
  adapterId: string;
  correlationId: string;
  commandArgv: string[];
  exitCode: number | null;
  durationMs: number | null;
  stdoutSummary: string | null;
  stderrSummary: string | null;
  startedAt: string;
  finishedAt: string | null;
}

export interface MonitoringRule {
  id: string;
  projectId: string;
  profileId: string | null;
  name: string;
  schedule: string;
  cronExpression: string | null;
  enabled: boolean;
  lastRunAt: string | null;
  nextRunAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface MonitoringEvent {
  id: string;
  projectId: string;
  ruleId: string | null;
  eventType: string;
  assetId: string | null;
  details: Record<string, unknown>;
  acknowledged: boolean;
  createdAt: string;
}

export interface Report {
  id: string;
  projectId: string;
  scanId: string | null;
  title: string;
  format: string;
  artifactPath: string | null;
  contentSnapshot: string | null;
  generatedBy: string | null;
  createdAt: string;
}

export interface Notification {
  id: string;
  profileId: string | null;
  projectId: string | null;
  kind: string;
  title: string;
  body: string | null;
  entityType: string | null;
  entityId: string | null;
  acknowledged: boolean;
  createdAt: string;
}

export interface CredentialEntry {
  id: string;
  projectId: string;
  profileId: string | null;
  label: string;
  kind: string;
  createdAt: string;
  updatedAt: string;
}

export interface DiagnosticsBundle {
  appVersion: string;
  databasePath: string;
  counts: Record<string, unknown>;
  recentAudit: Record<string, unknown>[];
  generatedAt: string;
}

export interface BackupResult {
  path: string;
  bytes: number;
  tables: number;
  createdAt: string;
}

export interface Technology {
  slug: string;
  name: string;
  version: string | null;
  category: string;
  cpe: string | null;
  ecosystem: string | null;
  package: string | null;
  confidence: number;
  evidence: string[];
  assetCount: number;
  findingCount: number;
}

export interface CveLookupResult {
  projectId: string;
  checkedAt: string;
  technologiesChecked: number;
  findingsCreated: number;
  findingsRefreshed: number;
  osvAvailable: boolean;
  nvdAvailable: boolean;
  notes: string[];
  technologies: Technology[];
}

export interface ScanLog {
  id: string;
  scanId: string;
  projectId: string;
  stageKey: string;
  level: "debug" | "info" | "success" | "warn" | "error";
  message: string;
  createdAt: string;
}

export interface ProfileAuthState {
  hasPassword: boolean;
  unlocked: boolean;
}

export interface SchedulerStatus {
  mechanism: string;
  installed: boolean;
  active: boolean;
  binaryPath: string;
  heartbeatAt: string | null;
  heartbeatSource: string | null;
  detail: string;
}
