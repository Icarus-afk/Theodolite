-- Theodolite initial schema (migration 0001)
-- Phase 1 implements identity, workspaces, projects, scope, settings, and
-- audit. Scan/finding/monitoring tables are created now (per PRD section
-- 10.4) so later phases do not need destructive schema changes; they remain
-- empty until their services land.

PRAGMA foreign_keys = ON;

-- ---------------------------------------------------------------- profiles
CREATE TABLE local_profiles (
    id         TEXT PRIMARY KEY,
    name       TEXT NOT NULL,
    avatar_color TEXT NOT NULL DEFAULT '#0052CC',
    is_default INTEGER NOT NULL DEFAULT 0 CHECK (is_default IN (0, 1)),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX idx_profiles_one_default ON local_profiles(is_default) WHERE is_default = 1;
CREATE UNIQUE INDEX idx_profiles_name_ci ON local_profiles(lower(name));

-- ---------------------------------------------------------------- workspaces
CREATE TABLE workspaces (
    id          TEXT PRIMARY KEY,
    profile_id  TEXT NOT NULL REFERENCES local_profiles(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    description TEXT,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);
CREATE INDEX idx_workspaces_profile ON workspaces(profile_id);

-- ---------------------------------------------------------------- projects
CREATE TABLE projects (
    id           TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    profile_id   TEXT NOT NULL REFERENCES local_profiles(id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    slug         TEXT NOT NULL,
    description  TEXT,
    tags         TEXT NOT NULL DEFAULT '[]',          -- JSON array of strings
    status       TEXT NOT NULL DEFAULT 'active'
                 CHECK (status IN ('active', 'archived')),
    archived_at  TEXT,
    created_at   TEXT NOT NULL,
    updated_at   TEXT NOT NULL,
    UNIQUE (workspace_id, slug)
);
CREATE INDEX idx_projects_workspace ON projects(workspace_id);
CREATE INDEX idx_projects_profile ON projects(profile_id);

-- ---------------------------------------------------------------- scope
CREATE TABLE scope_rules (
    id         TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    kind       TEXT NOT NULL CHECK (kind IN ('domain','hostname','ip_address','cidr','url','repository')),
    value      TEXT NOT NULL,                          -- normalized/canonical form
    effect     TEXT NOT NULL DEFAULT 'allow' CHECK (effect IN ('allow','deny')),
    label      TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (project_id, kind, value, effect)
);
CREATE INDEX idx_scope_rules_project ON scope_rules(project_id);

CREATE TABLE scope_revisions (
    id           TEXT PRIMARY KEY,
    project_id   TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    revision     INTEGER NOT NULL,
    snapshot     TEXT NOT NULL,                        -- JSON array of normalized rules
    rules_hash   TEXT NOT NULL,                        -- SHA-256 hex of canonical snapshot
    created_by   TEXT,                                 -- local profile id
    created_at   TEXT NOT NULL,
    UNIQUE (project_id, revision)
);
CREATE INDEX idx_scope_revisions_project ON scope_revisions(project_id, revision DESC);

-- ---------------------------------------------------------------- scan profiles (Phase 2+)
CREATE TABLE scan_profiles (
    id           TEXT PRIMARY KEY,
    project_id   TEXT REFERENCES projects(id) ON DELETE CASCADE,  -- NULL = built-in
    name         TEXT NOT NULL,
    is_builtin   INTEGER NOT NULL DEFAULT 0 CHECK (is_builtin IN (0,1)),
    config       TEXT NOT NULL DEFAULT '{}',           -- JSON: stages, limits, checks
    created_at   TEXT NOT NULL,
    updated_at   TEXT NOT NULL
);

-- ---------------------------------------------------------------- scans (Phase 2+)
CREATE TABLE scans (
    id              TEXT PRIMARY KEY,
    project_id      TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    profile_id      TEXT REFERENCES scan_profiles(id) ON DELETE SET NULL,
    profile_snapshot TEXT NOT NULL DEFAULT '{}',
    scope_revision  INTEGER,
    scope_snapshot  TEXT NOT NULL DEFAULT '[]',
    initiated_by    TEXT,                              -- local profile id
    correlation_id  TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'draft'
                    CHECK (status IN ('draft','awaiting_confirmation','queued','running','cancelling','completed','completed_with_errors','failed','cancelled')),
    started_at      TEXT,
    finished_at     TEXT,
    summary         TEXT NOT NULL DEFAULT '{}',
    error_details   TEXT,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL
);
CREATE INDEX idx_scans_project ON scans(project_id, created_at DESC);
CREATE INDEX idx_scans_correlation ON scans(correlation_id);

CREATE TABLE scan_stages (
    id         TEXT PRIMARY KEY,
    scan_id    TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    stage_key  TEXT NOT NULL,
    status     TEXT NOT NULL DEFAULT 'queued'
               CHECK (status IN ('queued','running','completed','completed_with_errors','failed','cancelled','skipped')),
    started_at TEXT,
    finished_at TEXT,
    details    TEXT NOT NULL DEFAULT '{}',
    error_details TEXT,
    UNIQUE (scan_id, stage_key)
);

-- ---------------------------------------------------------------- tools (Phase 2+)
CREATE TABLE tool_installations (
    id            TEXT PRIMARY KEY,
    adapter_id    TEXT NOT NULL UNIQUE,
    display_name  TEXT NOT NULL,
    binary_path   TEXT,
    version       TEXT,
    source        TEXT,
    status        TEXT NOT NULL DEFAULT 'unknown'
                  CHECK (status IN ('installed','missing','incompatible','unknown')),
    last_checked_at TEXT,
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL
);

CREATE TABLE tool_executions (
    id             TEXT PRIMARY KEY,
    scan_id        TEXT REFERENCES scans(id) ON DELETE SET NULL,
    adapter_id     TEXT NOT NULL,
    correlation_id TEXT NOT NULL,
    command_argv   TEXT NOT NULL DEFAULT '[]',         -- JSON array, sanitized
    exit_code      INTEGER,
    duration_ms    INTEGER,
    stdout_summary TEXT,
    stderr_summary TEXT,
    started_at     TEXT NOT NULL,
    finished_at    TEXT
);
CREATE INDEX idx_tool_executions_scan ON tool_executions(scan_id);

-- ---------------------------------------------------------------- assets (Phase 2+)
CREATE TABLE assets (
    id           TEXT PRIMARY KEY,
    project_id   TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    asset_type   TEXT NOT NULL,
    canonical_value TEXT NOT NULL,
    display_name TEXT,
    status       TEXT NOT NULL DEFAULT 'unknown'
                 CHECK (status IN ('active','inactive','unknown','archived')),
    first_seen_at TEXT NOT NULL,
    last_seen_at  TEXT NOT NULL,
    discovery_source TEXT,
    metadata     TEXT NOT NULL DEFAULT '{}',
    created_at   TEXT NOT NULL,
    updated_at   TEXT NOT NULL,
    UNIQUE (project_id, asset_type, canonical_value)
);
CREATE INDEX idx_assets_project ON assets(project_id, asset_type);

CREATE TABLE asset_observations (
    id          TEXT PRIMARY KEY,
    asset_id    TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    scan_id     TEXT REFERENCES scans(id) ON DELETE SET NULL,
    source      TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    payload     TEXT NOT NULL DEFAULT '{}'             -- JSON observation data
);
CREATE INDEX idx_asset_observations_asset ON asset_observations(asset_id, observed_at DESC);

CREATE TABLE asset_relationships (
    id          TEXT PRIMARY KEY,
    project_id  TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    from_asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    to_asset_id   TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    relation    TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    UNIQUE (from_asset_id, to_asset_id, relation)
);

-- ---------------------------------------------------------------- findings (Phase 4)
CREATE TABLE findings (
    id                TEXT PRIMARY KEY,
    project_id        TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    asset_id          TEXT REFERENCES assets(id) ON DELETE SET NULL,
    fingerprint       TEXT NOT NULL,
    title             TEXT NOT NULL,
    description       TEXT,
    category          TEXT,
    severity          TEXT NOT NULL DEFAULT 'informational'
                      CHECK (severity IN ('informational','low','medium','high','critical')),
    scanner_severity  TEXT,
    confidence        TEXT NOT NULL DEFAULT 'low'
                      CHECK (confidence IN ('low','medium','high')),
    status            TEXT NOT NULL DEFAULT 'new'
                      CHECK (status IN ('new','confirmed','false_positive','accepted_risk','fixed','reopened')),
    location          TEXT,
    remediation       TEXT,
    external_refs     TEXT NOT NULL DEFAULT '[]',      -- JSON array of URLs
    first_detected_at TEXT NOT NULL,
    last_detected_at  TEXT NOT NULL,
    fixed_at          TEXT,
    reopened_at       TEXT,
    created_at        TEXT NOT NULL,
    updated_at        TEXT NOT NULL,
    UNIQUE (project_id, fingerprint)
);
CREATE INDEX idx_findings_project ON findings(project_id, severity, status);

CREATE TABLE finding_observations (
    id          TEXT PRIMARY KEY,
    finding_id  TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    scan_id     TEXT REFERENCES scans(id) ON DELETE SET NULL,
    source      TEXT NOT NULL,                          -- adapter/tool that reported it
    scanner_severity TEXT,
    observed_at TEXT NOT NULL,
    payload     TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX idx_finding_observations_finding ON finding_observations(finding_id);

CREATE TABLE evidence (
    id               TEXT PRIMARY KEY,
    finding_id       TEXT REFERENCES findings(id) ON DELETE CASCADE,
    asset_id         TEXT REFERENCES assets(id) ON DELETE SET NULL,
    evidence_type    TEXT NOT NULL,
    source_adapter   TEXT,
    collected_at     TEXT NOT NULL,
    content          TEXT,                             -- redacted inline content
    artifact_path    TEXT,                             -- large artifacts stored separately
    content_hash     TEXT,
    redaction_metadata TEXT NOT NULL DEFAULT '{}',
    created_at       TEXT NOT NULL
);
CREATE INDEX idx_evidence_finding ON evidence(finding_id);

CREATE TABLE finding_status_history (
    id          TEXT PRIMARY KEY,
    finding_id  TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    from_status TEXT,
    to_status   TEXT NOT NULL,
    changed_by  TEXT,                                  -- local profile id
    note        TEXT,
    created_at  TEXT NOT NULL
);
CREATE INDEX idx_finding_history_finding ON finding_status_history(finding_id, created_at DESC);

-- ---------------------------------------------------------------- monitoring (Phase 5)
CREATE TABLE monitoring_rules (
    id              TEXT PRIMARY KEY,
    project_id      TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    profile_id      TEXT REFERENCES scan_profiles(id) ON DELETE SET NULL,
    name            TEXT NOT NULL,
    schedule        TEXT NOT NULL DEFAULT 'manual'
                    CHECK (schedule IN ('manual','daily','weekly','custom')),
    cron_expression TEXT,
    enabled         INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
    last_run_at     TEXT,
    next_run_at     TEXT,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL
);
CREATE INDEX idx_monitoring_project ON monitoring_rules(project_id);

CREATE TABLE monitoring_events (
    id             TEXT PRIMARY KEY,
    project_id     TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    rule_id        TEXT REFERENCES monitoring_rules(id) ON DELETE SET NULL,
    event_type     TEXT NOT NULL,
    asset_id       TEXT REFERENCES assets(id) ON DELETE SET NULL,
    details        TEXT NOT NULL DEFAULT '{}',
    acknowledged   INTEGER NOT NULL DEFAULT 0 CHECK (acknowledged IN (0,1)),
    created_at     TEXT NOT NULL
);
CREATE INDEX idx_monitoring_events_project ON monitoring_events(project_id, created_at DESC);

-- ---------------------------------------------------------------- reports (Phase 5)
CREATE TABLE reports (
    id          TEXT PRIMARY KEY,
    project_id  TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    scan_id     TEXT REFERENCES scans(id) ON DELETE SET NULL,
    title       TEXT NOT NULL,
    format      TEXT NOT NULL DEFAULT 'markdown' CHECK (format IN ('markdown','html','pdf')),
    artifact_path TEXT,
    content_snapshot TEXT,
    generated_by  TEXT,
    created_at    TEXT NOT NULL
);
CREATE INDEX idx_reports_project ON reports(project_id, created_at DESC);

-- ---------------------------------------------------------------- settings + audit
CREATE TABLE application_settings (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,                          -- JSON-encoded value
    updated_at TEXT NOT NULL
);

CREATE TABLE audit_events (
    id           TEXT PRIMARY KEY,
    profile_id   TEXT,
    action       TEXT NOT NULL,
    entity_type  TEXT,
    entity_id    TEXT,
    details      TEXT NOT NULL DEFAULT '{}',
    created_at   TEXT NOT NULL
);
CREATE INDEX idx_audit_created ON audit_events(created_at DESC);
CREATE INDEX idx_audit_profile ON audit_events(profile_id, created_at DESC);
