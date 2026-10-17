-- Theodolite migration 0002: Phases 2-7 support structures.
-- Additive only. Credentials themselves never live in SQLite; only metadata
-- about keychain entries is stored (see credential_entries).

-- ---------------------------------------------------------------- scan profiles index
CREATE INDEX idx_scan_profiles_project ON scan_profiles(project_id, name);

-- ---------------------------------------------------------------- credentials metadata (Phase 6)
-- The secret value lives in the OS keychain under
-- service="app.theodolite.desktop", account=<credential id>. This table only
-- tracks which credentials exist, for which project, and their hint label so
-- the UI can list/redact/manage them without ever exposing the secret.
CREATE TABLE credential_entries (
    id          TEXT PRIMARY KEY,
    project_id  TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    profile_id  TEXT REFERENCES local_profiles(id) ON DELETE SET NULL,
    label       TEXT NOT NULL,
    kind        TEXT NOT NULL DEFAULT 'bearer_token'
                CHECK (kind IN ('bearer_token','basic_auth','cookie','api_key')),
    keychain_account TEXT NOT NULL UNIQUE,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);
CREATE INDEX idx_credentials_project ON credential_entries(project_id, created_at DESC);

-- ---------------------------------------------------------------- in-app notifications (Phase 5)
-- monitoring_events is the audit/history store; notifications is the inbox
-- view (unread tracking per profile read-state is unnecessary for a
-- single-user local app: acknowledged mirrors the event flag).
CREATE TABLE notifications (
    id          TEXT PRIMARY KEY,
    profile_id  TEXT,
    project_id  TEXT REFERENCES projects(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL,            -- monitoring_event | scan_completed | scan_failed | tool_attention
    title       TEXT NOT NULL,
    body        TEXT,
    entity_type TEXT,
    entity_id   TEXT,
    acknowledged INTEGER NOT NULL DEFAULT 0 CHECK (acknowledged IN (0,1)),
    created_at  TEXT NOT NULL
);
CREATE INDEX idx_notifications_profile ON notifications(profile_id, acknowledged, created_at DESC);

-- ---------------------------------------------------------------- performance indexes (Phase 2+)
CREATE INDEX idx_assets_project_value ON assets(project_id, canonical_value);
CREATE INDEX idx_findings_project_status ON findings(project_id, status, severity);
CREATE INDEX idx_evidence_asset ON evidence(asset_id, collected_at DESC);
CREATE INDEX idx_audit_entity ON audit_events(entity_type, entity_id);
