-- Theodolite migration 0003: profile password/avatar + persisted scan logs.
-- Additive only. Passwords are stored as Argon2id PHC hashes (never plaintext).
-- Avatars are small downscaled image bytes (data URI in the API layer).

ALTER TABLE local_profiles ADD COLUMN password_hash TEXT;
ALTER TABLE local_profiles ADD COLUMN avatar_data TEXT;

CREATE TABLE scan_logs (
    id          TEXT PRIMARY KEY,
    scan_id     TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    project_id  TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    stage_key   TEXT NOT NULL,
    level       TEXT NOT NULL DEFAULT 'info' CHECK (level IN ('debug','info','success','warn','error')),
    message     TEXT NOT NULL,
    created_at  TEXT NOT NULL
);
CREATE INDEX idx_scan_logs_scan ON scan_logs(scan_id, created_at ASC);

CREATE TABLE IF NOT EXISTS profile_sessions (
    profile_id  TEXT PRIMARY KEY REFERENCES local_profiles(id) ON DELETE CASCADE,
    unlocked_at TEXT NOT NULL
);
