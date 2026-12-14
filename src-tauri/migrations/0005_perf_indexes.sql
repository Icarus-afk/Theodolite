-- Theodolite migration 0005: performance indexes for large inventories.
-- Additive only. Serves asset finding-counts/sorts, last_seen ordering,
-- relationship lookups by peer, and finding observation history at 10k+ rows.

CREATE INDEX IF NOT EXISTS idx_findings_asset ON findings(asset_id);
CREATE INDEX IF NOT EXISTS idx_assets_project_seen ON assets(project_id, last_seen_at DESC);
CREATE INDEX IF NOT EXISTS idx_assets_project_first_seen ON assets(project_id, first_seen_at ASC);
CREATE INDEX IF NOT EXISTS idx_relationships_to ON asset_relationships(to_asset_id);
CREATE INDEX IF NOT EXISTS idx_relationships_project_from ON asset_relationships(project_id, from_asset_id);
CREATE INDEX IF NOT EXISTS idx_fobs_finding_time ON finding_observations(finding_id, observed_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_status ON scans(status);
