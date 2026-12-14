-- Theodolite migration 0004: FTS5 full-text search (lightweight, local).
--
-- External-content FTS5 tables keep full-text indexes for the tables that
-- grow large (findings, assets) plus projects and scans, without duplicating
-- content. Triggers keep the indexes in sync; the rebuild statements below
-- populate them from existing rows. Queries use MATCH with bm25 ranking;
-- literal text (IPs, URLs, hostnames with dots) still works because the
-- unicode61 tokenizer splits on non-alphanumeric boundaries.

CREATE VIRTUAL TABLE findings_fts USING fts5(
    title, description, location, category, remediation,
    content='findings', content_rowid='rowid'
);
CREATE VIRTUAL TABLE assets_fts USING fts5(
    canonical_value, display_name, asset_type,
    content='assets', content_rowid='rowid'
);
CREATE VIRTUAL TABLE projects_fts USING fts5(
    name, slug, description, tags,
    content='projects', content_rowid='rowid'
);
CREATE VIRTUAL TABLE scans_fts USING fts5(
    profile_snapshot, correlation_id, status, summary,
    content='scans', content_rowid='rowid'
);

-- findings sync
CREATE TRIGGER findings_fts_ai AFTER INSERT ON findings BEGIN
    INSERT INTO findings_fts(rowid, title, description, location, category, remediation)
    VALUES (new.rowid, new.title, new.description, new.location, new.category, new.remediation);
END;
CREATE TRIGGER findings_fts_ad AFTER DELETE ON findings BEGIN
    INSERT INTO findings_fts(findings_fts, rowid, title, description, location, category, remediation)
    VALUES ('delete', old.rowid, old.title, old.description, old.location, old.category, old.remediation);
END;
CREATE TRIGGER findings_fts_au AFTER UPDATE OF title, description, location, category, remediation ON findings BEGIN
    INSERT INTO findings_fts(findings_fts, rowid, title, description, location, category, remediation)
    VALUES ('delete', old.rowid, old.title, old.description, old.location, old.category, old.remediation);
    INSERT INTO findings_fts(rowid, title, description, location, category, remediation)
    VALUES (new.rowid, new.title, new.description, new.location, new.category, new.remediation);
END;

-- assets sync
CREATE TRIGGER assets_fts_ai AFTER INSERT ON assets BEGIN
    INSERT INTO assets_fts(rowid, canonical_value, display_name, asset_type)
    VALUES (new.rowid, new.canonical_value, new.display_name, new.asset_type);
END;
CREATE TRIGGER assets_fts_ad AFTER DELETE ON assets BEGIN
    INSERT INTO assets_fts(assets_fts, rowid, canonical_value, display_name, asset_type)
    VALUES ('delete', old.rowid, old.canonical_value, old.display_name, old.asset_type);
END;
CREATE TRIGGER assets_fts_au AFTER UPDATE OF canonical_value, display_name, asset_type ON assets BEGIN
    INSERT INTO assets_fts(assets_fts, rowid, canonical_value, display_name, asset_type)
    VALUES ('delete', old.rowid, old.canonical_value, old.display_name, old.asset_type);
    INSERT INTO assets_fts(rowid, canonical_value, display_name, asset_type)
    VALUES (new.rowid, new.canonical_value, new.display_name, new.asset_type);
END;

-- projects sync
CREATE TRIGGER projects_fts_ai AFTER INSERT ON projects BEGIN
    INSERT INTO projects_fts(rowid, name, slug, description, tags)
    VALUES (new.rowid, new.name, new.slug, new.description, new.tags);
END;
CREATE TRIGGER projects_fts_ad AFTER DELETE ON projects BEGIN
    INSERT INTO projects_fts(projects_fts, rowid, name, slug, description, tags)
    VALUES ('delete', old.rowid, old.name, old.slug, old.description, old.tags);
END;
CREATE TRIGGER projects_fts_au AFTER UPDATE OF name, slug, description, tags ON projects BEGIN
    INSERT INTO projects_fts(projects_fts, rowid, name, slug, description, tags)
    VALUES ('delete', old.rowid, old.name, old.slug, old.description, old.tags);
    INSERT INTO projects_fts(rowid, name, slug, description, tags)
    VALUES (new.rowid, new.name, new.slug, new.description, new.tags);
END;

-- scans sync
CREATE TRIGGER scans_fts_ai AFTER INSERT ON scans BEGIN
    INSERT INTO scans_fts(rowid, profile_snapshot, correlation_id, status, summary)
    VALUES (new.rowid, new.profile_snapshot, new.correlation_id, new.status, new.summary);
END;
CREATE TRIGGER scans_fts_ad AFTER DELETE ON scans BEGIN
    INSERT INTO scans_fts(scans_fts, rowid, profile_snapshot, correlation_id, status, summary)
    VALUES ('delete', old.rowid, old.profile_snapshot, old.correlation_id, old.status, old.summary);
END;
CREATE TRIGGER scans_fts_au AFTER UPDATE OF profile_snapshot, correlation_id, status, summary ON scans BEGIN
    INSERT INTO scans_fts(scans_fts, rowid, profile_snapshot, correlation_id, status, summary)
    VALUES ('delete', old.rowid, old.profile_snapshot, old.correlation_id, old.status, old.summary);
    INSERT INTO scans_fts(rowid, profile_snapshot, correlation_id, status, summary)
    VALUES (new.rowid, new.profile_snapshot, new.correlation_id, new.status, new.summary);
END;

-- Backfill existing rows.
INSERT INTO findings_fts(findings_fts) VALUES ('rebuild');
INSERT INTO assets_fts(assets_fts) VALUES ('rebuild');
INSERT INTO projects_fts(projects_fts) VALUES ('rebuild');
INSERT INTO scans_fts(scans_fts) VALUES ('rebuild');
