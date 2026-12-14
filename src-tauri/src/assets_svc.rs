//! Asset inventory service (PRD §6.3): upsert/dedup, observations,
//! relationships, search/filter/pagination, detail views.
//!
//! Dedup rule: one row per (project, asset_type, canonical_value). Repeat
//! observations append to `asset_observations` and refresh last_seen —
//! source evidence is never discarded.

use serde_json::{json, Value};
use sqlx::{Row, SqlitePool};

use crate::error::{AppError, AppResult};
use crate::models::{
    Asset, AssetDetail, AssetFacets, AssetObservation, AssetRelationship, FacetCount,
};
use crate::scope::normalize_host;
use crate::services::{audit, get_project, new_id, now_iso};

// Re-exported trait-free alias to keep call sites short.
pub struct UpsertInput {
    pub asset_type: String,
    pub canonical_value: String,
    pub display_name: Option<String>,
    pub status: String,
    pub source: String,
    pub metadata: Value,
    pub relationship: Option<(String, String, String)>,
}

fn asset_from_row(r: &sqlx::sqlite::SqliteRow) -> Asset {
    let meta_raw: String = r.try_get("metadata").unwrap_or_else(|_| "{}".into());
    Asset {
        id: r.try_get("id").unwrap_or_default(),
        project_id: r.try_get("project_id").unwrap_or_default(),
        asset_type: r.try_get("asset_type").unwrap_or_default(),
        canonical_value: r.try_get("canonical_value").unwrap_or_default(),
        display_name: r.try_get("display_name").ok().flatten(),
        status: r.try_get("status").unwrap_or_else(|_| "unknown".into()),
        first_seen_at: r.try_get("first_seen_at").unwrap_or_default(),
        last_seen_at: r.try_get("last_seen_at").unwrap_or_default(),
        discovery_source: r.try_get("discovery_source").ok().flatten(),
        finding_count: r.try_get("finding_count").unwrap_or(0),
        metadata: serde_json::from_str(&meta_raw).unwrap_or_else(|_| json!({})),
        created_at: r.try_get("created_at").unwrap_or_default(),
        updated_at: r.try_get("updated_at").unwrap_or_default(),
    }
}

/// Canonicalize an asset value by type (hostnames lower-cased/Punycode, IPs
/// canonical, URLs scheme+host normalized). Unknown types pass through
/// trimmed. This is what makes dedup stable across scanners.
pub fn canonicalize(asset_type: &str, raw: &str) -> AppResult<String> {
    let trimmed = raw.trim();
    match asset_type {
        "domain" | "hostname" | "subdomain" => normalize_host(trimmed)
            .map_err(|e| AppError::Validation(format!("invalid host '{raw}': {e}"))),
        "ip_address" => {
            let ip: std::net::IpAddr = trimmed
                .parse()
                .map_err(|_| AppError::Validation(format!("invalid IP address: {raw}")))?;
            Ok(ip.to_string())
        }
        "web_application" | "url" | "api_endpoint" => {
            let url = url::Url::parse(trimmed)
                .map_err(|e| AppError::Validation(format!("invalid URL '{raw}': {e}")))?;
            let host = url
                .host_str()
                .ok_or_else(|| AppError::Validation(format!("URL has no host: {raw}")))?;
            let host_norm = normalize_host(host)
                .map_err(|e| AppError::Validation(format!("invalid URL host '{raw}': {e}")))?;
            let mut out = format!("{}://{}", url.scheme(), host_norm);
            if let Some(port) = url.port() {
                let default_port = matches!((url.scheme(), port), ("http", 80) | ("https", 443));
                if !default_port {
                    out.push_str(&format!(":{port}"));
                }
            }
            let path = url.path();
            if !path.is_empty() && path != "/" {
                out.push_str(path);
            }
            Ok(out)
        }
        _ => Ok(trimmed.to_string()),
    }
}

/// Insert-or-update an asset and append an observation. Returns the asset id.
pub async fn upsert_asset(
    pool: &SqlitePool,
    project_id: &str,
    scan_id: Option<&str>,
    input: &UpsertInput,
) -> AppResult<String> {
    let canonical = canonicalize(&input.asset_type, &input.canonical_value)?;
    let now = now_iso();
    let id = new_id();

    let existing: Option<(String, String)> = sqlx::query_as(
        "SELECT id, metadata FROM assets WHERE project_id = ? AND asset_type = ? AND canonical_value = ?",
    )
    .bind(project_id)
    .bind(&input.asset_type)
    .bind(&canonical)
    .fetch_optional(pool)
    .await?;

    let asset_id = match existing {
        Some((existing_id, old_meta_raw)) => {
            // Merge metadata: shallow-merge new keys over old.
            let old_meta: Option<String> = Some(old_meta_raw);
            let mut merged: Value = old_meta
                .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                .unwrap_or_else(|| json!({}));
            if let (Value::Object(base), Value::Object(patch)) = (&mut merged, &input.metadata) {
                for (k, v) in patch {
                    if !v.is_null() {
                        base.insert(k.clone(), v.clone());
                    }
                }
            } else if !input.metadata.is_null() {
                merged = input.metadata.clone();
            }
            // Only mention display_name when a value is provided: an
            // unconditional SET fires the FTS update trigger on every
            // re-observation even when nothing changed.
            if input.display_name.is_some() {
                sqlx::query(
                    "UPDATE assets SET last_seen_at = ?, status = ?, display_name = ?, \
                     metadata = ?, updated_at = ? WHERE id = ?",
                )
                .bind(&now)
                .bind(&input.status)
                .bind(&input.display_name)
                .bind(merged.to_string())
                .bind(&now)
                .bind(&existing_id)
                .execute(pool)
                .await?;
            } else {
                sqlx::query(
                    "UPDATE assets SET last_seen_at = ?, status = ?, \
                     metadata = ?, updated_at = ? WHERE id = ?",
                )
                .bind(&now)
                .bind(&input.status)
                .bind(merged.to_string())
                .bind(&now)
                .bind(&existing_id)
                .execute(pool)
                .await?;
            }
            existing_id
        }
        None => {
            sqlx::query(
                "INSERT INTO assets (id, project_id, asset_type, canonical_value, display_name, status, \
                 first_seen_at, last_seen_at, discovery_source, metadata, created_at, updated_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(&id)
            .bind(project_id)
            .bind(&input.asset_type)
            .bind(&canonical)
            .bind(&input.display_name)
            .bind(&input.status)
            .bind(&now)
            .bind(&now)
            .bind(&input.source)
            .bind(input.metadata.to_string())
            .bind(&now)
            .bind(&now)
            .execute(pool)
            .await?;
            id
        }
    };

    sqlx::query(
        "INSERT INTO asset_observations (id, asset_id, scan_id, source, observed_at, payload) \
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(new_id())
    .bind(&asset_id)
    .bind(scan_id)
    .bind(&input.source)
    .bind(&now)
    .bind(input.metadata.to_string())
    .execute(pool)
    .await?;

    if let Some((relation, other_type, other_raw)) = &input.relationship {
        if let Ok(other_canonical) = canonicalize(other_type, other_raw) {
            // Best-effort: create the peer asset stub so the relationship is
            // resolvable; failures (e.g. peer invalid) don't sink the scan.
            if let Ok(Some(other_id)) =
                upsert_asset_stub(pool, project_id, other_type, &other_canonical).await
            {
                let _ = sqlx::query(
                    "INSERT OR IGNORE INTO asset_relationships (id, project_id, from_asset_id, to_asset_id, relation, created_at) \
                     VALUES (?, ?, ?, ?, ?, ?)",
                )
                .bind(new_id())
                .bind(project_id)
                .bind(&asset_id)
                .bind(&other_id)
                .bind(relation)
                .bind(&now)
                .execute(pool)
                .await;
            }
        }
    }

    Ok(asset_id)
}

async fn upsert_asset_stub(
    pool: &SqlitePool,
    project_id: &str,
    asset_type: &str,
    canonical: &str,
) -> AppResult<Option<String>> {
    let now = now_iso();
    // RETURNING gives the peer id whether we inserted or conflicted —
    // no second SELECT needed. On conflict, fetch via unique index.
    let inserted: Option<String> = sqlx::query_scalar(
        "INSERT INTO assets (id, project_id, asset_type, canonical_value, status, first_seen_at, last_seen_at, \
         discovery_source, metadata, created_at, updated_at) \
         VALUES (?, ?, ?, ?, 'unknown', ?, ?, 'relationship', '{}', ?, ?) \
         ON CONFLICT(project_id, asset_type, canonical_value) DO NOTHING \
         RETURNING id",
    )
    .bind(new_id())
    .bind(project_id)
    .bind(asset_type)
    .bind(canonical)
    .bind(&now)
    .bind(&now)
    .bind(&now)
    .bind(&now)
    .fetch_optional(pool)
    .await?;
    match inserted {
        Some(id) => Ok(Some(id)),
        None => find_asset_id(pool, project_id, asset_type, canonical).await,
    }
}

pub async fn find_asset_id(
    pool: &SqlitePool,
    project_id: &str,
    asset_type: &str,
    canonical: &str,
) -> AppResult<Option<String>> {
    Ok(sqlx::query_scalar(
        "SELECT id FROM assets WHERE project_id = ? AND asset_type = ? AND canonical_value = ?",
    )
    .bind(project_id)
    .bind(asset_type)
    .bind(canonical)
    .fetch_optional(pool)
    .await?)
}

pub async fn get_asset(pool: &SqlitePool, profile_id: &str, asset_id: &str) -> AppResult<Asset> {
    let row = sqlx::query(
        "SELECT a.* FROM assets a JOIN projects p ON p.id = a.project_id \
         WHERE a.id = ? AND p.profile_id = ?",
    )
    .bind(asset_id)
    .bind(profile_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound(format!("asset not found: {asset_id}")))?;
    Ok(asset_from_row(&row))
}

/// Facet counts for the assets list (by type/status + with-findings).
pub async fn asset_facets(
    pool: &SqlitePool,
    profile_id: &str,
    project_id: &str,
) -> AppResult<AssetFacets> {
    get_project(pool, profile_id, project_id).await?;
    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM assets WHERE project_id = ?")
        .bind(project_id)
        .fetch_one(pool)
        .await?;
    let by_type_rows = sqlx::query(
        "SELECT asset_type AS k, COUNT(*) AS c FROM assets WHERE project_id = ? GROUP BY asset_type ORDER BY c DESC",
    )
    .bind(project_id)
    .fetch_all(pool)
    .await?;
    let by_status_rows = sqlx::query(
        "SELECT status AS k, COUNT(*) AS c FROM assets WHERE project_id = ? GROUP BY status ORDER BY c DESC",
    )
    .bind(project_id)
    .fetch_all(pool)
    .await?;
    let with_findings: i64 = sqlx::query_scalar(
        "SELECT COUNT(DISTINCT a.id) FROM assets a JOIN findings f ON f.asset_id = a.id WHERE a.project_id = ?",
    )
    .bind(project_id)
    .fetch_one(pool)
    .await?;
    let to_facets = |rows: &[sqlx::sqlite::SqliteRow]| -> Vec<FacetCount> {
        rows.iter()
            .map(|r| FacetCount {
                key: r.try_get("k").unwrap_or_default(),
                count: r.try_get("c").unwrap_or(0),
            })
            .collect()
    };
    Ok(AssetFacets {
        total,
        by_type: to_facets(&by_type_rows),
        by_status: to_facets(&by_status_rows),
        with_findings,
    })
}

#[allow(clippy::too_many_arguments)] // filter surface is the API contract
pub async fn list_assets_with_options(
    pool: &SqlitePool,
    profile_id: &str,
    project_id: &str,
    asset_type: Option<&str>,
    status: Option<&str>,
    query: &str,
    limit: i64,
    offset: i64,
    sort: &str,
    with_findings_only: bool,
) -> AppResult<(Vec<Asset>, i64)> {
    get_project(pool, profile_id, project_id).await?;
    let mut where_clause = String::from("WHERE a.project_id = ?");
    if with_findings_only {
        where_clause.push_str(" AND EXISTS (SELECT 1 FROM findings fx WHERE fx.asset_id = a.id)");
    }
    if asset_type.is_some() {
        where_clause.push_str(" AND a.asset_type = ?");
    }
    if status.is_some() {
        where_clause.push_str(" AND a.status = ?");
    }
    let q = query.trim();
    let fts = if q.is_empty() {
        None
    } else {
        crate::search_svc::match_expr(q)
    };
    let use_fts = fts.is_some();
    if use_fts {
        where_clause
            .push_str(" AND a.rowid IN (SELECT rowid FROM assets_fts WHERE assets_fts MATCH ?)");
    } else if !q.is_empty() {
        where_clause.push_str(
            " AND (lower(a.canonical_value) LIKE lower(?) OR lower(COALESCE(a.display_name,'')) LIKE lower(?))",
        );
    }
    let like = format!("%{}%", q.replace('%', "\\%").replace('_', "\\_"));

    let count_sql = format!("SELECT COUNT(*) FROM assets a {where_clause}");
    let mut cq =
        sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(count_sql.clone())).bind(project_id);
    if let Some(t) = asset_type {
        cq = cq.bind(t);
    }
    if let Some(s) = status {
        cq = cq.bind(s);
    }
    if use_fts {
        cq = cq.bind(fts.as_deref().unwrap_or(""));
    } else if !q.is_empty() {
        cq = cq.bind(&like).bind(&like);
    }
    let total = cq.fetch_one(pool).await?;

    let sort_order = match sort {
        "first_seen" => "a.first_seen_at ASC, a.canonical_value ASC",
        "name" => "a.canonical_value ASC",
        "findings" => {
            "(SELECT COUNT(*) FROM findings fx WHERE fx.asset_id = a.id) DESC, a.last_seen_at DESC"
        }
        _ => "a.last_seen_at DESC, a.canonical_value ASC",
    };
    let order = if use_fts {
        format!(
            "(SELECT bm25(assets_fts) FROM assets_fts WHERE assets_fts.rowid = a.rowid) ASC, {sort_order}"
        )
    } else {
        sort_order.to_string()
    };
    let sql = format!(
        "SELECT a.*, (SELECT COUNT(*) FROM findings fx WHERE fx.asset_id = a.id) AS finding_count FROM assets a {where_clause} ORDER BY {order} LIMIT ? OFFSET ?"
    );
    let mut query_builder = sqlx::query(sqlx::AssertSqlSafe(sql.clone())).bind(project_id);
    if let Some(t) = asset_type {
        query_builder = query_builder.bind(t);
    }
    if let Some(s) = status {
        query_builder = query_builder.bind(s);
    }
    if use_fts {
        query_builder = query_builder.bind(fts.as_deref().unwrap_or(""));
    } else if !q.is_empty() {
        query_builder = query_builder.bind(&like).bind(&like);
    }
    let rows = query_builder
        .bind(limit.clamp(1, 500))
        .bind(offset.max(0))
        .fetch_all(pool)
        .await?;
    Ok((rows.iter().map(asset_from_row).collect(), total))
}

/// Backward-compatible wrapper (callers without sort options).
#[allow(clippy::too_many_arguments)]
pub async fn list_assets(
    pool: &SqlitePool,
    profile_id: &str,
    project_id: &str,
    asset_type: Option<&str>,
    status: Option<&str>,
    query: &str,
    limit: i64,
    offset: i64,
) -> AppResult<(Vec<Asset>, i64)> {
    list_assets_with_options(
        pool,
        profile_id,
        project_id,
        asset_type,
        status,
        query,
        limit,
        offset,
        "last_seen",
        false,
    )
    .await
}

pub async fn asset_detail(
    pool: &SqlitePool,
    profile_id: &str,
    asset_id: &str,
) -> AppResult<AssetDetail> {
    let asset = get_asset(pool, profile_id, asset_id).await?;

    let obs_rows = sqlx::query(
        "SELECT * FROM asset_observations WHERE asset_id = ? ORDER BY observed_at DESC LIMIT 200",
    )
    .bind(asset_id)
    .fetch_all(pool)
    .await?;
    let observations: Vec<AssetObservation> = obs_rows
        .iter()
        .map(|r| {
            let payload_raw: String = r.try_get("payload").unwrap_or_else(|_| "{}".into());
            AssetObservation {
                id: r.try_get("id").unwrap_or_default(),
                asset_id: r.try_get("asset_id").unwrap_or_default(),
                scan_id: r.try_get("scan_id").ok().flatten(),
                source: r.try_get("source").unwrap_or_default(),
                observed_at: r.try_get("observed_at").unwrap_or_default(),
                payload: serde_json::from_str(&payload_raw).unwrap_or_else(|_| json!({})),
            }
        })
        .collect();

    let rel_rows = sqlx::query(
        "SELECT * FROM asset_relationships WHERE project_id = ? AND (from_asset_id = ? OR to_asset_id = ?) \
         ORDER BY created_at DESC LIMIT 200",
    )
    .bind(&asset.project_id)
    .bind(asset_id)
    .bind(asset_id)
    .fetch_all(pool)
    .await?;
    let relationships: Vec<AssetRelationship> = rel_rows
        .iter()
        .map(|r| AssetRelationship {
            id: r.try_get("id").unwrap_or_default(),
            project_id: r.try_get("project_id").unwrap_or_default(),
            from_asset_id: r.try_get("from_asset_id").unwrap_or_default(),
            to_asset_id: r.try_get("to_asset_id").unwrap_or_default(),
            relation: r.try_get("relation").unwrap_or_default(),
            created_at: r.try_get("created_at").unwrap_or_default(),
        })
        .collect();

    let mut related_ids: Vec<String> = Vec::new();
    for rel in &relationships {
        let other = if rel.from_asset_id == asset_id {
            rel.to_asset_id.clone()
        } else {
            rel.from_asset_id.clone()
        };
        if !related_ids.contains(&other) {
            related_ids.push(other);
        }
    }
    let mut related_assets = Vec::new();
    for rid in related_ids {
        if let Ok(a) = get_asset(pool, profile_id, &rid).await {
            related_assets.push(a);
        }
    }

    Ok(AssetDetail {
        asset,
        observations,
        relationships,
        related_assets,
    })
}

pub async fn set_asset_status(
    pool: &SqlitePool,
    profile_id: &str,
    asset_id: &str,
    status: &str,
) -> AppResult<Asset> {
    if !["active", "inactive", "unknown", "archived"].contains(&status) {
        return Err(AppError::Validation(format!(
            "invalid asset status: {status}"
        )));
    }
    get_asset(pool, profile_id, asset_id).await?;
    sqlx::query("UPDATE assets SET status = ?, updated_at = ? WHERE id = ?")
        .bind(status)
        .bind(now_iso())
        .bind(asset_id)
        .execute(pool)
        .await?;
    audit(
        pool,
        Some(profile_id),
        "asset.status_changed",
        Some("asset"),
        Some(asset_id),
        json!({ "status": status }),
    )
    .await?;
    get_asset(pool, profile_id, asset_id).await
}
