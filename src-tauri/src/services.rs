//! Service layer: all business rules live here, above the SQLx repositories
//! and below the Tauri commands. Commands stay thin; services are unit- and
//! integration-testable without the webview.
//!
//! Isolation model (PRD §5.4): profiles own workspaces/projects. Every query
//! that touches profile-owned data is scoped by `profile_id`. This is a
//! *visibility* boundary, not OS-grade security isolation, and the UI says so.

use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use sqlx::{Row, SqlitePool};
use uuid::Uuid;

use crate::error::{AppError, AppResult};
use crate::models::{
    EffectiveScope, EffectiveScopeEntry, FindingStatusCounts, LocalProfile, Overview,
    OverviewCounts, Project, ProjectStatus, RecentChange, RecentScan, ScopePreview, ScopeRevision,
    ScopeRuleDto, SearchResultItem, Settings, SeverityCounts, Workspace,
};
use crate::scope::{
    evaluate, normalize_rule_value, rule_warnings, RuleEffect, ScopeKind, ScopeRule,
};

pub fn now_iso() -> String {
    DateTime::<Utc>::from_timestamp(Utc::now().timestamp(), 0)
        .unwrap_or_else(Utc::now)
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

pub fn new_id() -> String {
    Uuid::new_v4().to_string()
}

const AVATAR_COLORS: &[&str] = &[
    "#0052CC", "#6554C0", "#00875A", "#DE350B", "#FF8B00", "#0065FF", "#172B4D", "#B7791F",
];

fn avatar_for_name(name: &str) -> String {
    let bytes = name.as_bytes();
    let sum: usize = bytes.iter().map(|b| *b as usize).sum();
    AVATAR_COLORS[sum % AVATAR_COLORS.len()].to_string()
}

fn slugify(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut last_dash = true; // suppress leading dashes
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash {
            out.push('-');
            last_dash = true;
        }
    }
    let trimmed = out.trim_end_matches('-');
    if trimmed.is_empty() {
        "project".to_string()
    } else {
        trimmed.to_string()
    }
}

fn validate_name(name: &str, what: &str) -> AppResult<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(AppError::Validation(format!(
            "{what} name must not be empty"
        )));
    }
    if trimmed.len() > 120 {
        return Err(AppError::Validation(format!(
            "{what} name must be at most 120 characters"
        )));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(AppError::Validation(format!(
            "{what} name contains control characters"
        )));
    }
    Ok(trimmed.to_string())
}

pub async fn audit(
    pool: &SqlitePool,
    profile_id: Option<&str>,
    action: &str,
    entity_type: Option<&str>,
    entity_id: Option<&str>,
    details: Value,
) -> AppResult<()> {
    sqlx::query(
        "INSERT INTO audit_events (id, profile_id, action, entity_type, entity_id, details, created_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(new_id())
    .bind(profile_id)
    .bind(action)
    .bind(entity_type)
    .bind(entity_id)
    .bind(details.to_string())
    .bind(now_iso())
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn get_setting(pool: &SqlitePool, key: &str) -> AppResult<Option<Value>> {
    let row = sqlx::query("SELECT value FROM application_settings WHERE key = ?")
        .bind(key)
        .fetch_optional(pool)
        .await?;
    match row {
        Some(r) => {
            let raw: String = r.try_get("value")?;
            Ok(serde_json::from_str(&raw).ok())
        }
        None => Ok(None),
    }
}

pub async fn set_setting(pool: &SqlitePool, key: &str, value: &Value) -> AppResult<()> {
    sqlx::query(
        "INSERT INTO application_settings (key, value, updated_at) VALUES (?, ?, ?) \
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(key)
    .bind(value.to_string())
    .bind(now_iso())
    .execute(pool)
    .await?;
    Ok(())
}

// ================================================================== profiles

fn profile_avatar_uri(stored: &Option<String>) -> Option<String> {
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    let stored = stored.as_ref()?;
    if stored.is_empty() {
        return None;
    }
    let bytes = B64.decode(stored).ok()?;
    let mime = if bytes.starts_with(b"\x89PNG") {
        "image/png"
    } else if bytes.starts_with(b"\xff\xd8") {
        "image/jpeg"
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" {
        "image/webp"
    } else if bytes.starts_with(b"GIF8") {
        "image/gif"
    } else {
        "image/png"
    };
    Some(format!("data:{mime};base64,{stored}"))
}

pub async fn list_profiles(pool: &SqlitePool) -> AppResult<Vec<LocalProfile>> {
    let rows = sqlx::query(
        "SELECT id, name, avatar_color, password_hash, avatar_data, is_default, created_at, updated_at \
         FROM local_profiles ORDER BY created_at ASC",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| LocalProfile {
            id: r.try_get("id").unwrap_or_default(),
            name: r.try_get("name").unwrap_or_default(),
            avatar_color: r.try_get("avatar_color").unwrap_or_default(),
            avatar_url: profile_avatar_uri(
                &r.try_get::<Option<String>, _>("avatar_data").ok().flatten(),
            ),
            has_password: r
                .try_get::<Option<String>, _>("password_hash")
                .ok()
                .flatten()
                .map(|h| !h.trim().is_empty())
                .unwrap_or(false),
            is_default: r.try_get::<i64, _>("is_default").unwrap_or(0) == 1,
            created_at: r.try_get("created_at").unwrap_or_default(),
            updated_at: r.try_get("updated_at").unwrap_or_default(),
        })
        .collect())
}

pub async fn create_profile(pool: &SqlitePool, name: &str) -> AppResult<LocalProfile> {
    let name = validate_name(name, "profile")?;
    let existing = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM local_profiles WHERE lower(name) = lower(?)",
    )
    .bind(&name)
    .fetch_one(pool)
    .await?;
    if existing > 0 {
        return Err(AppError::Conflict(format!(
            "a profile named \"{name}\" already exists"
        )));
    }
    let count = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM local_profiles")
        .fetch_one(pool)
        .await?;
    let is_default = count == 0;
    let id = new_id();
    let now = now_iso();
    let color = avatar_for_name(&name);
    sqlx::query(
        "INSERT INTO local_profiles (id, name, avatar_color, is_default, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&name)
    .bind(&color)
    .bind(if is_default { 1 } else { 0 })
    .bind(&now)
    .bind(&now)
    .execute(pool)
    .await?;
    if is_default {
        set_setting(pool, "active_profile_id", &json!(id)).await?;
    }
    audit(
        pool,
        Some(&id),
        "profile.created",
        Some("local_profile"),
        Some(&id),
        json!({ "name": name }),
    )
    .await?;
    Ok(LocalProfile {
        id,
        name,
        avatar_color: color,
        avatar_url: None,
        has_password: false,
        is_default,
        created_at: now.clone(),
        updated_at: now,
    })
}

pub async fn get_profile(pool: &SqlitePool, id: &str) -> AppResult<LocalProfile> {
    let row = sqlx::query(
        "SELECT id, name, avatar_color, password_hash, avatar_data, is_default, created_at, updated_at \
         FROM local_profiles WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound(format!("profile not found: {id}")))?;
    Ok(LocalProfile {
        id: row.try_get("id")?,
        name: row.try_get("name")?,
        avatar_color: row.try_get("avatar_color")?,
        avatar_url: profile_avatar_uri(
            &row.try_get::<Option<String>, _>("avatar_data")
                .ok()
                .flatten(),
        ),
        has_password: row
            .try_get::<Option<String>, _>("password_hash")
            .ok()
            .flatten()
            .map(|h| !h.trim().is_empty())
            .unwrap_or(false),
        is_default: row.try_get::<i64, _>("is_default")? == 1,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

pub async fn set_default_profile(pool: &SqlitePool, id: &str) -> AppResult<LocalProfile> {
    get_profile(pool, id).await?;
    let mut tx = pool.begin().await?;
    sqlx::query("UPDATE local_profiles SET is_default = 0, updated_at = ?")
        .bind(now_iso())
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE local_profiles SET is_default = 1, updated_at = ? WHERE id = ?")
        .bind(now_iso())
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    audit(
        pool,
        Some(id),
        "profile.default_set",
        Some("local_profile"),
        Some(id),
        json!({}),
    )
    .await?;
    get_profile(pool, id).await
}

pub async fn delete_profile(pool: &SqlitePool, id: &str) -> AppResult<()> {
    let profile = get_profile(pool, id).await?;
    let count = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM local_profiles")
        .fetch_one(pool)
        .await?;
    if count <= 1 {
        return Err(AppError::Conflict(
            "cannot delete the last remaining profile".into(),
        ));
    }
    // Capture workspaces/projects for audit before cascade delete removes them.
    let workspace_ids: Vec<String> =
        sqlx::query_scalar("SELECT id FROM workspaces WHERE profile_id = ?")
            .bind(id)
            .fetch_all(pool)
            .await?;
    let project_ids: Vec<String> =
        sqlx::query_scalar("SELECT id FROM projects WHERE profile_id = ?")
            .bind(id)
            .fetch_all(pool)
            .await?;

    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM local_profiles WHERE id = ?")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    if profile.is_default {
        // Promote the oldest remaining profile.
        let next: Option<String> =
            sqlx::query_scalar("SELECT id FROM local_profiles ORDER BY created_at ASC LIMIT 1")
                .fetch_optional(&mut *tx)
                .await?;
        if let Some(next_id) = next {
            sqlx::query("UPDATE local_profiles SET is_default = 1, updated_at = ? WHERE id = ?")
                .bind(now_iso())
                .bind(&next_id)
                .execute(&mut *tx)
                .await?;
        }
    }
    tx.commit().await?;

    // If the deleted profile was active, fall back to the (new) default.
    if let Some(Value::String(active)) = get_setting(pool, "active_profile_id").await? {
        if active == id {
            let fallback = sqlx::query_scalar::<_, String>(
                "SELECT id FROM local_profiles WHERE is_default = 1 LIMIT 1",
            )
            .fetch_optional(pool)
            .await?;
            match fallback {
                Some(fid) => set_setting(pool, "active_profile_id", &json!(fid)).await?,
                None => set_setting(pool, "active_profile_id", &Value::Null).await?,
            }
        }
    }
    audit(
        pool,
        None,
        "profile.deleted",
        Some("local_profile"),
        Some(id),
        json!({
            "name": profile.name,
            "deleted_workspace_ids": workspace_ids,
            "deleted_project_ids": project_ids,
        }),
    )
    .await?;
    Ok(())
}

// ================================================================== workspaces

pub async fn list_workspaces(pool: &SqlitePool, profile_id: &str) -> AppResult<Vec<Workspace>> {
    let rows = sqlx::query(
        "SELECT id, profile_id, name, description, created_at, updated_at \
         FROM workspaces WHERE profile_id = ? ORDER BY lower(name) ASC",
    )
    .bind(profile_id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| Workspace {
            id: r.try_get("id").unwrap_or_default(),
            profile_id: r.try_get("profile_id").unwrap_or_default(),
            name: r.try_get("name").unwrap_or_default(),
            description: r.try_get("description").ok(),
            created_at: r.try_get("created_at").unwrap_or_default(),
            updated_at: r.try_get("updated_at").unwrap_or_default(),
        })
        .collect())
}

pub async fn create_workspace(
    pool: &SqlitePool,
    profile_id: &str,
    name: &str,
    description: Option<&str>,
) -> AppResult<Workspace> {
    get_profile(pool, profile_id).await?;
    let name = validate_name(name, "workspace")?;
    let id = new_id();
    let now = now_iso();
    sqlx::query(
        "INSERT INTO workspaces (id, profile_id, name, description, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(profile_id)
    .bind(&name)
    .bind(description)
    .bind(&now)
    .bind(&now)
    .execute(pool)
    .await?;
    audit(
        pool,
        Some(profile_id),
        "workspace.created",
        Some("workspace"),
        Some(&id),
        json!({ "name": name }),
    )
    .await?;
    Ok(Workspace {
        id,
        profile_id: profile_id.to_string(),
        name,
        description: description.map(|s| s.to_string()),
        created_at: now.clone(),
        updated_at: now,
    })
}

pub async fn update_workspace(
    pool: &SqlitePool,
    profile_id: &str,
    id: &str,
    name: Option<&str>,
    description: Option<Option<&str>>,
) -> AppResult<Workspace> {
    let existing = get_workspace(pool, profile_id, id).await?;
    let new_name = match name {
        Some(n) => validate_name(n, "workspace")?,
        None => existing.name.clone(),
    };
    let new_desc = match description {
        Some(d) => d.map(|s| s.to_string()),
        None => existing.description.clone(),
    };
    sqlx::query("UPDATE workspaces SET name = ?, description = ?, updated_at = ? WHERE id = ? AND profile_id = ?")
        .bind(&new_name)
        .bind(&new_desc)
        .bind(now_iso())
        .bind(id)
        .bind(profile_id)
        .execute(pool)
        .await?;
    audit(
        pool,
        Some(profile_id),
        "workspace.updated",
        Some("workspace"),
        Some(id),
        json!({ "name": new_name }),
    )
    .await?;
    get_workspace(pool, profile_id, id).await
}

pub async fn delete_workspace(pool: &SqlitePool, profile_id: &str, id: &str) -> AppResult<()> {
    get_workspace(pool, profile_id, id).await?;
    sqlx::query("DELETE FROM workspaces WHERE id = ? AND profile_id = ?")
        .bind(id)
        .bind(profile_id)
        .execute(pool)
        .await?;
    audit(
        pool,
        Some(profile_id),
        "workspace.deleted",
        Some("workspace"),
        Some(id),
        json!({}),
    )
    .await?;
    Ok(())
}

pub async fn get_workspace(pool: &SqlitePool, profile_id: &str, id: &str) -> AppResult<Workspace> {
    let row = sqlx::query(
        "SELECT id, profile_id, name, description, created_at, updated_at \
         FROM workspaces WHERE id = ? AND profile_id = ?",
    )
    .bind(id)
    .bind(profile_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound(format!("workspace not found: {id}")))?;
    Ok(Workspace {
        id: row.try_get("id")?,
        profile_id: row.try_get("profile_id")?,
        name: row.try_get("name")?,
        description: row.try_get("description").ok().flatten(),
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

// ================================================================== projects

pub async fn list_projects(pool: &SqlitePool, profile_id: &str) -> AppResult<Vec<Project>> {
    let rows = sqlx::query(
        "SELECT id, workspace_id, profile_id, name, slug, description, tags, status, archived_at, created_at, updated_at \
         FROM projects WHERE profile_id = ? ORDER BY lower(name) ASC",
    )
    .bind(profile_id)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(project_from_row).collect())
}

fn project_from_row(r: sqlx::sqlite::SqliteRow) -> Project {
    let tags_raw: String = r.try_get("tags").unwrap_or_else(|_| "[]".to_string());
    let tags: Vec<String> = serde_json::from_str(&tags_raw).unwrap_or_default();
    Project {
        id: r.try_get("id").unwrap_or_default(),
        workspace_id: r.try_get("workspace_id").unwrap_or_default(),
        profile_id: r.try_get("profile_id").unwrap_or_default(),
        name: r.try_get("name").unwrap_or_default(),
        slug: r.try_get("slug").unwrap_or_default(),
        description: r.try_get("description").ok().flatten(),
        tags,
        status: ProjectStatus::parse(&r.try_get::<String, _>("status").unwrap_or_default())
            .unwrap_or(ProjectStatus::Active),
        archived_at: r.try_get("archived_at").ok().flatten(),
        created_at: r.try_get("created_at").unwrap_or_default(),
        updated_at: r.try_get("updated_at").unwrap_or_default(),
    }
}

pub async fn get_project(pool: &SqlitePool, profile_id: &str, id: &str) -> AppResult<Project> {
    let row = sqlx::query(
        "SELECT id, workspace_id, profile_id, name, slug, description, tags, status, archived_at, created_at, updated_at \
         FROM projects WHERE id = ? AND profile_id = ?",
    )
    .bind(id)
    .bind(profile_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound(format!("project not found: {id}")))?;
    Ok(project_from_row(row))
}

pub async fn create_project(
    pool: &SqlitePool,
    profile_id: &str,
    workspace_id: &str,
    name: &str,
    description: Option<&str>,
    tags: &[String],
) -> AppResult<Project> {
    get_workspace(pool, profile_id, workspace_id).await?;
    let name = validate_name(name, "project")?;
    let slug = slugify(&name);
    let clean_tags: Vec<String> = tags
        .iter()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .take(20)
        .collect();
    let clash = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM projects WHERE workspace_id = ? AND slug = ?",
    )
    .bind(workspace_id)
    .bind(&slug)
    .fetch_one(pool)
    .await?;
    if clash > 0 {
        return Err(AppError::Conflict(format!(
            "a project with slug \"{slug}\" already exists in this workspace"
        )));
    }
    let id = new_id();
    let now = now_iso();
    sqlx::query(
        "INSERT INTO projects (id, workspace_id, profile_id, name, slug, description, tags, status, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?)",
    )
    .bind(&id)
    .bind(workspace_id)
    .bind(profile_id)
    .bind(&name)
    .bind(&slug)
    .bind(description)
    .bind(json!(clean_tags).to_string())
    .bind(&now)
    .bind(&now)
    .execute(pool)
    .await?;
    audit(
        pool,
        Some(profile_id),
        "project.created",
        Some("project"),
        Some(&id),
        json!({ "name": name, "slug": slug }),
    )
    .await?;
    get_project(pool, profile_id, &id).await
}

pub async fn update_project(
    pool: &SqlitePool,
    profile_id: &str,
    id: &str,
    name: Option<&str>,
    description: Option<Option<&str>>,
    tags: Option<&[String]>,
) -> AppResult<Project> {
    let existing = get_project(pool, profile_id, id).await?;
    let new_name = match name {
        Some(n) => validate_name(n, "project")?,
        None => existing.name.clone(),
    };
    let new_desc = match description {
        Some(d) => d.map(|s| s.to_string()),
        None => existing.description.clone(),
    };
    let new_tags: Vec<String> = match tags {
        Some(ts) => ts
            .iter()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .take(20)
            .collect(),
        None => existing.tags.clone(),
    };
    let now = now_iso();
    sqlx::query(
        "UPDATE projects SET name = ?, description = ?, tags = ?, updated_at = ? WHERE id = ? AND profile_id = ?",
    )
    .bind(&new_name)
    .bind(&new_desc)
    .bind(json!(new_tags).to_string())
    .bind(&now)
    .bind(id)
    .bind(profile_id)
    .execute(pool)
    .await?;
    audit(
        pool,
        Some(profile_id),
        "project.updated",
        Some("project"),
        Some(id),
        json!({ "name": new_name }),
    )
    .await?;
    get_project(pool, profile_id, id).await
}

pub async fn archive_project(pool: &SqlitePool, profile_id: &str, id: &str) -> AppResult<Project> {
    get_project(pool, profile_id, id).await?;
    let now = now_iso();
    sqlx::query(
        "UPDATE projects SET status = 'archived', archived_at = ?, updated_at = ? WHERE id = ? AND profile_id = ?",
    )
    .bind(&now)
    .bind(&now)
    .bind(id)
    .bind(profile_id)
    .execute(pool)
    .await?;
    audit(
        pool,
        Some(profile_id),
        "project.archived",
        Some("project"),
        Some(id),
        json!({}),
    )
    .await?;
    get_project(pool, profile_id, id).await
}

pub async fn restore_project(pool: &SqlitePool, profile_id: &str, id: &str) -> AppResult<Project> {
    get_project(pool, profile_id, id).await?;
    sqlx::query(
        "UPDATE projects SET status = 'active', archived_at = NULL, updated_at = ? WHERE id = ? AND profile_id = ?",
    )
    .bind(now_iso())
    .bind(id)
    .bind(profile_id)
    .execute(pool)
    .await?;
    audit(
        pool,
        Some(profile_id),
        "project.restored",
        Some("project"),
        Some(id),
        json!({}),
    )
    .await?;
    get_project(pool, profile_id, id).await
}

pub async fn delete_project(pool: &SqlitePool, profile_id: &str, id: &str) -> AppResult<()> {
    let project = get_project(pool, profile_id, id).await?;
    sqlx::query("DELETE FROM projects WHERE id = ? AND profile_id = ?")
        .bind(id)
        .bind(profile_id)
        .execute(pool)
        .await?;
    audit(
        pool,
        Some(profile_id),
        "project.deleted",
        Some("project"),
        Some(id),
        json!({ "name": project.name, "slug": project.slug }),
    )
    .await?;
    Ok(())
}

// ================================================================== scope

pub async fn list_scope_rules(
    pool: &SqlitePool,
    profile_id: &str,
    project_id: &str,
) -> AppResult<Vec<ScopeRuleDto>> {
    get_project(pool, profile_id, project_id).await?;
    let rules = fetch_rules(pool, project_id).await?;
    Ok(rules.iter().map(ScopeRuleDto::from).collect())
}

pub async fn fetch_rules(pool: &SqlitePool, project_id: &str) -> AppResult<Vec<ScopeRule>> {
    let rows = sqlx::query(
        "SELECT id, project_id, kind, value, effect, label, created_at, updated_at \
         FROM scope_rules WHERE project_id = ? ORDER BY created_at ASC",
    )
    .bind(project_id)
    .fetch_all(pool)
    .await?;
    let mut out = Vec::new();
    for r in rows {
        let kind_s: String = r.try_get("kind").unwrap_or_default();
        let effect_s: String = r.try_get("effect").unwrap_or_default();
        out.push(ScopeRule {
            id: r.try_get("id").unwrap_or_default(),
            project_id: r.try_get("project_id").unwrap_or_default(),
            kind: ScopeKind::parse(&kind_s)?,
            value: r.try_get("value").unwrap_or_default(),
            effect: RuleEffect::parse(&effect_s)?,
            label: r.try_get("label").ok().flatten(),
            created_at: r.try_get("created_at").unwrap_or_default(),
            updated_at: r.try_get("updated_at").unwrap_or_default(),
        });
    }
    Ok(out)
}

pub async fn add_scope_rule(
    pool: &SqlitePool,
    profile_id: &str,
    project_id: &str,
    kind: ScopeKind,
    raw_value: &str,
    effect: RuleEffect,
    label: Option<&str>,
) -> AppResult<ScopeRuleDto> {
    get_project(pool, profile_id, project_id).await?;
    let value = normalize_rule_value(kind, raw_value)?;
    let dup = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM scope_rules WHERE project_id = ? AND kind = ? AND value = ? AND effect = ?",
    )
    .bind(project_id)
    .bind(kind.as_str())
    .bind(&value)
    .bind(effect.as_str())
    .fetch_one(pool)
    .await?;
    if dup > 0 {
        return Err(AppError::Conflict(format!(
            "this rule already exists ({} {} {})",
            effect.as_str(),
            kind.as_str(),
            value
        )));
    }
    let id = new_id();
    let now = now_iso();
    sqlx::query(
        "INSERT INTO scope_rules (id, project_id, kind, value, effect, label, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(project_id)
    .bind(kind.as_str())
    .bind(&value)
    .bind(effect.as_str())
    .bind(label)
    .bind(&now)
    .bind(&now)
    .execute(pool)
    .await?;
    snapshot_scope(pool, profile_id, project_id).await?;
    audit(
        pool,
        Some(profile_id),
        "scope.rule_added",
        Some("scope_rule"),
        Some(&id),
        json!({ "project_id": project_id, "kind": kind.as_str(), "value": value, "effect": effect.as_str() }),
    )
    .await?;
    let rules = fetch_rules(pool, project_id).await?;
    rules
        .iter()
        .find(|r| r.id == id)
        .map(ScopeRuleDto::from)
        .ok_or_else(|| AppError::Internal("created rule vanished".into()))
}

pub async fn delete_scope_rule(
    pool: &SqlitePool,
    profile_id: &str,
    project_id: &str,
    rule_id: &str,
) -> AppResult<()> {
    get_project(pool, profile_id, project_id).await?;
    let deleted = sqlx::query("DELETE FROM scope_rules WHERE id = ? AND project_id = ?")
        .bind(rule_id)
        .bind(project_id)
        .execute(pool)
        .await?;
    if deleted.rows_affected() == 0 {
        return Err(AppError::NotFound(format!(
            "scope rule not found: {rule_id}"
        )));
    }
    snapshot_scope(pool, profile_id, project_id).await?;
    audit(
        pool,
        Some(profile_id),
        "scope.rule_deleted",
        Some("scope_rule"),
        Some(rule_id),
        json!({ "project_id": project_id }),
    )
    .await?;
    Ok(())
}

/// Persist an immutable snapshot of the project's current rules as the next
/// revision. Called after every rule mutation so scans can pin the exact
/// scope that was authorized (PRD §6.2, §11.4).
async fn snapshot_scope(
    pool: &SqlitePool,
    profile_id: &str,
    project_id: &str,
) -> AppResult<ScopeRevision> {
    let rules = fetch_rules(pool, project_id).await?;
    let snapshot = serde_json::to_string(&rules)?;
    let hash = sha256_hex(snapshot.as_bytes());
    let next: i64 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(revision), 0) + 1 FROM scope_revisions WHERE project_id = ?",
    )
    .bind(project_id)
    .fetch_one(pool)
    .await?;
    let id = new_id();
    let now = now_iso();
    sqlx::query(
        "INSERT INTO scope_revisions (id, project_id, revision, snapshot, rules_hash, created_by, created_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(project_id)
    .bind(next)
    .bind(&snapshot)
    .bind(&hash)
    .bind(profile_id)
    .bind(&now)
    .execute(pool)
    .await?;
    Ok(ScopeRevision {
        id,
        project_id: project_id.to_string(),
        revision: next,
        rules,
        rules_hash: hash,
        created_by: Some(profile_id.to_string()),
        created_at: now,
    })
}

pub async fn list_scope_revisions(
    pool: &SqlitePool,
    profile_id: &str,
    project_id: &str,
) -> AppResult<Vec<ScopeRevision>> {
    get_project(pool, profile_id, project_id).await?;
    let rows = sqlx::query(
        "SELECT id, project_id, revision, snapshot, rules_hash, created_by, created_at \
         FROM scope_revisions WHERE project_id = ? ORDER BY revision DESC",
    )
    .bind(project_id)
    .fetch_all(pool)
    .await?;
    let mut out = Vec::new();
    for r in rows {
        let snapshot_raw: String = r.try_get("snapshot").unwrap_or_default();
        let rules: Vec<ScopeRule> = serde_json::from_str(&snapshot_raw).unwrap_or_default();
        out.push(ScopeRevision {
            id: r.try_get("id").unwrap_or_default(),
            project_id: r.try_get("project_id").unwrap_or_default(),
            revision: r.try_get("revision").unwrap_or(0),
            rules,
            rules_hash: r.try_get("rules_hash").unwrap_or_default(),
            created_by: r.try_get("created_by").ok().flatten(),
            created_at: r.try_get("created_at").unwrap_or_default(),
        });
    }
    Ok(out)
}

fn sha256_hex(data: &[u8]) -> String {
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

pub async fn effective_scope(
    pool: &SqlitePool,
    profile_id: &str,
    project_id: &str,
) -> AppResult<EffectiveScope> {
    get_project(pool, profile_id, project_id).await?;
    let rules = fetch_rules(pool, project_id).await?;
    let mut entries = Vec::new();
    let mut warnings = Vec::new();
    let mut allow_count = 0usize;
    let mut deny_count = 0usize;
    for rule in &rules {
        let rule_warnings = rule_warnings(rule);
        warnings.append(&mut rule_warnings.clone());
        let description = describe_rule(rule);
        entries.push(EffectiveScopeEntry {
            rule_id: rule.id.clone(),
            kind: rule.kind,
            value: rule.value.clone(),
            effect: rule.effect,
            label: rule.label.clone(),
            description,
            warnings: rule_warnings,
        });
        match rule.effect {
            RuleEffect::Allow => allow_count += 1,
            RuleEffect::Deny => deny_count += 1,
        }
    }
    if rules.is_empty() {
        warnings.push(
            "This project has no scope rules. Active testing is disabled until an allow rule is added."
                .to_string(),
        );
    }
    Ok(EffectiveScope {
        project_id: project_id.to_string(),
        allow_count,
        deny_count,
        entries,
        warnings,
    })
}

fn describe_rule(rule: &ScopeRule) -> String {
    let effect = match rule.effect {
        RuleEffect::Allow => "Allow",
        RuleEffect::Deny => "Deny",
    };
    match rule.kind {
        ScopeKind::Domain => {
            if rule.value.starts_with("*.") {
                format!("{effect} any subdomain of {}", &rule.value[2..])
            } else {
                format!("{effect} {} and all its subdomains", rule.value)
            }
        }
        ScopeKind::Hostname => format!("{effect} exactly {}", rule.value),
        ScopeKind::IpAddress => format!("{effect} IP {}", rule.value),
        ScopeKind::Cidr => format!("{effect} range {}", rule.value),
        ScopeKind::Url => format!("{effect} {}", rule.value),
        ScopeKind::Repository => format!("{effect} repository {}", rule.value),
    }
}

pub async fn preview_scope(
    pool: &SqlitePool,
    profile_id: &str,
    project_id: &str,
    target: &str,
) -> AppResult<ScopePreview> {
    get_project(pool, profile_id, project_id).await?;
    let rules = fetch_rules(pool, project_id).await?;
    let ev = evaluate(&rules, target);
    Ok(ScopePreview {
        target: target.to_string(),
        verdict: ev.verdict.clone(),
        reason: ev.reason.clone(),
        matched_allow_rule_id: ev.matched_allow_rule_id.clone(),
        matched_deny_rule_id: ev.matched_deny_rule_id.clone(),
    })
}

// ================================================================== overview

pub async fn overview(
    pool: &SqlitePool,
    profile_id: &str,
    project_filter: Option<&str>,
    workspace_filter: Option<&str>,
) -> AppResult<Overview> {
    get_profile(pool, profile_id).await?;
    if let Some(wid) = workspace_filter {
        get_workspace(pool, profile_id, wid).await?;
    }
    if let Some(pid) = project_filter {
        let proj = get_project(pool, profile_id, pid).await?;
        if let Some(wid) = workspace_filter {
            if proj.workspace_id != wid {
                return Err(AppError::Validation(
                    "project does not belong to the selected workspace".into(),
                ));
            }
        }
    }

    // Optional filters. Aliases are internal constants; ids are always
    // bound as parameters. Workspace scoping goes through projects
    // (every counted row joins projects, which carries workspace_id).
    let proj_cond = |alias: &str| -> String {
        match project_filter {
            Some(_) => format!(" AND {alias}.project_id = ?"),
            None => String::new(),
        }
    };
    let ws_cond = |alias: &str| -> String {
        match workspace_filter {
            Some(_) => format!(" AND {alias}.workspace_id = ?"),
            None => String::new(),
        }
    };

    let workspace_count: i64 = match workspace_filter {
        Some(wid) => {
            sqlx::query_scalar("SELECT COUNT(*) FROM workspaces WHERE profile_id = ? AND id = ?")
                .bind(profile_id)
                .bind(wid)
                .fetch_one(pool)
                .await?
        }
        None => {
            sqlx::query_scalar("SELECT COUNT(*) FROM workspaces WHERE profile_id = ?")
                .bind(profile_id)
                .fetch_one(pool)
                .await?
        }
    };
    let project_count: i64 = {
        let mut q = String::from("SELECT COUNT(*) FROM projects WHERE profile_id = ?");
        if workspace_filter.is_some() {
            q.push_str(" AND workspace_id = ?");
        }
        if project_filter.is_some() {
            q.push_str(" AND id = ?");
        }
        let mut query =
            sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(q.clone())).bind(profile_id);
        if let Some(wid) = workspace_filter {
            query = query.bind(wid);
        }
        if let Some(pid) = project_filter {
            query = query.bind(pid);
        }
        query.fetch_one(pool).await?
    };

    // Real grouped finding counts (severity + status), profile/project scoped.
    let (sev_counts, status_counts) = {
        let sev_sql = format!(
            "SELECT f.severity, COUNT(*) FROM findings f JOIN projects p ON p.id = f.project_id WHERE p.profile_id = ?{}{} GROUP BY f.severity",
            proj_cond("f"),
            ws_cond("p")
        );
        let mut sev_q = sqlx::query(sqlx::AssertSqlSafe(sev_sql.clone())).bind(profile_id);
        if let Some(pid) = project_filter {
            sev_q = sev_q.bind(pid);
        }
        if let Some(wid) = workspace_filter {
            sev_q = sev_q.bind(wid);
        }
        let sev_rows = sev_q.fetch_all(pool).await.unwrap_or_default();
        let mut sev = SeverityCounts::default();
        for r in &sev_rows {
            let key: String = r.try_get("severity").unwrap_or_default();
            let n: i64 = r.try_get("COUNT(*)").unwrap_or(0);
            match key.as_str() {
                "critical" => sev.critical = n as usize,
                "high" => sev.high = n as usize,
                "medium" => sev.medium = n as usize,
                "low" => sev.low = n as usize,
                _ => sev.informational = n as usize,
            }
        }
        let st_sql = format!(
            "SELECT f.status, COUNT(*) FROM findings f JOIN projects p ON p.id = f.project_id WHERE p.profile_id = ?{}{} GROUP BY f.status",
            proj_cond("f"),
            ws_cond("p")
        );
        let mut st_q = sqlx::query(sqlx::AssertSqlSafe(st_sql.clone())).bind(profile_id);
        if let Some(pid) = project_filter {
            st_q = st_q.bind(pid);
        }
        if let Some(wid) = workspace_filter {
            st_q = st_q.bind(wid);
        }
        let st_rows = st_q.fetch_all(pool).await.unwrap_or_default();
        let mut st = FindingStatusCounts::default();
        for r in &st_rows {
            let key: String = r.try_get("status").unwrap_or_default();
            let n: i64 = r.try_get("COUNT(*)").unwrap_or(0);
            match key.as_str() {
                "new" => st.new = n as usize,
                "confirmed" => st.confirmed = n as usize,
                "false_positive" => st.false_positive = n as usize,
                "accepted_risk" => st.accepted_risk = n as usize,
                "fixed" => st.fixed = n as usize,
                _ => st.reopened = n as usize,
            }
        }
        (sev, st)
    };

    let findings_total: i64 = {
        let q = format!("SELECT COUNT(*) FROM findings f JOIN projects p ON p.id = f.project_id WHERE p.profile_id = ?{}{}", proj_cond("f"), ws_cond("p"));
        let mut query =
            sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(q.clone())).bind(profile_id);
        if let Some(pid) = project_filter {
            query = query.bind(pid);
        }
        if let Some(wid) = workspace_filter {
            query = query.bind(wid);
        }
        query.fetch_one(pool).await?
    };

    let asset_count: i64 = {
        let q = format!("SELECT COUNT(*) FROM assets a JOIN projects p ON p.id = a.project_id WHERE p.profile_id = ?{}{}", proj_cond("a"), ws_cond("p"));
        let mut query =
            sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(q.clone())).bind(profile_id);
        if let Some(pid) = project_filter {
            query = query.bind(pid);
        }
        if let Some(wid) = workspace_filter {
            query = query.bind(wid);
        }
        query.fetch_one(pool).await?
    };

    let scan_count: i64 = {
        let q = format!("SELECT COUNT(*) FROM scans s JOIN projects p ON p.id = s.project_id WHERE p.profile_id = ?{}{}", proj_cond("s"), ws_cond("p"));
        let mut query =
            sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(q.clone())).bind(profile_id);
        if let Some(pid) = project_filter {
            query = query.bind(pid);
        }
        if let Some(wid) = workspace_filter {
            query = query.bind(wid);
        }
        query.fetch_one(pool).await?
    };
    let failed_scan_count: i64 = {
        let q = format!(
            "SELECT COUNT(*) FROM scans s JOIN projects p ON p.id = s.project_id \
             WHERE p.profile_id = ? AND s.status IN ('failed','completed_with_errors'){}{}",
            proj_cond("s"),
            ws_cond("p")
        );
        let mut query =
            sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(q.clone())).bind(profile_id);
        if let Some(pid) = project_filter {
            query = query.bind(pid);
        }
        if let Some(wid) = workspace_filter {
            query = query.bind(wid);
        }
        query.fetch_one(pool).await?
    };

    // Recent scans.
    let recent_scans: Vec<RecentScan> = {
        let q = format!(
            "SELECT s.id, s.project_id, p.name AS project_name, s.status, s.started_at, s.finished_at, s.created_at \
             FROM scans s JOIN projects p ON p.id = s.project_id \
             WHERE p.profile_id = ?{}{} ORDER BY s.created_at DESC LIMIT 10",
            proj_cond("s"),
            ws_cond("p")
        );
        let mut query = sqlx::query(sqlx::AssertSqlSafe(q.clone())).bind(profile_id);
        if let Some(pid) = project_filter {
            query = query.bind(pid);
        }
        if let Some(wid) = workspace_filter {
            query = query.bind(wid);
        }
        let rows = query.fetch_all(pool).await?;
        rows.into_iter()
            .map(|r| RecentScan {
                id: r.try_get("id").unwrap_or_default(),
                project_id: r.try_get("project_id").unwrap_or_default(),
                project_name: r.try_get("project_name").unwrap_or_default(),
                status: r.try_get("status").unwrap_or_default(),
                started_at: r.try_get("started_at").ok().flatten(),
                finished_at: r.try_get("finished_at").ok().flatten(),
                created_at: r.try_get("created_at").unwrap_or_default(),
            })
            .collect()
    };

    // Recent changes: latest audit events for this profile (workspace-scoped
    // via the project join when a workspace filter is active; profile-level
    // events without a project are excluded in that mode).
    let recent_changes: Vec<RecentChange> = {
        let rows = if workspace_filter.is_some() {
            sqlx::query(
                "SELECT a.action, a.entity_type, a.entity_id, a.details, a.created_at, p.id AS project_id, p.name AS project_name \
                 FROM audit_events a \
                 JOIN projects p ON p.id = a.entity_id \
                 WHERE a.profile_id = ? AND p.workspace_id = ? ORDER BY a.created_at DESC LIMIT 10",
            )
            .bind(profile_id)
            .bind(workspace_filter.unwrap_or(""))
            .fetch_all(pool)
        } else {
            sqlx::query(
                "SELECT a.action, a.entity_type, a.entity_id, a.details, a.created_at, p.id AS project_id, p.name AS project_name \
                 FROM audit_events a \
                 LEFT JOIN projects p ON p.id = a.entity_id \
                 WHERE a.profile_id = ? ORDER BY a.created_at DESC LIMIT 10",
            )
            .bind(profile_id)
            .fetch_all(pool)
        }
        .await?;
        rows.into_iter()
            .map(|r| {
                let action: String = r.try_get("action").unwrap_or_default();
                let details_raw: String = r.try_get("details").unwrap_or_else(|_| "{}".to_string());
                let details: Value =
                    serde_json::from_str(&details_raw).unwrap_or_else(|_| json!({}));
                let project_name: Option<String> = r.try_get("project_name").ok().flatten();
                let entity_name = details
                    .get("name")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                    .or(project_name);
                let message = match action.as_str() {
                    "project.created" => {
                        format!("Project \"{}\" created", entity_name.unwrap_or_default())
                    }
                    "project.updated" => {
                        format!("Project \"{}\" updated", entity_name.unwrap_or_default())
                    }
                    "project.archived" => {
                        format!("Project \"{}\" archived", entity_name.unwrap_or_default())
                    }
                    "project.restored" => format!(
                        "Project \"{}\" restored to active",
                        entity_name.unwrap_or_default()
                    ),
                    "project.deleted" => "Project deleted".to_string(),
                    "workspace.created" => {
                        format!("Workspace \"{}\" created", entity_name.unwrap_or_default())
                    }
                    "workspace.updated" => {
                        format!("Workspace \"{}\" updated", entity_name.unwrap_or_default())
                    }
                    "workspace.deleted" => "Workspace deleted".to_string(),
                    "scope.rule_added" => {
                        let v = details
                            .get("value")
                            .and_then(|x| x.as_str())
                            .unwrap_or_default();
                        let k = details
                            .get("kind")
                            .and_then(|x| x.as_str())
                            .unwrap_or_default();
                        format!("Scope rule added: {k} {v}")
                    }
                    "scope.rule_deleted" => "Scope rule removed".to_string(),
                    "profile.created" => {
                        format!("Profile \"{}\" created", entity_name.unwrap_or_default())
                    }
                    other => other.replace('_', " "),
                };
                RecentChange {
                    kind: action,
                    message,
                    project_id: r.try_get("project_id").ok().flatten(),
                    created_at: r.try_get("created_at").unwrap_or_default(),
                }
            })
            .collect()
    };

    let tools_needing_attention: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM tool_installations WHERE status IN ('missing','incompatible')",
    )
    .fetch_one(pool)
    .await?;

    Ok(Overview {
        counts: OverviewCounts {
            workspace_count: workspace_count as usize,
            project_count: project_count as usize,
            asset_count: asset_count as usize,
            findings_total: findings_total as usize,
            findings_by_severity: sev_counts,
            findings_by_status: status_counts,
            scan_count: scan_count as usize,
            failed_scan_count: failed_scan_count as usize,
        },
        recent_scans,
        recent_changes,
        tools_needing_attention: tools_needing_attention as usize,
    })
}

// ================================================================== settings

pub async fn get_settings(pool: &SqlitePool) -> AppResult<Settings> {
    let active_profile_id = match get_setting(pool, "active_profile_id").await? {
        Some(Value::String(s)) => Some(s),
        _ => None,
    };
    // Validate: stored id must still exist.
    let active_profile_id = match active_profile_id {
        Some(id) => match get_profile(pool, &id).await {
            Ok(_) => Some(id),
            Err(_) => {
                let fallback = sqlx::query_scalar::<_, String>(
                    "SELECT id FROM local_profiles WHERE is_default = 1 LIMIT 1",
                )
                .fetch_optional(pool)
                .await?;
                fallback
            }
        },
        None => {
            sqlx::query_scalar::<_, String>(
                "SELECT id FROM local_profiles WHERE is_default = 1 LIMIT 1",
            )
            .fetch_optional(pool)
            .await?
        }
    };
    let theme = match get_setting(pool, "theme").await? {
        Some(Value::String(s)) if ["light", "dark", "system"].contains(&s.as_str()) => s,
        _ => "system".to_string(),
    };
    let sidebar_collapsed = matches!(
        get_setting(pool, "sidebar_collapsed").await?,
        Some(Value::Bool(true))
    );
    let telemetry_enabled = matches!(
        get_setting(pool, "telemetry_enabled").await?,
        Some(Value::Bool(true))
    );
    Ok(Settings {
        active_profile_id,
        theme,
        sidebar_collapsed,
        telemetry_enabled,
    })
}

pub async fn update_settings(
    pool: &SqlitePool,
    active_profile_id: Option<Option<String>>,
    theme: Option<String>,
    sidebar_collapsed: Option<bool>,
    telemetry_enabled: Option<bool>,
) -> AppResult<Settings> {
    if let Some(Some(id)) = &active_profile_id {
        get_profile(pool, id).await?;
        set_setting(pool, "active_profile_id", &json!(id)).await?;
    }
    if let Some(t) = &theme {
        if !["light", "dark", "system"].contains(&t.as_str()) {
            return Err(AppError::Validation(format!("invalid theme: {t}")));
        }
        set_setting(pool, "theme", &json!(t)).await?;
    }
    if let Some(v) = sidebar_collapsed {
        set_setting(pool, "sidebar_collapsed", &json!(v)).await?;
    }
    if let Some(v) = telemetry_enabled {
        set_setting(pool, "telemetry_enabled", &json!(v)).await?;
    }
    get_settings(pool).await
}

// ================================================================== search

pub async fn global_search(
    pool: &SqlitePool,
    profile_id: &str,
    query: &str,
) -> AppResult<Vec<SearchResultItem>> {
    let q = query.trim();
    if q.is_empty() {
        return Ok(Vec::new());
    }
    let like = format!("%{}%", q.replace('%', "\\%").replace('_', "\\_"));
    let mut out = Vec::new();

    let ws_rows = sqlx::query(
        "SELECT id, name, description FROM workspaces WHERE profile_id = ? AND (lower(name) LIKE lower(?) ESCAPE '\\' OR lower(COALESCE(description,'')) LIKE lower(?) ESCAPE '\\') ORDER BY lower(name) ASC LIMIT 10",
    )
    .bind(profile_id)
    .bind(&like)
    .bind(&like)
    .fetch_all(pool)
    .await?;
    for r in ws_rows {
        out.push(SearchResultItem {
            kind: "workspace".into(),
            id: r.try_get("id").unwrap_or_default(),
            title: r.try_get("name").unwrap_or_default(),
            subtitle: "Workspace".into(),
            project_id: None,
            workspace_id: Some(r.try_get("id").unwrap_or_default()),
        });
    }

    let proj_rows = sqlx::query(
        "SELECT id, workspace_id, name, slug, description FROM projects WHERE profile_id = ? AND status = 'active' AND (lower(name) LIKE lower(?) ESCAPE '\\' OR lower(slug) LIKE lower(?) ESCAPE '\\' OR lower(COALESCE(description,'')) LIKE lower(?) ESCAPE '\\') ORDER BY lower(name) ASC LIMIT 10",
    )
    .bind(profile_id)
    .bind(&like)
    .bind(&like)
    .bind(&like)
    .fetch_all(pool)
    .await?;
    for r in proj_rows {
        out.push(SearchResultItem {
            kind: "project".into(),
            id: r.try_get("id").unwrap_or_default(),
            title: r.try_get("name").unwrap_or_default(),
            subtitle: format!(
                "{} · {}",
                r.try_get::<String, _>("slug").unwrap_or_default(),
                r.try_get::<Option<String>, _>("description")
                    .ok()
                    .flatten()
                    .unwrap_or_default()
            ),
            project_id: Some(r.try_get("id").unwrap_or_default()),
            workspace_id: r.try_get("workspace_id").ok(),
        });
    }

    let rule_rows = sqlx::query(
        "SELECT sr.id, sr.project_id, p.workspace_id, sr.kind, sr.value, sr.effect, p.name AS project_name \
         FROM scope_rules sr JOIN projects p ON p.id = sr.project_id \
         WHERE p.profile_id = ? AND lower(sr.value) LIKE lower(?) ESCAPE '\\' \
         ORDER BY sr.value ASC LIMIT 10",
    )
    .bind(profile_id)
    .bind(&like)
    .fetch_all(pool)
    .await?;
    for r in rule_rows {
        out.push(SearchResultItem {
            kind: "scope_rule".into(),
            id: r.try_get("id").unwrap_or_default(),
            title: r.try_get::<String, _>("value").unwrap_or_default(),
            subtitle: format!(
                "{} · {} · {}",
                r.try_get::<String, _>("effect").unwrap_or_default(),
                r.try_get::<String, _>("kind").unwrap_or_default(),
                r.try_get::<String, _>("project_name").unwrap_or_default()
            ),
            project_id: r.try_get("project_id").ok(),
            workspace_id: r.try_get("workspace_id").ok(),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugify_works() {
        assert_eq!(slugify("My Project!"), "my-project");
        assert_eq!(slugify("  Acme   Corp  "), "acme-corp");
        assert_eq!(slugify("!!!"), "project");
        assert_eq!(slugify("Café Mün"), "caf-m-n");
    }

    #[test]
    fn verdict_str_mapping() {
        use crate::scope::ScopeVerdict;
        assert_eq!(ScopeVerdict::Allow.as_str(), "allow");
        assert_eq!(ScopeVerdict::Deny.as_str(), "deny");
        assert_eq!(ScopeVerdict::NoMatch.as_str(), "no_match");
        assert_eq!(ScopeVerdict::InvalidTarget.as_str(), "invalid_target");
    }
}
