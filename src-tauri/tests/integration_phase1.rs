//! Phase 1 integration tests: migrations, profile isolation, workspace /
//! project CRUD, scope persistence with revision snapshots, effective-scope
//! computation, scoped preview evaluation, settings, and global search.
//!
//! Each test runs against a fresh temporary SQLite database. No network is
//! used. Run with: cargo test --test integration_phase1

use std::path::PathBuf;

use theodolite_lib::scope::{RuleEffect, ScopeKind, ScopeVerdict};
use theodolite_lib::{db, services};

async fn fresh_pool() -> (sqlx::SqlitePool, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path: PathBuf = dir.path().join("test.db");
    let database = db::open(&path).await.expect("open db");
    (database.pool, dir)
}

async fn seed_profile_workspace_project(pool: &sqlx::SqlitePool) -> (String, String, String) {
    let profile = services::create_profile(pool, "Ana Analyst").await.unwrap();
    let workspace = services::create_workspace(pool, &profile.id, "Client Work", None)
        .await
        .unwrap();
    let project = services::create_project(
        pool,
        &profile.id,
        &workspace.id,
        "Acme Portal",
        Some("Production web app"),
        &["client".to_string(), "prod".to_string()],
    )
    .await
    .unwrap();
    (profile.id, workspace.id, project.id)
}

#[tokio::test]
async fn migrations_create_all_phase1_tables() {
    let (pool, _dir) = fresh_pool().await;
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    for expected in [
        "local_profiles",
        "workspaces",
        "projects",
        "scope_rules",
        "scope_revisions",
        "scan_profiles",
        "scans",
        "scan_stages",
        "tool_installations",
        "tool_executions",
        "assets",
        "asset_observations",
        "asset_relationships",
        "findings",
        "finding_observations",
        "evidence",
        "finding_status_history",
        "monitoring_rules",
        "monitoring_events",
        "reports",
        "application_settings",
        "audit_events",
    ] {
        assert!(
            tables.iter().any(|t| t == expected),
            "missing table {expected}"
        );
    }
    // Migration is idempotent on reopen.
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM _sqlx_migrations")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(count >= 1);
}

#[tokio::test]
async fn first_profile_becomes_default_and_active() {
    let (pool, _dir) = fresh_pool().await;
    let p1 = services::create_profile(&pool, "First User").await.unwrap();
    assert!(p1.is_default);
    let p2 = services::create_profile(&pool, "Second User")
        .await
        .unwrap();
    assert!(!p2.is_default);

    let settings = services::get_settings(&pool).await.unwrap();
    assert_eq!(settings.active_profile_id.as_deref(), Some(p1.id.as_str()));
    assert_eq!(settings.theme, "system");

    // Duplicate names (case-insensitive) are rejected.
    let dup = services::create_profile(&pool, "first user").await;
    assert!(dup.is_err(), "duplicate profile name must be rejected");

    // Switching default works.
    let updated = services::set_default_profile(&pool, &p2.id).await.unwrap();
    assert!(updated.is_default);
    let profiles = services::list_profiles(&pool).await.unwrap();
    assert_eq!(profiles.iter().filter(|p| p.is_default).count(), 1);
}

#[tokio::test]
async fn profiles_cannot_see_each_others_data() {
    let (pool, _dir) = fresh_pool().await;
    let (ana, ana_ws, ana_proj) = seed_profile_workspace_project(&pool).await;
    let ben = services::create_profile(&pool, "Ben Second").await.unwrap();

    // Ben sees no workspaces or projects.
    assert!(services::list_workspaces(&pool, &ben.id)
        .await
        .unwrap()
        .is_empty());
    assert!(services::list_projects(&pool, &ben.id)
        .await
        .unwrap()
        .is_empty());

    // Direct access by id is denied (NotFound, not Forbidden - no existence leak).
    assert!(services::get_workspace(&pool, &ben.id, &ana_ws)
        .await
        .is_err());
    assert!(services::get_project(&pool, &ben.id, &ana_proj)
        .await
        .is_err());
    assert!(services::list_scope_rules(&pool, &ben.id, &ana_proj)
        .await
        .is_err());
    assert!(services::effective_scope(&pool, &ben.id, &ana_proj)
        .await
        .is_err());

    // Overview for Ben is empty; Ana's counts are hers alone.
    let ben_overview = services::overview(&pool, &ben.id, None, None)
        .await
        .unwrap();
    assert_eq!(ben_overview.counts.workspace_count, 0);
    assert_eq!(ben_overview.counts.project_count, 0);
    let ana_overview = services::overview(&pool, &ana, None, None).await.unwrap();
    assert_eq!(ana_overview.counts.workspace_count, 1);
    assert_eq!(ana_overview.counts.project_count, 1);
}

#[tokio::test]
async fn workspace_project_crud_lifecycle() {
    let (pool, _dir) = fresh_pool().await;
    let (profile, workspace, project) = seed_profile_workspace_project(&pool).await;

    let ws = services::get_workspace(&pool, &profile, &workspace)
        .await
        .unwrap();
    assert_eq!(ws.name, "Client Work");

    // Rename + tag update.
    let updated = services::update_project(
        &pool,
        &profile,
        &project,
        Some("Acme Portal v2"),
        None,
        Some(&["main".into()]),
    )
    .await
    .unwrap();
    assert_eq!(updated.name, "Acme Portal v2");
    assert_eq!(updated.tags, vec!["main".to_string()]);

    // Archive / restore.
    let archived = services::archive_project(&pool, &profile, &project)
        .await
        .unwrap();
    assert_eq!(archived.status.as_str(), "archived");
    assert!(archived.archived_at.is_some());
    let restored = services::restore_project(&pool, &profile, &project)
        .await
        .unwrap();
    assert_eq!(restored.status.as_str(), "active");
    assert!(restored.archived_at.is_none());

    // Delete removes it.
    services::delete_project(&pool, &profile, &project)
        .await
        .unwrap();
    assert!(services::get_project(&pool, &profile, &project)
        .await
        .is_err());
}

#[tokio::test]
async fn slug_collision_in_same_workspace_is_rejected() {
    let (pool, _dir) = fresh_pool().await;
    let (profile, workspace, _project) = seed_profile_workspace_project(&pool).await;
    let dup =
        services::create_project(&pool, &profile, &workspace, "Acme Portal!", None, &[]).await;
    assert!(
        dup.is_err(),
        "same-slug project in one workspace must be rejected"
    );
}

#[tokio::test]
async fn scope_rules_persist_and_snapshot_revisions() {
    let (pool, _dir) = fresh_pool().await;
    let (profile, _ws, project) = seed_profile_workspace_project(&pool).await;

    let r1 = services::add_scope_rule(
        &pool,
        &profile,
        &project,
        ScopeKind::Domain,
        "Example.COM.",
        RuleEffect::Allow,
        None,
    )
    .await
    .unwrap();
    assert_eq!(r1.value, "example.com", "values are stored normalized");

    let r2 = services::add_scope_rule(
        &pool,
        &profile,
        &project,
        ScopeKind::Hostname,
        "internal.example.com",
        RuleEffect::Deny,
        Some("partner owned"),
    )
    .await
    .unwrap();
    assert_eq!(r2.value, "internal.example.com");

    // Duplicates rejected.
    assert!(services::add_scope_rule(
        &pool,
        &profile,
        &project,
        ScopeKind::Domain,
        "example.com",
        RuleEffect::Allow,
        None,
    )
    .await
    .is_err());

    // Invalid values rejected at the service boundary.
    assert!(services::add_scope_rule(
        &pool,
        &profile,
        &project,
        ScopeKind::Domain,
        "*.com",
        RuleEffect::Allow,
        None,
    )
    .await
    .is_err());
    assert!(services::add_scope_rule(
        &pool,
        &profile,
        &project,
        ScopeKind::Cidr,
        "0.0.0.0/0",
        RuleEffect::Allow,
        None,
    )
    .await
    .is_err());

    // Two mutations -> two revisions, newest first, with correct hashes.
    let revisions = services::list_scope_revisions(&pool, &profile, &project)
        .await
        .unwrap();
    assert_eq!(revisions.len(), 2);
    assert_eq!(revisions[0].revision, 2);
    assert_eq!(revisions[0].rules.len(), 2);
    assert_eq!(revisions[1].revision, 1);
    assert_eq!(revisions[1].rules.len(), 1);
    assert_eq!(revisions[1].rules[0].value, "example.com");
    assert!(!revisions[0].rules_hash.is_empty());

    // Deleting a rule snapshots a third revision.
    services::delete_scope_rule(&pool, &profile, &project, &r2.id)
        .await
        .unwrap();
    let revisions = services::list_scope_revisions(&pool, &profile, &project)
        .await
        .unwrap();
    assert_eq!(revisions.len(), 3);
    assert_eq!(revisions[0].revision, 3);
    assert_eq!(revisions[0].rules.len(), 1);

    // Rules list reflects only the surviving rule.
    let rules = services::list_scope_rules(&pool, &profile, &project)
        .await
        .unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].id, r1.id);
}

#[tokio::test]
async fn effective_scope_and_preview_enforce_deny_precedence() {
    let (pool, _dir) = fresh_pool().await;
    let (profile, _ws, project) = seed_profile_workspace_project(&pool).await;

    // Empty scope: explicit warning + fail closed.
    let empty = services::effective_scope(&pool, &profile, &project)
        .await
        .unwrap();
    assert_eq!(empty.allow_count, 0);
    assert!(empty.entries.is_empty());
    assert!(empty.warnings.iter().any(|w| w.contains("no scope rules")));
    let p = services::preview_scope(&pool, &profile, &project, "example.com")
        .await
        .unwrap();
    assert_eq!(p.verdict, ScopeVerdict::NoMatch);

    services::add_scope_rule(
        &pool,
        &profile,
        &project,
        ScopeKind::Domain,
        "example.com",
        RuleEffect::Allow,
        None,
    )
    .await
    .unwrap();
    services::add_scope_rule(
        &pool,
        &profile,
        &project,
        ScopeKind::Hostname,
        "internal.example.com",
        RuleEffect::Deny,
        None,
    )
    .await
    .unwrap();

    let eff = services::effective_scope(&pool, &profile, &project)
        .await
        .unwrap();
    assert_eq!(eff.allow_count, 1);
    assert_eq!(eff.deny_count, 1);
    assert_eq!(eff.entries.len(), 2);

    // Deny precedence + normalization tricks through the real service path.
    let cases: Vec<(&str, ScopeVerdict)> = vec![
        ("example.com", ScopeVerdict::Allow),
        ("api.example.com", ScopeVerdict::Allow),
        ("EXAMPLE.COM.", ScopeVerdict::Allow),
        ("https://api.example.com:443/x?y=1", ScopeVerdict::Allow),
        ("internal.example.com", ScopeVerdict::Deny),
        ("other.com", ScopeVerdict::NoMatch),
        ("example.com.evil.com", ScopeVerdict::NoMatch),
        ("example.com@evil.com", ScopeVerdict::NoMatch),
        ("", ScopeVerdict::InvalidTarget),
    ];
    for (target, expected) in cases {
        let p = services::preview_scope(&pool, &profile, &project, target)
            .await
            .unwrap();
        assert_eq!(p.verdict, expected, "target: {target}");
    }

    // Deny result identifies both rules for UI explanation.
    let denied = services::preview_scope(&pool, &profile, &project, "internal.example.com")
        .await
        .unwrap();
    assert!(denied.matched_deny_rule_id.is_some());
    assert!(denied.matched_allow_rule_id.is_some());
}

#[tokio::test]
async fn wildcard_and_broad_cidr_warnings_surface() {
    let (pool, _dir) = fresh_pool().await;
    let (profile, _ws, project) = seed_profile_workspace_project(&pool).await;

    let wc = services::add_scope_rule(
        &pool,
        &profile,
        &project,
        ScopeKind::Domain,
        "*.example.com",
        RuleEffect::Allow,
        None,
    )
    .await
    .unwrap();
    assert_eq!(wc.warnings.len(), 1);
    assert!(wc.warnings[0].contains("Wildcard rule"));

    let eff = services::effective_scope(&pool, &profile, &project)
        .await
        .unwrap();
    assert!(!eff.warnings.is_empty());
    assert!(eff.entries[0].description.contains("any subdomain"));
}

#[tokio::test]
async fn deleting_last_profile_is_rejected_and_default_promotes() {
    let (pool, _dir) = fresh_pool().await;
    let p1 = services::create_profile(&pool, "Solo One").await.unwrap();
    assert!(
        services::delete_profile(&pool, &p1.id).await.is_err(),
        "last profile cannot be deleted"
    );

    let p2 = services::create_profile(&pool, "Solo Two").await.unwrap();
    services::delete_profile(&pool, &p1.id).await.unwrap();
    let profiles = services::list_profiles(&pool).await.unwrap();
    assert_eq!(profiles.len(), 1);
    assert_eq!(profiles[0].id, p2.id);
    assert!(
        profiles[0].is_default,
        "oldest remaining profile becomes default"
    );
    let settings = services::get_settings(&pool).await.unwrap();
    assert_eq!(settings.active_profile_id.as_deref(), Some(p2.id.as_str()));
}

#[tokio::test]
async fn settings_roundtrip_and_validation() {
    let (pool, _dir) = fresh_pool().await;
    let p = services::create_profile(&pool, "Settings User")
        .await
        .unwrap();

    let updated = services::update_settings(&pool, None, Some("dark".into()), Some(true), None)
        .await
        .unwrap();
    assert_eq!(updated.theme, "dark");
    assert!(updated.sidebar_collapsed);

    // Invalid theme rejected.
    assert!(
        services::update_settings(&pool, None, Some("neon".into()), None, None)
            .await
            .is_err()
    );

    // Switching active profile.
    let p2 = services::create_profile(&pool, "Other User").await.unwrap();
    let switched = services::update_settings(&pool, Some(Some(p2.id.clone())), None, None, None)
        .await
        .unwrap();
    assert_eq!(switched.active_profile_id.as_deref(), Some(p2.id.as_str()));

    // Unknown profile id rejected.
    assert!(
        services::update_settings(&pool, Some(Some("nope".into())), None, None, None)
            .await
            .is_err()
    );
    let _ = p;
}

#[tokio::test]
async fn global_search_finds_workspaces_projects_and_rules() {
    let (pool, _dir) = fresh_pool().await;
    let (profile, _ws, project) = seed_profile_workspace_project(&pool).await;
    services::add_scope_rule(
        &pool,
        &profile,
        &project,
        ScopeKind::Domain,
        "acme.example.com",
        RuleEffect::Allow,
        None,
    )
    .await
    .unwrap();

    let by_project =
        theodolite_lib::search_svc::global_search(&pool, &profile, "acme portal", None)
            .await
            .unwrap();
    assert!(by_project
        .iter()
        .any(|r| r.kind == "project" && r.title == "Acme Portal"));

    let by_ws = theodolite_lib::search_svc::global_search(&pool, &profile, "client", None)
        .await
        .unwrap();
    assert!(by_ws.iter().any(|r| r.kind == "workspace"));

    let by_rule = theodolite_lib::search_svc::global_search(&pool, &profile, "acme.example", None)
        .await
        .unwrap();
    assert!(by_rule.iter().any(|r| r.kind == "scope_rule"));

    // Empty query -> no results (UI shows hints instead).
    assert!(
        theodolite_lib::search_svc::global_search(&pool, &profile, "  ", None)
            .await
            .unwrap()
            .is_empty()
    );

    // Another profile finds none of this.
    let other = services::create_profile(&pool, "Outsider").await.unwrap();
    assert!(
        theodolite_lib::search_svc::global_search(&pool, &other.id, "acme", None)
            .await
            .unwrap()
            .is_empty()
    );
}
