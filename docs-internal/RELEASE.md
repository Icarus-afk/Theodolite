# Theodolite Release Guide

## Versioning
Semantic versioning (`vMAJOR.MINOR.PATCH`). Tag `vX.Y.Z` on `main` triggers
`.github/workflows/release.yml`, which builds Linux (`.deb`, `.rpm`,
AppImage), macOS (`.dmg`/`.app`), and Windows (`.msi`/`.exe`) installers via
`tauri-action` and attaches them to a GitHub Release.

## Pre-release checklist
1. All gates green: `pnpm typecheck && pnpm lint && pnpm test`,
   `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test`.
2. `pnpm audit --audit-level=high` and `cargo audit` clean (or waived with notes).
3. Bump versions in lockstep: `package.json`, `src-tauri/Cargo.toml`,
   `src-tauri/tauri.conf.json`.
4. Smoke-test the release binary headlessly (DB opens, migrations apply).
5. Tag and watch the release workflow matrix.

## Installers & updates
- **Linux:** `.deb` / `.rpm` / AppImage from the release assets.
- **macOS:** `.dmg` (drag to Applications).
- **Windows:** `.msi` or NSIS `.exe` setup.
- **Updates:** manual-versioned for now (local-first stance, no telemetry):
  download the new installer and install over the old one. The SQLite
  database in the OS app-data directory is preserved and migrated forward
  by versioned SQLx migrations (`src-tauri/migrations/`). No auto-updater
  polls by default; if one is ever added it must be opt-in and documented
  here first, with signed update artifacts.
- **Before major upgrades:** Settings → Data & diagnostics → Create backup.
  Restores are validated (integrity + required tables) and safety-backed
  before applying at next launch.

## Rollback
Reinstall the previous release's installer. If a migration was applied,
restore from a pre-upgrade backup (Settings → Data & diagnostics → Stage
restore, then restart Theodolite).

## Signing
CI builds are unsigned by default. Production distribution should add:
- macOS: Developer ID signing + notarization (`tauri.conf.json` bundle.macOS).
- Windows: Authenticode signing via your certificate provider.
Document certificate handling in the release runbook; never commit secrets.
