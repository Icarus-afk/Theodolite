# Theodolite

**A local-first desktop security workstation** for discovering, assessing, and
monitoring the security posture of web applications and their attack surface —
for assets you own or are explicitly authorized to assess.

Theodolite is built with **Tauri 2 + React + TypeScript + Rust + SQLite**. The
Rust core owns persistence, scope enforcement, and scan orchestration;
external security tools plug in behind adapters and never define the
application’s data model. No account, no cloud backend, no telemetry by
default. Everything works offline for viewing, managing, and analysing
previously collected data.

> **Status: Phases 1–7 implemented.** Foundation (profiles, workspaces,
> projects, scope revisions), discovery with real adapters (subfinder, amass,
> httpx, nmap, katana) and built-in DNS/HTTP/TLS engines plus Wappalyzer-style fingerprinting, online CVE correlation (OSV/NVD), 16 tool adapters with verified installs, web assessment
> (headers/cookies/CORS/CSP/TLS + Nuclei + ZAP API), vulnerability management
> with audited triage and retests, monitoring with change detection, immutable
> Markdown/HTML reports, backup/restore, API/authenticated testing (OS-keychain
> credentials), code security (Semgrep/Gitleaks/Trivy), and release hardening
> (CI + cross-platform release workflows, threat model, security review).
> See `docs-internal/PRD-V1.0.md`, `THREAT-MODEL.md`, and `SECURITY-REVIEW.md`.

---

## Quick start

### Prerequisites

- **Node.js 20+** and **pnpm** (`npm i -g pnpm`) — or npm/yarn; pnpm is the
  lockfile of record (`pnpm-lock.yaml`).
- **Rust** (stable, via [rustup](https://rustup.rs)).
- **Linux only (for now):** Tauri’s system libraries:
  ```bash
  # Debian/Ubuntu
  sudo apt install libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev \
    librsvg2-dev build-essential curl wget file
  ```
  Full platform prerequisites: <https://v2.tauri.app/start/prerequisites/>.

> ⚠️ **This repo’s dev environment exports `NODE_ENV=production`.** Both npm and
> pnpm skip `devDependencies` (vite, typescript, vitest…) in production mode,
> which silently breaks the frontend toolchain. If `vite`/`tsc` are missing after
> install, run commands with `NODE_ENV=development`, e.g.:
> ```bash
> NODE_ENV=development pnpm install
> NODE_ENV=development pnpm dev
> ```
> (On a normal machine `NODE_ENV` is unset and plain commands work.)

### Run in development

```bash
pnpm install            # or: NODE_ENV=development pnpm install (see note above)
pnpm tauri dev          # compiles Rust + launches the desktop shell with HMR
```

The first launch shows an onboarding screen: create a local profile, then a
workspace, then a project, then define its authorized **scope**.

### Build / package

```bash
pnpm tauri build        # release binary + installers in src-tauri/target/release/bundle/
```

On Linux this produces `.deb`, `.rpm`, `.AppImage`, and a pacman tarball. Tagging `vX.Y.Z` triggers the cross-platform release workflow (`.github/workflows/release.yml`) — see `docs-internal/RELEASE.md`.

### Test & quality gates

```bash
# Frontend
pnpm typecheck          # tsc -b --noEmit
pnpm lint               # eslint (errors fail; see eslint.config.js)
pnpm test               # vitest (theme, API error mapping, verdict badge, utils)

# Rust core
cargo test --manifest-path src-tauri/Cargo.toml
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets
cargo fmt --manifest-path src-tauri/Cargo.toml -- --check
```

Current coverage: 42 Rust unit tests, 11 Phase-1 integration tests, 13 Phase-2–6 integration tests (scope zero-request proofs, redirect refusal, dedup/retest, monitoring diffs, report immutability, backup/restore, crash recovery, fingerprint persistence + real overview counts), 20 Vitest tests. CI (`.github/workflows/ci.yml`) runs all gates plus `cargo audit`/`pnpm audit`.

---

## What’s implemented (Phases 1–7)

| Area | Behaviour |
|---|---|
| **Local profiles** | Create/switch/delete/set-default. Profiles strictly scope visibility: you never see another profile’s projects, and IDs return “not found” rather than leaking existence. First profile becomes default + active. Last profile cannot be deleted. |
| **Workspaces** | Full CRUD within a profile (create, rename, describe, delete with cascade). |
| **Projects** | Create/edit/archive/restore/delete, tags, per-workspace slug uniqueness. |
| **Scope rules** | CRUD for domain / hostname / IP / CIDR / URL / repository rules with allow/deny effects. Values are normalized in Rust (IDNA/Punycode, lowercase, trailing-dot/userinfo/port stripping). Unbounded wildcards (`*`, `*.com`) and overly broad CIDRs (`0.0.0.0/0`, `10.0.0.0/7`) are **rejected** with explanations. Broad-but-allowed rules (wildcard domains, `/8`s) produce warnings. |
| **Scope revisions** | Every rule add/remove snapshots the full normalized rule set with a SHA-256 hash — the artefact future scans pin and reports cite. |
| **Effective scope + preview** | Human-readable effective-scope view plus a live evaluator: paste any target (host, URL, IP, CIDR) and see Allow / Deny / Not-in-scope / Invalid from the exact Rust logic that will gate real scans. **Deny always wins; empty or ambiguous input fails closed.** |
| **Overview** | Real counts (workspaces, projects, assets, scans, findings) scoped to the active profile with an optional project filter; recent scans and an audit-derived activity feed. Empty states explain *why* figures are zero — nothing is fabricated. |
| **Global search** | Ctrl/Cmd+K palette over workspaces, projects, and scope values in the active profile. |
| **Settings** | Light/dark/system theme (persisted; applied pre-paint to avoid flashing), sidebar collapse, profile management, telemetry opt-in (off; Theodolite transmits no analytics), version + database path. |
| **Persistence** | SQLite (SQLx) in the OS app-data dir (`~/.local/share/app.theodolite.desktop/theodolite.db` on Linux), WAL mode, foreign keys on, versioned migrations. Tables for scans/findings/monitoring/reports/tools already exist for later phases. |
| **Discovery & scans (Phase 2)** | Built-in DNS/HTTP/TLS engines + subfinder/amass/httpx/nmap/katana adapters; depth-first stage orchestration with pinned scope snapshots, live progress events, cancellation, crash recovery. Assets deduped by canonical value with preserved observations. |
| **Web assessment (Phase 3)** | Header/cookie/CORS/CSP/TLS checks with evidence; Nuclei (allow-listed templates) + ZAP (loopback API) adapters; redirects re-evaluated per hop. |
| **Vulnerabilities (Phase 4)** | Fingerprint correlation across sources, audited status lifecycle, notes, remediation, retest fixed/reopened semantics. |
| **Monitoring & reports (Phase 5)** | Daily/weekly/cron rules (run while app is open), asset change detection, notifications, immutable Markdown/HTML reports, `VACUUM INTO` backups + validated staged restores. |
| **Advanced security (Phase 6)** | API inventory + safe checks, keychain credentials with redaction, Semgrep/Gitleaks/Trivy local code scans, no-upload by default. |
| **Fingerprinting + CVE intel** | Built-in technology detection (servers, PHP, WordPress, jQuery, Next.js, … with versions/evidence) feeding OSV.dev + NVD CPE lookups that create unverified, asset-linked CVE findings. |
| **Hardening (Phase 7)** | CI + release workflows, threat model + security review, dependency audits clean (1 chrono unmaintained-warning), accessibility pass, crash-recovery/backup tests. |

## Scope semantics (the safety model)

Implemented in `src-tauri/src/scope.rs` and enforced **in the Rust core**,
before any network operation (PRD §4.2/§8):

- **Deny > Allow.** A deny match overrides any allow match, and the UI shows
  both contributing rules.
- **Fail closed.** Unknown kinds, unparseable targets, empty rule sets, and
  path-constrained URL rules probed with a bare host all resolve to
  “not permitted”.
- **Domain** rules cover the apex and every subdomain; **hostname** rules are
  exact-only; **`*.example.com`** matches subdomains at any depth but never
  the apex.
- **CIDR** rules mask host bits (`10.0.0.5/24` → `10.0.0.0/24`) and reject
  ranges broader than `/8` (IPv4) or `/32` (IPv6).
- **URL** rules match by host, and a path prefix constrains matches to that
  subtree (`/api` does not match `/apiary`).
- Normalization defeats case, trailing-dot, userinfo, port, and IDN tricks:
  `EXAMPLE.COM.`, `user@api.example.com`, and `münchen.de` (→ Punycode) all
  evaluate canonically; `example.com@evil.com` correctly reads as `evil.com`.

## Architecture

```
Theodolite (Tauri 2)
├── src/                        React + TypeScript (Vite, Tailwind, shadcn-style UI)
│   ├── lib/api/                Typed command wrappers + wire types (mirror of Rust models)
│   ├── context/                App state (profile/workspace/project/theme), toasts
│   ├── components/             ui/ primitives · patterns/ · dialogs/ · layout/
│   └── pages/                  Overview, Workspaces, Projects (+Scope), Assets, Discovery, Web Security, Vulnerabilities, Monitoring, Code Security, Reports, Tools, Settings
└── src-tauri/
    ├── migrations/0001_initial.sql   0001 initial schema + 0002 phases 2–7 additions
    └── src/
        ├── scope.rs            Normalization + fail-closed evaluation (unit tested)
        ├── services.rs         Business logic: profiles/workspaces/projects/scope/settings/search
        ├── commands.rs         Thin Tauri command surface -> structured ApiError
        ├── db.rs               SQLite pool, pragmas, migrations, app-data path
        ├── models.rs           Wire DTOs (camelCase)
        └── error.rs            Typed errors -> { code, message, details? }
```

Rules of the house (PRD §10.3): React owns presentation; Rust owns
persistence, scope enforcement, process execution, and anything sensitive.
The webview exposes **no shell/fs access** — IPC is limited to the declared
commands in `capabilities/default.json`, with a restrictive CSP.

## Known limitations (residual, documented)

- **External tools are optional.** Discovery/web/code stages degrade gracefully when a binary is missing (built-in DNS/HTTP/TLS engines still run). Install via the Tool Manager (checksum-verified) or your OS package manager.
- **Profiles are a visibility boundary, not security isolation.** Anyone who
  can unlock this computer can open any profile. The UI says this wherever
  profiles are managed.
- **The database is not encrypted** (PRD §10.5 forbids claiming otherwise).
  Secrets are kept out of it by design; OS credential storage arrives with
  authenticated testing in later phases.
- **Bundle size:** the frontend chunk is ~914 kB minified (248 kB gzip) —
  code-splitting per route is a Phase 2 optimisation.
- **E2E tests** (WebDriver/Playwright for Tauri) are not set up yet; unit and
  integration coverage is in place. Cross-platform packaging beyond Linux is
  Phase 7.

## Roadmap

All PRD §16 phases are delivered: **1 Foundation ✓ → 2 Discovery ✓ → 3 Web
Assessment ✓ → 4 Vulnerability Management ✓ → 5 Monitoring & Reports ✓ →
6 Advanced Security ✓ → 7 Release Hardening ✓**. Future work is polish:
PDF reports, route code-splitting, E2E (WebDriver) tests, signed installers.

## Product definition

`docs-internal/PRD-V1.0.md` is the source of truth — architecture decisions
that change product behaviour should update it or link an ADR there.
