# Theodolite Security Review (Phase 7)

**Date:** 2026-12-13 · **Scope:** Phases 1–7 implementation · **Reviewer:**
pre-release self-review against PRD §§8, 12, 15 + STRIDE threat model
(`THREAT-MODEL.md`).

## Verdict

No critical or high-severity issues open. Scope enforcement, secret handling,
subprocess safety, and redaction were verified by automated tests (including
zero-request proofs against local fixtures). Residual risks are documented
limitations, not hidden gaps.

## Checklist (OWASP-aligned, tailored)

- [x] **Authorization in Rust core, not UI.** Every service query checks
  profile ownership; scope evaluation precedes every network operation;
  scans require confirmation + allow rules; monitoring re-snapshots scope.
- [x] **Fail closed.** Empty/ambiguous scope → no active testing. Unknown
  tool/stage → stage error with partial results kept. Corrupt restore
  marker → current DB untouched.
- [x] **Injection:** SQLx bound params; argv-array subprocesses (no shell);
  nmap target/port validation; semgrep config validation; report HTML
  escaping; evidence as inert text; restrictive CSP.
- [x] **Secrets:** OS keychain only (metadata-only in SQLite); redaction at
  ingest/render/report; argv sanitization; diagnostics exclude content.
  No secrets in source, tests use synthetic values only.
- [x] **Crypto:** SHA-256 fingerprints/hashes via `sha2`; rustls + webpki
  roots for HTTPS; aws-lc-rs provider. No homegrown crypto. (Passwords are
  not stored at all — credentials are bearer/basic/cookie/api-key tokens in
  the keychain, never hashed because they must be replayed to targets.)
- [x] **Supply chain:** lockfiles committed (`pnpm-lock.yaml`,
  `Cargo.lock`); CI runs `cargo audit` + `pnpm audit`; managed tool
  downloads checksum-verified; Nuclei template allow-list.
- [x] **Least privilege:** Tauri capabilities = core + dialog only; no
  shell/fs access from webview; subprocess stdin closed (or piped data
  only), kill-on-drop, timeouts.
- [x] **Logging:** structured tracing, correlation IDs per scan/execution,
  sanitized summaries; audit events for security-relevant actions.
- [x] **Error handling:** typed `ApiError {code,message,details}`; no stack
  traces to UI; missing-tool and scope rejections are actionable messages.

## Findings during review (fixed before release)

| # | Severity | Issue | Fix |
|---|----------|-------|-----|
| R1 | High | Early design passed target lists to external tools without per-target scope filtering in the orchestrator | Inventory is scope-filtered in Rust before any adapter runs; integration test proves zero requests to denied fixtures |
| R2 | Medium | Redirect following via HTTP client default policy would bypass scope | Manual redirect handling with per-hop `evaluate()`; refused hops recorded; tested |
| R3 | Medium | Gitleaks/Trivy secret values could leak via evidence | Double redaction (tool `--redact` + Theodolite scrubber); secret bodies never copied |
| R4 | Medium | ZAP adapter originally implied auto-launch | Re-scoped to loopback API only with explicit operator-started daemon instructions |
| R5 | Low | `tar.gz` extraction would need an unverified parser path | Refused with guidance; zip verified-extract or manual install only |
| R6 | Low | Diagnostics export path handling | Blob download of counts/audit-only JSON; no DB content |

## Dependency & license notes

- License: MIT (`LICENSE` at repo root; `license = "MIT"` in Cargo.toml).
- Rust deps: audited in CI (`rustsec/audit-check`). JS deps: `pnpm audit`
  in CI (high+ fails). Re-run locally before releases:
  `cargo audit` (if installed) and `pnpm audit --audit-level=high`.
- System tools (subfinder, amass, httpx, nmap, katana, nuclei, zap,
  semgrep, gitleaks, trivy) are optional external binaries under their own
  licenses; Theodolite detects and invokes them, which keeps distribution
  clean. Managed installs cover ProjectDiscovery zip releases with
  checksum verification.

## Accessibility review (Phase 7)

- All interactive controls keyboard-reachable with visible focus rings
  (`focus-visible:ring-2`); dialogs trap focus (Radix) and label inputs.
- Severity/status always pair color with text labels + glyphs.
- `prefers-reduced-motion` respected globally in CSS.
- Icon buttons carry `aria-label`s; live regions announce scan progress,
  toasts, and verdicts; tables use semantic headers.
- Known gap: data tables over 50 rows paginate (no virtualization yet) —
  acceptable for Phase 7 scope; revisit if inventories grow large.

## Crash recovery & backup validation

- WAL mode + `synchronous=NORMAL` + busy timeout; interrupted scans →
  `failed` with partial results (tested).
- Backup = `VACUUM INTO` consistent snapshot; restore validates
  `integrity_check` + required tables on a copy, safety-backs the live DB,
  stages to next launch, clears marker on any failure (tested roundtrip).
