# Theodolite Threat Model

**Scope:** Theodolite desktop application (Tauri 2 shell + React webview + Rust
core + SQLite + external scanner subprocesses), all phases through Phase 7.

**Method:** STRIDE per element, plus abuse cases specific to a security tool
that handles untrusted scan output and authorized-target credentials.

## Elements & trust boundaries

| # | Element | Trust | Boundary crossed |
|---|---------|-------|------------------|
| E1 | User (local profile) | Trusted operator; profiles are a *visibility* boundary, not OS isolation | → webview commands |
| E2 | React webview (untrusted-ish: renders scanner strings) | Must never execute content from scan targets/tools | ← Rust IPC (typed) |
| E3 | Rust core (orchestrator, services, scope engine) | Trusted; enforces authorization & scope | → network, subprocesses, DB, keychain |
| E4 | SQLite database (app-data dir) | Sensitive at rest (findings/evidence); NOT encrypted — documented limitation | disk |
| E5 | OS keychain (credentials) | Secrets live here only | keychain API |
| E6 | Scan targets (HTTP servers, DNS, certs) | **Untrusted input** | network responses → evidence/findings |
| E7 | External tools (subfinder, nmap, nuclei, …) | Semi-trusted binaries; output untrusted; binaries verified before managed execution | subprocess stdout/stderr |
| E8 | Managed tool downloads | Untrusted until checksum-verified | network → disk → exec |
| E9 | Reports/backups (exports) | Sensitive; user-handled files | disk (user-chosen path) |
| E10 | Monitoring scheduler | Reuses scan path; must re-authorize every run | clock → orchestrator |

## STRIDE analysis & mitigations (implemented)

### Spoofing
- **Profile impersonation is acknowledged, not prevented.** Local profiles
  separate data visibility per PRD §5.4; the UI states plainly they are *not*
  OS-grade isolation. Any process running as the OS user can open the DB.
  *Residual risk accepted & documented.* Mitigation: never store secrets in
  SQLite (E5), so DB access alone yields no credentials.
- **Tool binary spoofing (PATH hijack):** detection prefers managed dir, then
  PATH — a malicious binary earlier on PATH would be detected as the tool.
  Mitigation: managed installs are checksum-verified; Tool Manager shows the
  resolved path + source so the operator can audit it. *Residual:* system
  tools are inherently trusted once on PATH (same as any CLI user).

### Tampering
- **Scope tampering → unauthorized testing (highest impact).** Every active
  operation evaluates the pinned scope snapshot in Rust before network I/O;
  deny > allow; unknown/empty fails closed; redirects re-evaluated per hop;
  DNS answers never widen authorization; scans require explicit UI
  confirmation + ≥1 allow rule; monitoring re-snapshots current scope.
  Verified by integration tests asserting **zero requests** reach
  out-of-scope fixtures (including redirect targets).
- **Command injection via tool args:** argument arrays only, no shell;
  nmap targets/ports validated (flags refused); subprocess stdin/stdout
  piped with caps, timeouts, kill-on-cancel.
- **Download tampering:** pinned vendor URLs + SHA-256 verification before
  extraction/execution; mismatch aborts and is audited. tar.gz extraction is
  refused (no unverified extractor) — manual install instead.
- **Webview XSS via evidence:** evidence renders as inert text (`<pre>`),
  HTML reports escape all interpolated strings; CSP is restrictive
  (`default-src 'self'`). No `dangerouslySetInnerHTML` anywhere.
- **SQL injection:** SQLx bound parameters everywhere; the two dynamic-SQL
  sites (overview counts, VACUUM INTO path) use internal constant aliases /
  quote-escaped literals with user data always bound.

### Repudiation
- Audit log (`audit_events`) records profile creation/deletion, project &
  scope changes, scan lifecycle (initiator, correlation ID, scope revision),
  finding status transitions with notes, tool installs/executions,
  credential CRUD (metadata only), report generation, backups/restores.
  WAL SQLite survives crashes; interrupted scans are recovered as `failed`
  with partial results preserved (tested).

### Information disclosure
- **Secrets:** OS keychain only; metadata-only in DB; never in argv/logs/
  reports (argv sanitizer + literal-secret scrubbing + pattern redaction for
  bearer/basic/cookies/JWT/AWS/GitHub/Slack shapes; Gitleaks findings never
  copy the matched secret). Diagnostics bundle = counts + audit actions only.
- **DB at rest:** unencrypted SQLite — *documented limitation* (PRD §10.5
  forbids claiming otherwise). Backups/reports inherit this sensitivity;
  UI warns. Reports/bundles write only to user-chosen paths.
- **Telemetry:** off by default; Phase 1–7 transmits no analytics. The
  settings toggle reserves an opt-in that must be documented before any
  collection exists.
- **Network visibility:** all scanning is user-initiated or explicitly
  scheduled; tool downloads show URLs in the Tool Manager/audit log.

### Denial of service
- **Against targets (safety):** rate limits, concurrency caps, request
  budgets, per-request timeouts, bounded crawl (pages/depth), GET-only
  non-destructive checks, Nuclei allow-listed tags with intrusive/fuzz/dos/
  bruteforce/exploit excluded, nmap `-sT -sV` only (no vuln scripts).
- **Against Theodolite:** stdout/stderr byte caps, body caps (512 KiB),
  pagination on large tables, subprocess timeouts + kill, WAL recovery.
  A hostile target can slow a scan, not hang the UI (events are async).

### Elevation of privilege
- **Webview → OS:** capabilities file grants only `core:default` +
  dialog open/save. No shell/fs plugins exposed. IPC = typed Rust commands
  with server-side (Rust) validation & profile-ownership checks on every
  query (NotFound, not Forbidden, to avoid existence leaks across profiles).
- **Scanner → Theodolite:** tool output parsed as data (JSON/text), size-capped;
  findings normalized before persistence; HTML escaping in reports.
- **ZAP:** driven over loopback API only; Theodolite never auto-launches the
  daemon or trusts a non-local base without user configuration.

## Abuse cases considered
1. *Confirmed-finding laundering:* UI distinguishes scanner severity from
   Theodolite severity; status starts `new`; confirmation is a human action
   with audit note. ✓
2. *Scope widening mid-scan:* snapshot pinning + revision recording. ✓
3. *DNS rebinding to third-party IP:* hostname verdict governs; IPs are
   observations, port scans target scope-filtered inventory only. ✓
4. *Malicious repo path traversal in code scans:* scope gate on verbatim
   repository rules; tools run locally with no upload; secrets redacted. ✓
5. *Restore of malicious backup:* integrity + required-table validation on a
   copy before staging; pre-restore safety backup; marker cleared on failure
   (current DB untouched). ✓
6. *Credential exfiltration via reports:* redaction passes at ingest,
   evidence render, report render, and whole-document final pass. ✓

## Residual risks (accepted, documented)
- Unencrypted SQLite at rest (OS-user access = full findings access).
- PATH-resolved system tools are trusted binaries.
- Local profiles ≠ authentication; anyone at the unlocked desktop sees all data.
- TLS inspection uses a permissive verifier *for observation* (facts only);
  trust decisions are surfaced as findings data, never silently accepted for
  application traffic (app HTTP uses rustls with webpki roots).
- Scheduled scans need the app open (no daemon) — by design, stated in UI.
