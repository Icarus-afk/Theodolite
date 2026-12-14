import {useState, type FormEvent} from "react";
import { Code2, KeyRound, Loader2, Play, ShieldCheck, Trash2 } from "lucide-react";

import { useApp } from "@/context/AppContext";
import { useToast } from "@/context/ToastContext";
import { useAsync } from "@/lib/hooks";
import * as api from "@/lib/api/client";
import type { CredentialEntry } from "@/lib/api/types";
import { toApiError } from "@/lib/api/types";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { PageHeader } from "@/components/patterns/PageHeader";
import { ProjectPicker } from "@/components/patterns/ProjectPicker";
import { ConfirmDialog } from "@/components/patterns/ConfirmDialog";
import { EmptyState, InlineError, LoadingState } from "@/components/patterns/states";
import { Link } from "react-router-dom";

const TOOLS = [
  { id: "semgrep", label: "Semgrep — static analysis" },
  { id: "gitleaks", label: "Gitleaks — secret detection" },
  { id: "trivy_fs", label: "Trivy — filesystem/deps/secrets" },
  { id: "trivy_image", label: "Trivy — container image" },
] as const;

const CREDENTIAL_KINDS = [
  { id: "bearer_token", label: "Bearer token" },
  { id: "basic_auth", label: "Basic auth (user:password)" },
  { id: "cookie", label: "Cookie (name=value)" },
  { id: "api_key", label: "API key (X-Api-Key)" },
] as const;

export function CodeSecurityPage() {
  const app = useApp();
  const toast = useToast();
  const profileId = app.activeProfile?.id;
  const activeProjects = app.scopedActiveProjects;
  const effectiveProjectId = app.activeProject?.id ?? "";

  const [tool, setTool] = useState<string>("gitleaks");
  const [path, setPath] = useState("");
  const [config, setConfig] = useState("auto");
  const [scanners, setScanners] = useState("vuln,secret");
  const [confirmed, setConfirmed] = useState(false);
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState<Record<string, unknown> | null>(null);
  const [runError, setRunError] = useState<string | null>(null);

  const [credOpen, setCredOpen] = useState(false);
  const [pendingDeleteCred, setPendingDeleteCred] = useState<CredentialEntry | null>(null);

  const execReq = useAsync(
    async () => api.listToolExecutions(null, 20),
    [],
  );
  const credsReq = useAsync(
    async () => {
      if (!profileId || !effectiveProjectId) return null;
      return api.listCredentials(profileId, effectiveProjectId);
    },
    [profileId, effectiveProjectId],
  );
  const credentials = credsReq.data ?? [];

  const handleRun = async (e: FormEvent) => {
    e.preventDefault();
    if (!profileId || !effectiveProjectId) return;
    setRunning(true);
    setResult(null);
    setRunError(null);
    try {
      const out = await api.runCodeScan({
        profileId,
        projectId: effectiveProjectId,
        path: path.trim(),
        tool,
        config: tool === "semgrep" ? config : null,
        scanners: tool.startsWith("trivy") ? scanners : null,
        confirmed,
      });
      setResult(out);
      toast.success("Code scan complete", `${String(out.findings ?? 0)} finding(s). Review them under Vulnerabilities.`);
    } catch (err) {
      setRunError(toApiError(err).message);
    } finally {
      setRunning(false);
    }
  };

  const handleDeleteCred = async () => {
    if (!profileId || !pendingDeleteCred) return;
    try {
      await api.deleteCredential(profileId, pendingDeleteCred.id);
      toast.success("Credential deleted from keychain");
      setPendingDeleteCred(null);
      await credsReq.refetch();
    } catch (err) {
      toast.error("Could not delete credential", toApiError(err).message);
    }
  };

  return (
    <div className="page-shell">
      <PageHeader
        title="Code Security"
        description="Local-only repository scanning (Semgrep, Gitleaks, Trivy). Source code is never uploaded. The path must match an authorized repository scope rule — deny always wins."
        actions={
          <ProjectPicker projects={activeProjects} value={effectiveProjectId} onChange={(id) => app.setActiveProjectId(id)} />
        }
      />

      {!profileId ? (
        <EmptyState title="No profile selected" description="Create a profile first." />
      ) : activeProjects.length === 0 ? (
        <EmptyState
          icon={<Code2 className="h-8 w-8" aria-hidden />}
          title="No active projects"
          description="Add a repository scope rule to a project (Project → Scope → Repository), then scan here."
        />
      ) : (
        <div className="grid gap-4 lg:grid-cols-[1fr_360px]">
          <div className="space-y-4">
            <form onSubmit={(e) => void handleRun(e)} className="panel p-5" aria-label="Run code scan">
              <h2 className="text-base font-semibold">Run a local scan</h2>
              <div className="mt-4 space-y-4">
                <div className="grid gap-3 sm:grid-cols-2">
                  <div className="space-y-2">
                    <Label htmlFor="code-tool">Tool</Label>
                    <Select value={tool} onValueChange={setTool}>
                      <SelectTrigger id="code-tool" aria-label="Tool">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {TOOLS.map((t) => (
                          <SelectItem key={t.id} value={t.id}>{t.label}</SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                  <div className="space-y-2">
                    <Label htmlFor="code-path">
                      {tool === "trivy_image" ? "Image reference" : "Repository path"}
                    </Label>
                    <Input
                      id="code-path"
                      value={path}
                      onChange={(e) => setPath(e.target.value)}
                      placeholder={tool === "trivy_image" ? "myapp:latest" : "/home/you/projects/my-app"}
                      className="font-mono"
                      spellCheck={false}
                      autoComplete="off"
                    />
                  </div>
                </div>

                {tool === "semgrep" ? (
                  <div className="space-y-2">
                    <Label htmlFor="semgrep-config">Semgrep config</Label>
                    <Input
                      id="semgrep-config"
                      value={config}
                      onChange={(e) => setConfig(e.target.value)}
                      placeholder="auto"
                      className="font-mono"
                      spellCheck={false}
                    />
                    <p className="text-xs text-muted-foreground">
                      Registry name (e.g. p/javascript), local rules path, or <code className="font-mono">auto</code>.
                    </p>
                  </div>
                ) : null}

                {tool.startsWith("trivy") ? (
                  <div className="space-y-2">
                    <Label htmlFor="trivy-scanners">Trivy scanners</Label>
                    <Select value={scanners} onValueChange={setScanners}>
                      <SelectTrigger id="trivy-scanners" aria-label="Trivy scanners">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="vuln">vuln — dependencies only</SelectItem>
                        <SelectItem value="vuln,secret">vuln + secret</SelectItem>
                        <SelectItem value="secret">secret only</SelectItem>
                        <SelectItem value="vuln,secret,config">vuln + secret + config</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                ) : null}

                <label className="flex items-start gap-2.5 rounded-md border px-3 py-2.5 text-sm">
                  <Checkbox
                    checked={confirmed}
                    onCheckedChange={(v) => setConfirmed(v === true)}
                    aria-label="I confirm this repository is authorized for local scanning"
                    className="mt-0.5"
                  />
                  <span>
                    I confirm this path is authorized for local scanning and matches the project's repository
                    scope. Detected secrets are redacted in findings, evidence, and reports.
                  </span>
                </label>

                {runError ? (
                  <p className="rounded-md border border-destructive/40 bg-destructive/5 px-3 py-2 text-sm text-destructive" role="alert">
                    {runError}
                  </p>
                ) : null}
                {result ? (
                  <div className="rounded-md border px-3 py-2.5 text-sm" role="status">
                    <p>
                      <strong>{String(result.tool ?? tool)}</strong> complete —{" "}
                      {String(result.findings ?? 0)} finding(s), {String(result.observations ?? 0)} observation(s).
                      Correlation <span className="font-mono text-xs">{String(result.correlation_id ?? "")}</span>
                    </p>
                    <Link to="/vulnerabilities" className="text-primary hover:underline">
                      Review findings →
                    </Link>
                  </div>
                ) : null}
              </div>
              <div className="mt-5 flex justify-end">
                <Button type="submit" disabled={running || !confirmed || !path.trim()}>
                  {running ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> : <Play className="h-4 w-4" aria-hidden />}
                  {running ? "Scanning…" : "Run scan"}
                </Button>
              </div>
            </form>

            <section className="panel px-4 py-3" aria-label="Recent code scans">
              <div className="mb-2 flex items-center justify-between gap-2">
                <h2 className="text-sm font-semibold">Recent runs</h2>
                <Button type="button" variant="ghost" size="sm" className="h-7 px-2 text-xs" onClick={() => void execReq.refetch()}>
                  Refresh
                </Button>
              </div>
              {execReq.loading && !execReq.data ? (
                <LoadingState label="Loading runs…" />
              ) : (execReq.data ?? []).length === 0 ? (
                <p className="text-sm text-muted-foreground">No executions recorded yet. Completed scans appear here.</p>
              ) : (
                <ul className="divide-y divide-border/60">
                  {(execReq.data ?? []).slice(0, 8).map((ex) => (
                    <li key={ex.id} className="flex flex-wrap items-center gap-2 py-2 text-sm">
                      <Badge variant="outline" className="font-mono text-[11px]">{ex.adapterId}</Badge>
                      <span className="text-xs text-muted-foreground">
                        {ex.durationMs != null ? `${ex.durationMs} ms` : "—"} · {ex.startedAt.slice(0, 16).replace("T", " ")}
                      </span>
                      <span className="ml-auto">
                        {ex.exitCode == null ? (
                          <Badge variant="secondary">running?</Badge>
                        ) : ex.exitCode === 0 ? (
                          <Badge variant="success">ok</Badge>
                        ) : (
                          <Badge variant="destructive">exit {ex.exitCode}</Badge>
                        )}
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </section>

            <div className="rounded-md border border-dashed px-4 py-3 text-sm text-muted-foreground">
              <p className="flex items-start gap-2">
                <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400" aria-hidden />
                <span>
                  Missing tools degrade gracefully — check the{" "}
                  <Link to="/tools" className="text-primary hover:underline">Tool Manager</Link>{" "}
                  for install status. Semgrep runs with metrics off; Gitleaks output is
                  double-redacted; Trivy databases refresh from the vendor as configured.
                </span>
              </p>
            </div>
          </div>

          <aside className="space-y-4" aria-label="Test credentials">
            <section className="panel p-4">
              <div className="flex items-center justify-between gap-2">
                <h2 className="flex items-center gap-2 text-sm font-semibold">
                  <KeyRound className="h-4 w-4" aria-hidden /> Test credentials
                </h2>
                <Button size="sm" variant="outline" onClick={() => setCredOpen(true)} disabled={!effectiveProjectId}>
                  Add
                </Button>
              </div>
              <p className="mt-1 text-xs text-muted-foreground">
                For authenticated web checks. Stored only in your OS keychain — never in
                the database, logs, scans, or reports. Use only credentials issued for
                the authorized target.
              </p>
              {credsReq.loading && !credsReq.data ? (
                <LoadingState label="Loading credentials…" />
              ) : credsReq.error ? (
                <div className="mt-3">
                  <InlineError error={credsReq.error} onRetry={() => void credsReq.refetch()} />
                </div>
              ) : credentials.length === 0 ? (
                <p className="mt-3 text-sm text-muted-foreground">
                  No credentials for this project. Authenticated checks are opt-in.
                </p>
              ) : (
                <ul className="mt-3 divide-y">
                  {credentials.map((c) => (
                    <li key={c.id} className="flex items-center gap-2 py-2.5">
                      <div className="min-w-0 flex-1">
                        <p className="truncate text-sm font-medium">{c.label}</p>
                        <p className="text-xs text-muted-foreground">{c.kind} · keychain-stored</p>
                      </div>
                      <Badge variant="outline">••••</Badge>
                      <Button
                        variant="ghost"
                        size="sm"
                        className="text-destructive hover:text-destructive"
                        onClick={() => setPendingDeleteCred(c)}
                        aria-label={`Delete credential ${c.label}`}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </Button>
                    </li>
                  ))}
                </ul>
              )}
            </section>

            <section className="panel p-4">
              <h2 className="text-sm font-semibold">API security</h2>
              <p className="mt-1 text-sm text-muted-foreground">
                API endpoints discovered via crawling and web checks are inventoried as
                assets. Theodolite analyzes methods, CORS, and auth headers with GET-only
                requests — it never submits forms or mutates records. Pair an API key or
                bearer credential above for authenticated API checks.
              </p>
            </section>
          </aside>
        </div>
      )}

      <CreateCredentialDialog
        open={credOpen}
        onOpenChange={setCredOpen}
        profileId={profileId ?? ""}
        projectId={effectiveProjectId}
        onCreated={async () => {
          await credsReq.refetch();
        }}
      />
      <ConfirmDialog
        open={pendingDeleteCred !== null}
        onOpenChange={(o) => {
          if (!o) setPendingDeleteCred(null);
        }}
        title={`Delete credential "${pendingDeleteCred?.label ?? ""}"?`}
        description="This removes the secret from your OS keychain and its metadata from Theodolite. Authenticated checks using it will stop working."
        confirmLabel="Delete credential"
        onConfirm={handleDeleteCred}
      />
    </div>
  );
}

function CreateCredentialDialog({
  open,
  onOpenChange,
  profileId,
  projectId,
  onCreated,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  profileId: string;
  projectId: string;
  onCreated: () => Promise<void>;
}) {
  const toast = useToast();
  const [label, setLabel] = useState("");
  const [kind, setKind] = useState<string>("bearer_token");
  const [secret, setSecret] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.createCredential({ profileId, projectId, label, kind, secret });
      toast.success("Credential stored in OS keychain");
      setLabel("");
      setSecret("");
      onOpenChange(false);
      await onCreated();
    } catch (err) {
      setError(toApiError(err).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <form onSubmit={(e) => void handleSubmit(e)}>
          <DialogHeader>
            <DialogTitle>Add test credential</DialogTitle>
            <DialogDescription>
              Stored only in your OS keychain (service: app.theodolite.desktop). Only the
              label and kind are kept in Theodolite's database. Never logged or exported.
            </DialogDescription>
          </DialogHeader>
          <div className="mt-4 space-y-4">
            <div className="space-y-2">
              <Label htmlFor="cred-label">Label</Label>
              <Input
                id="cred-label"
                value={label}
                onChange={(e) => setLabel(e.target.value)}
                placeholder="e.g. Staging test user"
                autoFocus
                maxLength={120}
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="cred-kind">Kind</Label>
              <Select value={kind} onValueChange={setKind}>
                <SelectTrigger id="cred-kind" aria-label="Credential kind">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {CREDENTIAL_KINDS.map((k) => (
                    <SelectItem key={k.id} value={k.id}>{k.label}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-2">
              <Label htmlFor="cred-secret">Secret value</Label>
              <Input
                id="cred-secret"
                type="password"
                value={secret}
                onChange={(e) => setSecret(e.target.value)}
                placeholder={
                  kind === "basic_auth"
                    ? "username:password"
                    : kind === "cookie"
                      ? "sessionid=…"
                      : "Paste the token/key"
                }
                autoComplete="off"
                spellCheck={false}
              />
              <p className="text-xs text-muted-foreground">
                Use a dedicated test account issued for this engagement — never a personal credential.
              </p>
            </div>
            {error ? (
              <p className="text-sm text-destructive" role="alert">{error}</p>
            ) : null}
          </div>
          <DialogFooter className="mt-6">
            <Button type="button" variant="outline" onClick={() => onOpenChange(false)} disabled={busy}>
              Cancel
            </Button>
            <Button type="submit" disabled={busy || !label.trim() || !secret.trim()}>
              {busy ? "Storing…" : "Store in keychain"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
