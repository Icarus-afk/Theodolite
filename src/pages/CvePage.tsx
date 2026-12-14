import { useMemo, useState } from "react";
import { ExternalLink, KeyRound, Loader2, Radar, ShieldAlert } from "lucide-react";

import { useApp } from "@/context/AppContext";
import { useToast } from "@/context/ToastContext";
import { useAsync, useScanLiveRefresh } from "@/lib/hooks";
import * as api from "@/lib/api/client";
import type { CveLookupResult, Finding } from "@/lib/api/types";
import type { NvdKeyStatus } from "@/lib/api/client";
import { toApiError } from "@/lib/api/types";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { PageHeader } from "@/components/patterns/PageHeader";
import { ProjectPicker } from "@/components/patterns/ProjectPicker";
import { EmptyState, ErrorState, LoadingState } from "@/components/patterns/states";
import { SeverityBadge } from "@/components/patterns/SeverityBadge";
import { FindingsBySeverityBars } from "@/components/patterns/charts";
import { FindingPreviewModal } from "@/components/patterns/FindingPreviewModal";
import { relativeTime } from "@/lib/utils";

/**
 * CVE Intelligence: detected technologies across the project matched online
 * against OSV.dev + NVD. Matches land as unverified findings (see
 * Vulnerabilities for triage). This is the single home for CVE lookup —
 * Overview/Web Security previously duplicated panels for the same action.
 */
export function CvePage() {
  const app = useApp();
  const toast = useToast();
  const profileId = app.activeProfile?.id;
  const activeProjects = useMemo(
    () => app.projects.filter((p) => p.status === "active"),
    [app.projects],
  );
  const [projectId, setProjectId] = useState("");
  const effectiveProjectId = projectId || activeProjects[0]?.id || "";

  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<CveLookupResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [nvdKey, setNvdKey] = useState("");
  const [previewId, setPreviewId] = useState<string | null>(null);
  const [keyBusy, setKeyBusy] = useState(false);

  const techReq = useAsync(
    async () => {
      if (!profileId || !effectiveProjectId) return null;
      return api.listTechnologies(profileId, effectiveProjectId);
    },
    [profileId, effectiveProjectId],
  );
  const checkedReq = useAsync(
    async () => {
      if (!profileId || !effectiveProjectId) return null;
      return api.cveLastChecked(profileId, effectiveProjectId);
    },
    [profileId, effectiveProjectId],
  );
  const findingsReq = useAsync(
    async () => {
      if (!profileId || !effectiveProjectId) return null;
      return api.listFindings(profileId, { projectId: effectiveProjectId, limit: 200 });
    },
    [profileId, effectiveProjectId, result?.checkedAt],
  );

  const technologies = result?.technologies ?? techReq.data ?? [];
  useScanLiveRefresh(async () => {
    await Promise.all([techReq.refetch(), findingsReq.refetch()]);
  }, false);

  const cveFindings: Finding[] = useMemo(
    () =>
      (findingsReq.data?.[0] ?? []).filter(
        (f) => f.category === "cve_intelligence",
      ),
    [findingsReq.data],
  );
  const sevData = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const f of cveFindings) counts[f.severity] = (counts[f.severity] ?? 0) + 1;
    return (["critical", "high", "medium", "low", "informational"] as const).map(
      (sev) => ({
        name: sev === "informational" ? "Info" : sev,
        key: sev,
        value: counts[sev] ?? 0,
      }),
    );
  }, [cveFindings]);

  const handleLookup = async () => {
    if (!profileId || !effectiveProjectId) return;
    setBusy(true);
    setError(null);
    try {
      const out = await api.lookupCves(profileId, effectiveProjectId);
      setResult(out);
      void checkedReq.refetch();
      toast.success(
        "CVE lookup complete",
        `${out.findingsCreated} new, ${out.findingsRefreshed} refreshed finding(s).`,
      );
    } catch (e) {
      setError(toApiError(e).message);
    } finally {
      setBusy(false);
    }
  };

  const keyStatusReq = useAsync(
    async () => {
      if (!profileId) return null;
      return api.getNvdKeyStatus(profileId);
    },
    [profileId, result?.checkedAt],
  );
  const keyStatus: NvdKeyStatus | null = keyStatusReq.data;

  const handleSaveKey = async () => {
    if (!profileId) return;
    setKeyBusy(true);
    try {
      await api.setNvdApiKey(profileId, nvdKey.trim());
      await keyStatusReq.refetch();
      toast.success(
        nvdKey.trim() ? "NVD API key saved" : "NVD API key cleared",
        "Stored locally; used only for NVD rate limits. Never logged.",
      );
      setNvdKey("");
    } catch (e) {
      toast.error("Could not save key", toApiError(e).message);
    } finally {
      setKeyBusy(false);
    }
  };

  return (
    <div className="page-shell">
      <PageHeader
        title="CVE Intelligence"
        description="Matches your detected technologies (with versions) against OSV.dev and the NVD CPE database. Matches become unverified findings linked to assets — triage them under Vulnerabilities."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <ProjectPicker
              projects={activeProjects}
              value={effectiveProjectId}
              onChange={(id) => {
                setProjectId(id);
                setResult(null);
                setError(null);
              }}
            />
            <Button size="sm" onClick={() => void handleLookup()} disabled={busy || !effectiveProjectId}>
              {busy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> : <Radar className="h-4 w-4" aria-hidden />}
              {busy ? "Checking OSV/NVD…" : "Check for CVEs online"}
            </Button>
          </div>
        }
      />

      {!profileId ? (
        <EmptyState title="No profile selected" description="Create a profile first." />
      ) : activeProjects.length === 0 ? (
        <EmptyState
          icon={<ShieldAlert className="h-8 w-8" aria-hidden />}
          title="No active projects"
          description="CVE matching needs a project with discovered web assets and detected technologies."
        />
      ) : (
        <div className="space-y-5">
          {error ? (
            <p className="rounded-md border border-destructive/40 bg-destructive/5 px-3 py-2 text-sm text-destructive" role="alert">
              {error}
            </p>
          ) : null}

          <div className="flex flex-wrap items-center gap-2 text-xs" role="status">
            <Badge variant={result?.osvAvailable ? "success" : "outline"}>
              OSV {result ? (result.osvAvailable ? "reachable" : "unavailable") : "not checked yet"}
            </Badge>
            <Badge variant={result?.nvdAvailable ? "success" : "outline"}>
              NVD {result ? (result.nvdAvailable ? "reachable" : "not queried") : "not checked yet"}
            </Badge>
            <Badge variant="outline">
              {technologies.length} technolog{technologies.length === 1 ? "y" : "ies"} detected
            </Badge>
            {checkedReq.data ? (
              <span className="text-muted-foreground">last checked {relativeTime(checkedReq.data)}</span>
            ) : null}
            {result ? (
              <>
                <Badge variant="outline">
                  {result.findingsCreated} new · {result.findingsRefreshed} refreshed
                </Badge>
                <span className="text-muted-foreground">checked {relativeTime(result.checkedAt)}</span>
              </>
            ) : null}
          </div>

          {result?.notes.map((note, i) => (
            <p key={i} className="text-xs text-muted-foreground" role="note">
              {note}
            </p>
          ))}

          <div className="grid gap-5 lg:grid-cols-[1fr_380px]">
            <div className="min-w-0 space-y-5">
              <section aria-label="Detected technologies">
                <h2 className="mb-2 text-base font-semibold">
                  Detected technologies ({technologies.length})
                </h2>
                {techReq.loading && !techReq.data && !result ? (
                  <LoadingState label="Loading technologies…" />
                ) : techReq.error ? (
                  <ErrorState error={techReq.error} onRetry={() => void techReq.refetch()} />
                ) : technologies.length === 0 ? (
                  <EmptyState
                    icon={<Radar className="h-8 w-8" aria-hidden />}
                    title="No technologies detected yet"
                    description="Run Discovery or Web checks first — fingerprinting (server, PHP, WordPress, jQuery, Next.js, …) populates this list, then check for CVEs."
                  />
                ) : (
                  <div className="rounded border bg-card">
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>Technology</TableHead>
                          <TableHead>Category</TableHead>
                          <TableHead>Version</TableHead>
                          <TableHead>Ecosystem / CPE</TableHead>
                          <TableHead>Confidence</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {technologies.map((t) => (
                          <TableRow key={t.slug}>
                            <TableCell>
                              <span className="font-medium">{t.name}</span>
                              <span className="block text-[11px] text-muted-foreground">{t.evidence[0] ?? ""}</span>
                            </TableCell>
                            <TableCell>
                              <Badge variant="outline" className="text-[10px]">{t.category}</Badge>
                            </TableCell>
                            <TableCell className="font-mono text-xs">{t.version ?? "—"}</TableCell>
                            <TableCell className="font-mono text-[11px] text-muted-foreground">
                              {t.ecosystem ? `${t.ecosystem}${t.package ? ` · ${t.package}` : ""}` : t.cpe ?? "—"}
                            </TableCell>
                            <TableCell>
                              <Badge variant="secondary">{t.confidence}%</Badge>
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </div>
                )}
              </section>

              <section aria-label="CVE findings">
                <h2 className="mb-2 text-base font-semibold">
                  CVE findings for this project ({cveFindings.length})
                </h2>
                {findingsReq.loading && !findingsReq.data ? (
                  <LoadingState label="Loading CVE findings…" />
                ) : cveFindings.length === 0 ? (
                  <p className="rounded-md border border-dashed px-4 py-6 text-center text-sm text-muted-foreground">
                    No CVE findings yet. Click “Check for CVEs online” — matches appear
                    here as unverified findings with fixed-version guidance.
                  </p>
                ) : (
                  <div className="rounded border bg-card">
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>Advisory</TableHead>
                          <TableHead>Severity</TableHead>
                          <TableHead>Status</TableHead>
                          <TableHead>Detected</TableHead>
                          <TableHead className="text-right">Refs</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {cveFindings.map((f) => (
                          <TableRow key={f.id} className="cursor-pointer" onClick={() => setPreviewId(f.id)}>
                            <TableCell>
                              <button
                                type="button"
                                className="text-left font-medium text-primary hover:underline"
                                onClick={(e) => { e.stopPropagation(); setPreviewId(f.id); }}
                              >
                                {f.title}
                              </button>
                              {f.location ? (
                                <span className="block font-mono text-[11px] text-muted-foreground">{f.location}</span>
                              ) : null}
                              {f.remediation ? (
                                <span className="block text-xs text-emerald-600 dark:text-emerald-400">{f.remediation}</span>
                              ) : null}
                            </TableCell>
                            <TableCell>
                              <SeverityBadge severity={f.severity} />
                            </TableCell>
                            <TableCell>
                              <Badge variant="outline">{f.status.replace(/_/g, " ")}</Badge>
                            </TableCell>
                            <TableCell className="text-muted-foreground">{relativeTime(f.lastDetectedAt)}</TableCell>
                            <TableCell>
                              <div className="flex justify-end gap-1">
                                {f.externalRefs.slice(0, 2).map((ref) => (
                                  <a
                                    key={ref}
                                    href={ref}
                                    target="_blank"
                                    rel="noreferrer"
                                    className="inline-flex items-center gap-1 text-xs text-primary hover:underline"
                                    aria-label={`Open advisory ${ref}`}
                                  >
                                    <ExternalLink className="h-3 w-3" aria-hidden /> CVE
                                  </a>
                                ))}
                              </div>
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </div>
                )}
              </section>
            </div>

            <aside className="space-y-5">
              <section className="rounded border bg-card px-4 py-3" aria-label="CVE severity distribution">
                <h2 className="mb-2 text-sm font-semibold">CVE findings by severity</h2>
                <FindingsBySeverityBars data={sevData} />
              </section>

              <section className="rounded border bg-card px-4 py-3" aria-label="NVD API key">
                <h2 className="mb-1 flex items-center gap-2 text-sm font-semibold">
                  <KeyRound className="h-4 w-4" aria-hidden /> NVD API key (optional)
                </h2>
                <p className="text-xs leading-relaxed text-muted-foreground">
                  Without a key NVD allows ~5 requests/30s (we pace automatically).
                  A free key from NVD raises limits. Stored locally only — never logged
                  or included in reports. Detection also honors the{" "}
                  <code className="font-mono">NVD_API_KEY</code> environment variable.
                </p>
                {keyStatus?.saved ? (
                  <p className="mt-2 flex flex-wrap items-center gap-2 text-xs" role="status">
                    <Badge variant="success">Key saved</Badge>
                    <span className="font-mono text-muted-foreground">{keyStatus.masked}</span>
                    <span className="text-muted-foreground">via {keyStatus.source}</span>
                    <span className="text-muted-foreground">— lookup uses it automatically</span>
                  </p>
                ) : keyStatusReq.loading ? (
                  <p className="mt-2 flex items-center gap-1.5 text-xs text-muted-foreground">
                    <Loader2 className="h-3 w-3 animate-spin" aria-hidden /> Checking saved key…
                  </p>
                ) : (
                  <p className="mt-2 text-xs text-muted-foreground" role="status">
                    No key saved — lookups pace at the public rate limit. Save one above or set{" "}
                    <code className="font-mono">NVD_API_KEY</code> in the environment.
                  </p>
                )}
                <div className="mt-3 space-y-2">
                  <Label htmlFor="nvd-key">{keyStatus?.saved ? "Replace or clear key" : "NVD API key"}</Label>
                  <Input
                    id="nvd-key"
                    type="password"
                    value={nvdKey}
                    onChange={(e) => setNvdKey(e.target.value)}
                    placeholder="Paste key (empty clears)"
                    autoComplete="off"
                    spellCheck={false}
                  />
                  <Button size="sm" variant="secondary" onClick={() => void handleSaveKey()} disabled={keyBusy}>
                    {keyBusy ? <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden /> : null}
                    Save key
                  </Button>
                </div>
              </section>

              <section className="rounded border bg-card px-4 py-3 text-xs leading-relaxed text-muted-foreground" aria-label="How matching works">
                <h2 className="mb-1 text-sm font-semibold text-foreground">How matching works</h2>
                <p>
                  OSV.dev batch-queries ecosystem packages (npm/PyPI/Maven/Go/…) with the
                  detected version; NVD matches CPE 2.3 names for versioned products
                  (servers, PHP, CMS). Results are deduplicated by fingerprint across
                  scans and linked to the asset that carries the technology.
                </p>
              </section>
            </aside>
          </div>
        </div>
      )}
      <FindingPreviewModal
        findingId={previewId}
        open={previewId !== null}
        onOpenChange={(o) => { if (!o) setPreviewId(null); }}
        onChanged={() => void findingsReq.refetch()}
      />
    </div>
  );
}
