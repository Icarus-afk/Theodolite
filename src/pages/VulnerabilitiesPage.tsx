import { useMemo, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { Bug, History, Play, Search } from "lucide-react";

import { useApp } from "@/context/AppContext";
import { useToast } from "@/context/ToastContext";
import { useAsync, useDebouncedValue, useScanLiveRefresh } from "@/lib/hooks";
import * as api from "@/lib/api/client";
import type { FindingDetail, FindingStatus } from "@/lib/api/types";
import { toApiError } from "@/lib/api/types";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { PageHeader } from "@/components/patterns/PageHeader";
import { EmptyState, ErrorState, LoadingState } from "@/components/patterns/states";
import { EvidenceViewer } from "@/components/patterns/EvidenceViewer";
import { FindingPreviewModal } from "@/components/patterns/FindingPreviewModal";
import {
  FINDING_STATUSES,
  FindingStatusBadge,
  SeverityBadge,
  findingStatusLabel,
} from "@/components/patterns/SeverityBadge";
import { StartScanDialog } from "@/components/dialogs/StartScanDialog";
import { formatDateTime, relativeTime } from "@/lib/utils";
import { FindingsBySeverityBars } from "@/components/patterns/charts";
import { cn } from "@/lib/utils";

const SEVERITIES = ["critical", "high", "medium", "low", "informational"] as const;

export function VulnerabilitiesPage() {
  const app = useApp();
  const profileId = app.activeProfile?.id;
  const [query, setQuery] = useState("");
  const debounced = useDebouncedValue(query, 250);
  const [severity, setSeverity] = useState<string>("__all__");
  const [status, setStatus] = useState<string>("__all__");
  const [projectFilter, setProjectFilter] = useState<string>("__all__");
  const [page, setPage] = useState(0);
  const [previewId, setPreviewId] = useState<string | null>(null);

  const { data, error, loading, refetch } = useAsync(
    async () => {
      if (!profileId) return null;
      return api.listFindings(profileId, {
        projectId: projectFilter === "__all__" ? null : projectFilter,
        severity: severity === "__all__" ? null : severity,
        status: status === "__all__" ? null : status,
        query: debounced,
        limit: 50,
        offset: page * 50,
      });
    },
    [profileId, severity, status, projectFilter, debounced, page],
  );

  useScanLiveRefresh(() => refetch(), false);

  const findings = useMemo(() => data?.[0] ?? [], [data]);
  const total = data?.[1] ?? 0;

  const countsBySeverity = useMemo(() => {
    const counts: Record<string, number> = {};
    // Only current page — label honestly.
    for (const f of findings) counts[f.severity] = (counts[f.severity] ?? 0) + 1;
    return counts;
  }, [findings]);

  return (
    <div className="page-shell">
      <PageHeader
        title="Vulnerabilities"
        description="One normalized model across every scanner. Findings start unverified — confirm, accept risk, or mark false positive with a full audit trail. Retests reopen fixed findings that recur."
        actions={
          <Link to="/web-security">
            <Button variant="outline" size="sm">
              <Bug className="h-4 w-4" /> Web checks
            </Button>
          </Link>
        }
      />

      <div className="mb-4 grid gap-4 lg:grid-cols-[1fr_320px]">
        <div className="rounded border bg-card px-4 py-3">
          <p className="mb-2 text-xs font-medium text-muted-foreground">
            Findings on this page by severity ({findings.length} shown)
          </p>
          <FindingsBySeverityBars
            data={SEVERITIES.map((sev) => ({
              name: sev === "informational" ? "Info" : sev,
              key: sev,
              value: countsBySeverity[sev] ?? 0,
            }))}
          />
        </div>
        <div className="flex flex-col justify-end gap-2">
          <div className="flex flex-wrap gap-2">
            {SEVERITIES.map((sev) => (
              <span key={sev} className="flex items-center gap-1.5 text-xs text-muted-foreground">
                <SeverityBadge severity={sev} />
                <span>{countsBySeverity[sev] ?? 0}</span>
              </span>
            ))}
          </div>
          <span className="text-sm text-muted-foreground">{total} finding(s) total</span>
        </div>
      </div>

      <div className="mb-4 flex flex-wrap items-center gap-2">
        <div className="relative min-w-52 flex-1 sm:max-w-xs">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" aria-hidden />
          <Input
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setPage(0);
            }}
            placeholder="Full-text: title, description, location…"
            aria-label="Search findings"
            className="pl-8"
          />
        </div>
        <Select value={severity} onValueChange={(v) => { setSeverity(v); setPage(0); }}>
          <SelectTrigger className="w-44" aria-label="Filter by severity">
            <SelectValue placeholder="All severities" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="__all__">All severities</SelectItem>
            {SEVERITIES.map((s) => (
              <SelectItem key={s} value={s} className="capitalize">{s}</SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Select value={status} onValueChange={(v) => { setStatus(v); setPage(0); }}>
          <SelectTrigger className="w-44" aria-label="Filter by status">
            <SelectValue placeholder="All statuses" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="__all__">All statuses</SelectItem>
            {FINDING_STATUSES.map((s) => (
              <SelectItem key={s} value={s}>{findingStatusLabel(s)}</SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Select value={projectFilter} onValueChange={(v) => { setProjectFilter(v); setPage(0); }}>
          <SelectTrigger className="w-52" aria-label="Filter by project">
            <SelectValue placeholder="All projects" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="__all__">All projects</SelectItem>
            {app.projects.map((p) => (
              <SelectItem key={p.id} value={p.id}>{p.name}</SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>

      {!profileId ? (
        <EmptyState title="No profile selected" description="Create a profile first." />
      ) : error ? (
        <ErrorState error={error} onRetry={() => void refetch()} />
      ) : loading && !data ? (
        <LoadingState label="Loading findings…" />
      ) : findings.length === 0 ? (
        <EmptyState
          icon={<Bug className="h-8 w-8" aria-hidden />}
          title="No findings recorded"
          description="Findings appear after you run web checks, template checks, or code scans. Each one links to its asset and evidence, and starts as unverified scanner output."
        />
      ) : (
        <>
          <div className="rounded-lg border bg-card">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Finding</TableHead>
                  <TableHead>Severity</TableHead>
                  <TableHead>Confidence</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead>Sources</TableHead>
                  <TableHead>Last detected</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {findings.map((f) => (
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
                        <span className="block max-w-md truncate font-mono text-xs text-muted-foreground">{f.location}</span>
                      ) : null}
                    </TableCell>
                    <TableCell>
                      <SeverityBadge severity={f.severity} />
                    </TableCell>
                    <TableCell>
                      <Badge variant="outline" className="capitalize">{f.confidence}</Badge>
                    </TableCell>
                    <TableCell>
                      <FindingStatusBadge status={f.status} />
                    </TableCell>
                    <TableCell className="text-xs text-muted-foreground">{f.category ?? "—"}</TableCell>
                    <TableCell className="text-muted-foreground">{relativeTime(f.lastDetectedAt)}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
          <FindingPreviewModal
            findingId={previewId}
            open={previewId !== null}
            onOpenChange={(o) => { if (!o) setPreviewId(null); }}
            onChanged={() => void refetch()}
          />
          <div className="mt-3 flex items-center justify-between">
            <span className="text-sm text-muted-foreground">Page {page + 1}</span>
            <div className="flex gap-2">
              <Button variant="outline" size="sm" disabled={page <= 0} onClick={() => setPage((p) => p - 1)}>Previous</Button>
              <Button variant="outline" size="sm" disabled={(page + 1) * 50 >= total} onClick={() => setPage((p) => p + 1)}>Next</Button>
            </div>
          </div>
        </>
      )}
    </div>
  );
}

export function FindingDetailPage() {
  const app = useApp();
  const toast = useToast();
  const { findingId } = useParams<{ findingId: string }>();
  const profileId = app.activeProfile?.id;
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [retestOpen, setRetestOpen] = useState(false);

  const { data, error, loading, refetch } = useAsync(
    async () => {
      if (!profileId || !findingId) return null;
      return api.getFindingDetail(profileId, findingId);
    },
    [profileId, findingId],
  );

  useScanLiveRefresh(() => refetch(), false);

  const detail: FindingDetail | null = data;
  const finding = detail?.finding;

  const sources = useMemo(() => {
    if (!detail) return [] as string[];
    return [...new Set(detail.observations.map((o) => o.source))];
  }, [detail]);

  const mutate = async (fn: () => Promise<unknown>, success: string) => {
    setBusy(true);
    try {
      await fn();
      toast.success(success);
      await refetch();
    } catch (e) {
      toast.error("Action failed", toApiError(e).message);
    } finally {
      setBusy(false);
    }
  };

  if (!profileId) {
    return (
      <div className="page-shell">
        <EmptyState title="No profile selected" description="Create a profile first." />
      </div>
    );
  }
  if (loading && !data) {
    return (
      <div className="page-shell">
        <LoadingState label="Loading finding…" />
      </div>
    );
  }
  if (error || !finding) {
    return (
      <div className="page-shell">
        <ErrorState error={error ?? "Finding not found in this profile."} onRetry={() => void refetch()} title="Finding not found" />
      </div>
    );
  }

  const project = app.projects.find((p) => p.id === finding.projectId);

  return (
    <div className="page-shell">
      <PageHeader
        title={finding.title}
        description={finding.description ?? undefined}
        crumbs={[
          { label: "Vulnerabilities", to: "/vulnerabilities" },
          { label: finding.title.slice(0, 40) },
        ]}
        actions={
          <>
            <SeverityBadge severity={finding.severity} />
            <FindingStatusBadge status={finding.status} />
            <Button size="sm" variant="outline" onClick={() => setRetestOpen(true)} disabled={busy}>
              <Play className="h-4 w-4" /> Retest
            </Button>
          </>
        }
      />

      <div className="grid gap-5 lg:grid-cols-[1fr_320px]">
        <div className="min-w-0 space-y-5">
          <section className="rounded-lg border bg-card p-5" aria-label="Finding details">
            <dl className="grid gap-3 text-sm sm:grid-cols-2">
              <div>
                <dt className="text-muted-foreground">Severity (Theodolite-normalized)</dt>
                <dd className="mt-0.5 flex items-center gap-2">
                  <SeverityBadge severity={finding.severity} />
                  {finding.scannerSeverity ? (
                    <span className="text-xs text-muted-foreground">scanner said: {finding.scannerSeverity}</span>
                  ) : null}
                </dd>
              </div>
              <div>
                <dt className="text-muted-foreground">Confidence</dt>
                <dd className="mt-0.5 capitalize">{finding.confidence}</dd>
              </div>
              <div>
                <dt className="text-muted-foreground">Location</dt>
                <dd className="mt-0.5 break-all font-mono text-xs">{finding.location ?? "—"}</dd>
              </div>
              <div>
                <dt className="text-muted-foreground">Detection sources</dt>
                <dd className="mt-0.5 flex flex-wrap gap-1">
                  {sources.map((s) => (
                    <Badge key={s} variant="secondary">{s}</Badge>
                  ))}
                  {sources.length === 0 ? <span>—</span> : null}
                </dd>
              </div>
              <div>
                <dt className="text-muted-foreground">First detected</dt>
                <dd className="mt-0.5">{formatDateTime(finding.firstDetectedAt)}</dd>
              </div>
              <div>
                <dt className="text-muted-foreground">Last detected</dt>
                <dd className="mt-0.5">{formatDateTime(finding.lastDetectedAt)}</dd>
              </div>
              {finding.fixedAt ? (
                <div>
                  <dt className="text-muted-foreground">Fixed at</dt>
                  <dd className="mt-0.5">{formatDateTime(finding.fixedAt)}</dd>
                </div>
              ) : null}
              {finding.reopenedAt ? (
                <div>
                  <dt className="text-muted-foreground">Reopened at</dt>
                  <dd className="mt-0.5">{formatDateTime(finding.reopenedAt)}</dd>
                </div>
              ) : null}
            </dl>
            {finding.remediation ? (
              <div className="mt-4 rounded-md bg-muted/60 px-4 py-3">
                <h3 className="text-sm font-semibold">Remediation</h3>
                <p className="mt-1 text-sm">{finding.remediation}</p>
              </div>
            ) : null}
            {finding.externalRefs.length > 0 ? (
              <div className="mt-3">
                <h3 className="text-sm font-semibold">References</h3>
                <ul className="mt-1 list-disc space-y-1 pl-5 text-sm text-primary">
                  {finding.externalRefs.map((ref) => (
                    <li key={ref} className="break-all">{ref}</li>
                  ))}
                </ul>
              </div>
            ) : null}
            {detail.asset ? (
              <p className="mt-3 text-sm text-muted-foreground">
                Affected asset:{" "}
                <Link to="/assets" className="font-mono text-primary hover:underline">
                  {detail.asset.canonicalValue}
                </Link>{" "}
                ({detail.asset.assetType})
              </p>
            ) : null}
            <p className="mt-3 font-mono text-[11px] text-muted-foreground">
              fingerprint {finding.fingerprint.slice(0, 16)}…
            </p>
          </section>

          <section aria-label="Evidence">
            <h2 className="mb-2 text-base font-semibold">Evidence</h2>
            <EvidenceViewer evidence={detail.evidence} />
          </section>

          <section aria-label="Observations">
            <h2 className="mb-2 text-base font-semibold">Detection observations ({detail.observations.length})</h2>
            {detail.observations.length === 0 ? (
              <p className="text-sm text-muted-foreground">No correlated observations yet.</p>
            ) : (
              <div className="overflow-x-auto rounded-lg border bg-card">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Source</TableHead>
                      <TableHead>Scanner severity</TableHead>
                      <TableHead>Observed</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {detail.observations.map((ob) => (
                      <TableRow key={ob.id}>
                        <TableCell className="font-mono text-xs">{ob.source}</TableCell>
                        <TableCell>{ob.scannerSeverity ?? "—"}</TableCell>
                        <TableCell className="text-muted-foreground">{relativeTime(ob.observedAt)}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            )}
          </section>
        </div>

        <aside className="space-y-5">
          <section className="rounded-lg border bg-card p-4" aria-label="Triage">
            <h2 className="text-sm font-semibold">Triage</h2>
            <p className="mt-1 text-xs text-muted-foreground">
              Scanner output is never auto-confirmed. Your decision is recorded in the audit trail.
            </p>
            <div className="mt-3 flex flex-col gap-2">
              <Button
                size="sm"
                disabled={busy || finding.status === "confirmed"}
                onClick={() => void mutate(() => api.setFindingStatus(profileId, finding.id, "confirmed", "Confirmed by reviewer"), "Finding confirmed")}
              >
                Confirm
              </Button>
              <div className="grid grid-cols-2 gap-2">
                <Button
                  size="sm"
                  variant="outline"
                  disabled={busy}
                  onClick={() => void mutate(() => api.setFindingStatus(profileId, finding.id, "false_positive", "Marked false positive"), "Marked false positive")}
                >
                  False positive
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={busy}
                  onClick={() => void mutate(() => api.setFindingStatus(profileId, finding.id, "accepted_risk", "Risk accepted"), "Risk accepted")}
                >
                  Accept risk
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={busy}
                  onClick={() => void mutate(() => api.setFindingStatus(profileId, finding.id, "fixed", "Marked fixed (verify via retest)"), "Marked fixed")}
                >
                  Mark fixed
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={busy || finding.status !== "fixed"}
                  onClick={() => void mutate(() => api.setFindingStatus(profileId, finding.id, "reopened", "Manually reopened"), "Reopened")}
                >
                  Reopen
                </Button>
              </div>
            </div>

            <form
              className="mt-4 space-y-2"
              onSubmit={(e) => {
                e.preventDefault();
                if (!note.trim()) return;
                void mutate(async () => {
                  await api.addFindingNote(profileId, finding.id, note.trim());
                  setNote("");
                }, "Note added");
              }}
            >
              <Label htmlFor="finding-note">Add note</Label>
              <Input
                id="finding-note"
                value={note}
                onChange={(e) => setNote(e.target.value)}
                placeholder="What did you verify, and how?"
                maxLength={4000}
              />
              <Button type="submit" size="sm" variant="secondary" disabled={busy || !note.trim()}>
                Add note
              </Button>
            </form>
          </section>

          <section className="rounded-lg border bg-card p-4" aria-label="Status history">
            <h2 className="flex items-center gap-2 text-sm font-semibold">
              <History className="h-4 w-4" aria-hidden /> Status history
            </h2>
            {detail.statusHistory.length === 0 ? (
              <p className="mt-2 text-sm text-muted-foreground">No transitions recorded.</p>
            ) : (
              <ol className="mt-2 space-y-2.5">
                {detail.statusHistory.map((h) => (
                  <li key={h.id} className="text-sm">
                    <span className="flex flex-wrap items-center gap-1.5">
                      {h.fromStatus ? <span className="text-muted-foreground">{findingStatusLabel(h.fromStatus)}</span> : null}
                      <span aria-hidden>→</span>
                      <FindingStatusBadge status={h.toStatus as FindingStatus} />
                    </span>
                    {h.note ? <span className="mt-0.5 block text-xs text-muted-foreground">{h.note}</span> : null}
                    <span className="block text-[11px] text-muted-foreground">{formatDateTime(h.createdAt)}</span>
                  </li>
                ))}
              </ol>
            )}
            <p className={cn("mt-3 text-xs text-muted-foreground")}>
              Retest with the same checks: recurring findings reopen automatically; absent ones under the same
              source family are marked fixed. Use the Retest button above.
            </p>
          </section>
        </aside>
      </div>

      {project ? (
        <StartScanDialog
          open={retestOpen}
          onOpenChange={setRetestOpen}
          profileId={profileId}
          projectId={project.id}
          projectName={project.name}
          title="Retest this finding"
          onStarted={() => {
            toast.success("Retest started", "Watch Discovery for stage progress; this finding reopens automatically if re-observed.");
          }}
        />
      ) : null}
    </div>
  );
}
