import { useMemo, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { Bug, ChevronDown, ChevronRight, History, Layers, List, Play, Search } from "lucide-react";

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
import { cn } from "@/lib/utils";

const SEVERITIES = ["critical", "high", "medium", "low", "informational"] as const;

const PAGE_SIZES = [25, 50, 100] as const;

function retestStagesFor(category: string | null | undefined): string[] {
  switch (category) {
    case "tls":
      return ["tls_inspect"];
    case "template_check":
      return ["http_probe", "template_checks"];
    case "cve_intelligence":
      return ["http_probe", "web_checks"];
    case "cookie_security":
    case "cors":
    case "csp":
    case "web_security":
    case "transport":
    case "information_disclosure":
      return ["http_probe", "web_checks"];
    default:
      return ["dns_resolve", "http_probe", "web_checks", "tls_inspect"];
  }
}

export function VulnerabilitiesPage() {
  const app = useApp();
  const toast = useToast();
  const profileId = app.activeProfile?.id;
  const [query, setQuery] = useState("");
  const debounced = useDebouncedValue(query, 250);
  const [severity, setSeverity] = useState<string>("__all__");
  const [status, setStatus] = useState<string>("__all__");
  const [projectFilter, setProjectFilter] = useState<string>("__all__");
  const [page, setPage] = useState(0);
  const [previewId, setPreviewId] = useState<string | null>(null);
  const [pageSize, setPageSize] = useState<number>(50);
  // Triage at scale: default to open work; finished items hide behind chips.
  const [statusPreset, setStatusPreset] = useState<string>("open");
  const [groupByTitle, setGroupByTitle] = useState(true);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [expandedTitles, setExpandedTitles] = useState<Set<string>>(new Set());
  const [bulkBusy, setBulkBusy] = useState(false);

  const statusParam =
    statusPreset === "open" ? null : statusPreset === "__all__" ? null : statusPreset;

  // Fail closed: never query profile-wide (projectId=null) just because
  // the global selection has not resolved yet, and never keep showing
  // another scope's rows after the scope changes.
  const scopedProjectId = app.activeProject?.id ?? null;
  const selectionReady = app.selectionReady && !!scopedProjectId;
  const effectiveProjectId =
    projectFilter === "__all__" ? scopedProjectId : projectFilter;

  const { data, error, loading, refetch } = useAsync(
    async () => {
      if (!profileId || !effectiveProjectId) return null;
      return api.listFindings(profileId, {
        projectId: effectiveProjectId,
        severity: severity === "__all__" ? null : severity,
        status: statusParam,
        query: debounced,
        limit: pageSize,
        offset: page * pageSize,
      });
    },
    [profileId, effectiveProjectId, severity, statusParam, debounced, page, pageSize],
  );

  const facetsReq = useAsync(
    async () => {
      if (!profileId || !effectiveProjectId) return null;
      return api.getFindingFacets(profileId, {
        projectId: effectiveProjectId,
        severity: severity === "__all__" ? null : severity,
        status: statusParam,
        query: debounced,
      });
    },
    [profileId, effectiveProjectId, severity, statusParam, debounced],
  );

  useScanLiveRefresh(async () => {
    await Promise.all([refetch(), facetsReq.refetch()]);
  }, false);

  // Drop stale rows immediately when scope changes (before refetch lands).
  const findings = useMemo(
    () => (!selectionReady ? [] : (data?.[0] ?? [])),
    [data, selectionReady],
  );
  const total = selectionReady ? (data?.[1] ?? 0) : 0;
  const facets = facetsReq.data;
  const pageCount = Math.max(1, Math.ceil(total / pageSize));

  // Client-side rollup by exact title (same title = same check on many
  // hosts — the dominant shape at 13k-asset scale). Grouped view shows
  // one row per title with host counts; expand to triage individuals.
  const titleGroups = useMemo(() => {
    const map = new Map<string, typeof findings>();
    for (const f of findings) {
      const list = map.get(f.title) ?? [];
      list.push(f);
      map.set(f.title, list);
    }
    return [...map.entries()]
      .map(([title, items]) => ({ title, items }))
      .sort((a, b) => b.items.length - a.items.length);
  }, [findings]);

  const toggleSelect = (id: string) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };
  const selectPage = () => setSelected(new Set(findings.map((f) => f.id)));
  const clearSelection = () => setSelected(new Set());

  const applyBulk = async (newStatus: string, label: string) => {
    if (!profileId || selected.size === 0) return;
    setBulkBusy(true);
    try {
      const n = await api.bulkSetFindingStatus(profileId, [...selected], newStatus, `Bulk triage: ${label}`);
      toast.success(`Updated ${n} finding(s)`, label);
      clearSelection();
      await Promise.all([refetch(), facetsReq.refetch()]);
    } catch (e) {
      toast.error("Bulk update failed", toApiError(e).message);
    } finally {
      setBulkBusy(false);
    }
  };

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

      <div className="mb-4 panel px-4 py-3" aria-label="Finding totals">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
          <span className="text-sm">
            <strong>{facets ? facets.total : total}</strong>{" "}
            <span className="text-muted-foreground">finding(s) matching filters</span>
          </span>
          {facets ? (
            <>
              <span className="flex items-center gap-1.5 text-xs text-muted-foreground">
                <SeverityBadge severity="critical" /> {facets.bySeverity.critical}
              </span>
              <span className="flex items-center gap-1.5 text-xs text-muted-foreground">
                <SeverityBadge severity="high" /> {facets.bySeverity.high}
              </span>
              <span className="flex items-center gap-1.5 text-xs text-muted-foreground">
                <SeverityBadge severity="medium" /> {facets.bySeverity.medium}
              </span>
              <span className="flex items-center gap-1.5 text-xs text-muted-foreground">
                <SeverityBadge severity="low" /> {facets.bySeverity.low}
              </span>
              <span className="flex items-center gap-1.5 text-xs text-muted-foreground">
                <SeverityBadge severity="informational" /> {facets.bySeverity.informational}
              </span>
              <span className="text-xs text-muted-foreground">
                new {facets.byStatus.new} · confirmed {facets.byStatus.confirmed} · fixed {facets.byStatus.fixed} · FP {facets.byStatus.falsePositive}
              </span>
            </>
          ) : (
            <span className="text-xs text-muted-foreground">loading totals…</span>
          )}
        </div>
        {facets && facets.byCategory.length > 0 ? (
          <div className="mt-2 flex flex-wrap gap-1.5">
            {facets.byCategory.slice(0, 8).map((c) => (
              <Badge key={c.key} variant="outline" className="text-[11px]">
                {c.key} · {c.count}
              </Badge>
            ))}
          </div>
        ) : null}
      </div>

      <div className="mb-3 flex flex-wrap items-center gap-2" role="group" aria-label="Status presets">
        {[
          { id: "open", label: "Open work" },
          { id: "__all__", label: "All statuses" },
          { id: "new", label: "New" },
          { id: "confirmed", label: "Confirmed" },
          { id: "fixed", label: "Fixed" },
        ].map((pr) => (
          <Button
            key={pr.id}
            type="button"
            size="sm"
            variant={statusPreset === pr.id ? "default" : "outline"}
            className="h-7 px-2.5 text-xs"
            aria-pressed={statusPreset === pr.id}
            onClick={() => { setStatusPreset(pr.id); setPage(0); }}
          >
            {pr.label}
          </Button>
        ))}
        <span className="mx-1 h-4 w-px bg-border" aria-hidden />
        <Button
          type="button"
          size="sm"
          variant={groupByTitle ? "default" : "outline"}
          className="h-7 px-2.5 text-xs"
          aria-pressed={groupByTitle}
          onClick={() => setGroupByTitle((g) => !g)}
        >
          {groupByTitle ? <Layers className="h-3.5 w-3.5" aria-hidden /> : <List className="h-3.5 w-3.5" aria-hidden />}
          {groupByTitle ? "Grouped by check" : "Flat list"}
        </Button>
        <span className="ml-auto text-xs text-muted-foreground">
          {selected.size > 0 ? `${selected.size} selected · ` : ""}
          {total} total · page {page + 1} of {pageCount}
        </span>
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
            {app.scopedActiveProjects.map((p) => (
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
          {selected.size > 0 ? (
            <div
              className="mb-2 flex flex-wrap items-center gap-2 rounded-lg border border-primary/30 bg-primary/5 px-3 py-2"
              role="toolbar"
              aria-label="Bulk triage actions"
            >
              <span className="text-sm font-medium">{selected.size} selected</span>
              <Button size="sm" variant="outline" className="h-7 px-2.5 text-xs" disabled={bulkBusy} onClick={() => void applyBulk("confirmed", "Confirmed")}>
                Confirm all
              </Button>
              <Button size="sm" variant="outline" className="h-7 px-2.5 text-xs" disabled={bulkBusy} onClick={() => void applyBulk("false_positive", "False positive")}>
                False positive
              </Button>
              <Button size="sm" variant="outline" className="h-7 px-2.5 text-xs" disabled={bulkBusy} onClick={() => void applyBulk("accepted_risk", "Accepted risk")}>
                Accept risk
              </Button>
              <Button size="sm" variant="outline" className="h-7 px-2.5 text-xs" disabled={bulkBusy} onClick={() => void applyBulk("fixed", "Marked fixed")}>
                Mark fixed
              </Button>
              <Button size="sm" variant="ghost" className="h-7 px-2.5 text-xs" disabled={bulkBusy} onClick={clearSelection}>
                Clear
              </Button>
              {bulkBusy ? <span className="text-xs text-muted-foreground">working…</span> : null}
            </div>
          ) : null}

          <div className="panel">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-10">
                    <input
                      type="checkbox"
                      aria-label="Select all findings on this page"
                      checked={findings.length > 0 && findings.every((f) => selected.has(f.id))}
                      onChange={(e) => (e.target.checked ? selectPage() : clearSelection())}
                    />
                  </TableHead>
                  <TableHead>Finding</TableHead>
                  <TableHead>Severity</TableHead>
                  <TableHead>Confidence</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead>Category</TableHead>
                  <TableHead>Last detected</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {groupByTitle
                  ? titleGroups.map((group) => {
                      const first = group.items[0];
                      const expanded = expandedTitles.has(group.title);
                      const groupSelected = group.items.every((f) => selected.has(f.id));
                      const toggleGroup = () =>
                        setExpandedTitles((prev) => {
                          const next = new Set(prev);
                          if (next.has(group.title)) next.delete(group.title);
                          else next.add(group.title);
                          return next;
                        });
                      return (
                        <>
                          <TableRow key={group.title} className={cn(selected.size > 0 && "bg-muted/30")}>
                            <TableCell>
                              <input
                                type="checkbox"
                                aria-label={`Select all ${group.items.length} findings titled ${group.title}`}
                                checked={groupSelected}
                                onChange={(e) => {
                                  setSelected((prev) => {
                                    const next = new Set(prev);
                                    for (const f of group.items) {
                                      if (e.target.checked) next.add(f.id);
                                      else next.delete(f.id);
                                    }
                                    return next;
                                  });
                                }}
                              />
                            </TableCell>
                            <TableCell>
                              <button
                                type="button"
                                className="flex items-center gap-1.5 text-left font-medium hover:underline"
                                aria-expanded={expanded}
                                onClick={toggleGroup}
                              >
                                {expanded ? <ChevronDown className="h-4 w-4 shrink-0" aria-hidden /> : <ChevronRight className="h-4 w-4 shrink-0" aria-hidden />}
                                {group.title}
                                <Badge variant="secondary" className="shrink-0">
                                  ×{group.items.length} host{group.items.length === 1 ? "" : "s"}
                                </Badge>
                              </button>
                              {first.location ? (
                                <span className="mt-0.5 block max-w-md truncate font-mono text-xs text-muted-foreground">{first.location}</span>
                              ) : null}
                            </TableCell>
                            <TableCell><SeverityBadge severity={first.severity} /></TableCell>
                            <TableCell><Badge variant="outline" className="capitalize">{first.confidence}</Badge></TableCell>
                            <TableCell><FindingStatusBadge status={first.status} /></TableCell>
                            <TableCell className="text-xs text-muted-foreground">{first.category ?? "—"}</TableCell>
                            <TableCell className="text-muted-foreground">{relativeTime(first.lastDetectedAt)}</TableCell>
                          </TableRow>
                          {expanded
                            ? group.items.map((f) => (
                                <TableRow key={f.id} className="cursor-pointer bg-muted/20 hover:bg-muted/40" onClick={() => setPreviewId(f.id)}>
                                  <TableCell>
                                    <input
                                      type="checkbox"
                                      aria-label={`Select finding ${f.title}`}
                                      checked={selected.has(f.id)}
                                      onClick={(e) => e.stopPropagation()}
                                      onChange={(e) => { e.stopPropagation(); toggleSelect(f.id); }}
                                    />
                                  </TableCell>
                                  <TableCell>
                                    <span className="font-medium text-primary">{f.title}</span>
                                    {f.location ? (
                                      <span className="block max-w-md truncate font-mono text-xs text-muted-foreground">{f.location}</span>
                                    ) : null}
                                  </TableCell>
                                  <TableCell><SeverityBadge severity={f.severity} /></TableCell>
                                  <TableCell><Badge variant="outline" className="capitalize">{f.confidence}</Badge></TableCell>
                                  <TableCell><FindingStatusBadge status={f.status} /></TableCell>
                                  <TableCell className="text-xs text-muted-foreground">{f.category ?? "—"}</TableCell>
                                  <TableCell className="text-muted-foreground">{relativeTime(f.lastDetectedAt)}</TableCell>
                                </TableRow>
                              ))
                            : null}
                        </>
                      );
                    })
                  : findings.map((f) => (
                      <TableRow key={f.id} className="cursor-pointer" onClick={() => setPreviewId(f.id)}>
                        <TableCell>
                          <input
                            type="checkbox"
                            aria-label={`Select finding ${f.title}`}
                            checked={selected.has(f.id)}
                            onClick={(e) => e.stopPropagation()}
                            onChange={(e) => { e.stopPropagation(); toggleSelect(f.id); }}
                          />
                        </TableCell>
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
                        <TableCell><SeverityBadge severity={f.severity} /></TableCell>
                        <TableCell><Badge variant="outline" className="capitalize">{f.confidence}</Badge></TableCell>
                        <TableCell><FindingStatusBadge status={f.status} /></TableCell>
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
            onChanged={() => { void refetch(); void facetsReq.refetch(); }}
          />
          <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
            <span className="flex items-center gap-2 text-sm text-muted-foreground">
              Page {page + 1} of {pageCount} · {total} total
              <Select value={String(pageSize)} onValueChange={(v) => { setPageSize(Number(v)); setPage(0); }}>
                <SelectTrigger className="h-7 w-20 text-xs" aria-label="Findings per page">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {PAGE_SIZES.map((n) => (
                    <SelectItem key={n} value={String(n)}>{n} / page</SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </span>
            <div className="flex gap-2">
              <Button variant="outline" size="sm" disabled={page <= 0} onClick={() => setPage((p) => p - 1)}>Previous</Button>
              <Button variant="outline" size="sm" disabled={page + 1 >= pageCount} onClick={() => setPage((p) => p + 1)}>Next</Button>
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

      <div className="grid gap-4 lg:grid-cols-[1fr_320px]">
        <div className="min-w-0 space-y-4">
          <section className="panel p-5" aria-label="Finding details">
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
              <div className="overflow-x-auto panel">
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

        <aside className="space-y-4">
          <section className="panel p-4" aria-label="Triage">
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

          <section className="panel p-4" aria-label="Status history">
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
          initialStages={retestStagesFor(finding.category)}
          onStarted={() => {
            toast.success("Retest started", "Watch Discovery for stage progress; this finding reopens automatically if re-observed.");
          }}
        />
      ) : null}
    </div>
  );
}
