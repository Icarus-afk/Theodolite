import { useMemo, useState } from "react";
import { ChevronDown, ChevronRight, Layers, List, Play, Search, Shield } from "lucide-react";

import { useApp } from "@/context/AppContext";
import { useToast } from "@/context/ToastContext";
import { useAsync, useDebouncedValue, useScanLiveRefresh } from "@/lib/hooks";
import * as api from "@/lib/api/client";
import type { Finding } from "@/lib/api/types";
import { toApiError } from "@/lib/api/types";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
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
import { ProjectPicker } from "@/components/patterns/ProjectPicker";
import { EmptyState, ErrorState, LoadingState } from "@/components/patterns/states";
import { FindingStatusBadge, SeverityBadge } from "@/components/patterns/SeverityBadge";
import { VerdictBadge } from "@/components/patterns/VerdictBadge";
import { StartScanDialog } from "@/components/dialogs/StartScanDialog";
import { FindingPreviewModal } from "@/components/patterns/FindingPreviewModal";
import { relativeTime } from "@/lib/utils";

const PAGE_SIZES = [25, 50, 100] as const;
const SEVERITIES = ["critical", "high", "medium", "low", "informational"] as const;

export function WebSecurityPage() {
  const app = useApp();
  const toast = useToast();
  const profileId = app.activeProfile?.id;
  const activeProjects = app.scopedActiveProjects;
  const [startOpen, setStartOpen] = useState(false);
  const [previewId, setPreviewId] = useState<string | null>(null);

  const effectiveProjectId = app.activeProject?.id ?? "";
  const project = app.projects.find((p) => p.id === effectiveProjectId);

  const [query, setQuery] = useState("");
  const debounced = useDebouncedValue(query, 250);
  const [severity, setSeverity] = useState<string>("__all__");
  const [statusPreset, setStatusPreset] = useState<string>("open");
  const [page, setPage] = useState(0);
  const [pageSize, setPageSize] = useState<number>(50);
  const [groupByTitle, setGroupByTitle] = useState(true);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [expandedTitles, setExpandedTitles] = useState<Set<string>>(new Set());
  const [bulkBusy, setBulkBusy] = useState(false);

  const statusParam =
    statusPreset === "open" ? null : statusPreset === "__all__" ? null : statusPreset;

  const { data, error, loading, refetch } = useAsync(
    async () => {
      if (!profileId || !app.selectionReady || !effectiveProjectId) return null;
      return api.listFindings(profileId, {
        projectId: effectiveProjectId,
        severity: severity === "__all__" ? null : severity,
        status: statusParam,
        query: debounced,
        limit: pageSize,
        offset: page * pageSize,
      });
    },
    [profileId, effectiveProjectId, app.selectionReady, severity, statusParam, debounced, page, pageSize],
  );
  const facetsReq = useAsync(
    async () => {
      if (!profileId || !app.selectionReady || !effectiveProjectId) return null;
      return api.getFindingFacets(profileId, {
        projectId: effectiveProjectId,
        severity: severity === "__all__" ? null : severity,
        status: statusParam,
        query: debounced,
      });
    },
    [profileId, effectiveProjectId, app.selectionReady, severity, statusParam, debounced],
  );

  useScanLiveRefresh(async () => {
    await Promise.all([refetch(), facetsReq.refetch()]);
  }, false);

  const allFindings: Finding[] = useMemo(
    () => (app.selectionReady ? (data?.[0] ?? []) : []),
    [data, app.selectionReady],
  );
  const total = app.selectionReady ? (data?.[1] ?? 0) : 0;
  const facets = facetsReq.data;
  const pageCount = Math.max(1, Math.ceil(total / pageSize));

  const titleGroups = useMemo(() => {
    const map = new Map<string, Finding[]>();
    for (const f of allFindings) {
      const list = map.get(f.title) ?? [];
      list.push(f);
      map.set(f.title, list);
    }
    return [...map.entries()]
      .map(([title, items]) => ({ title, items }))
      .sort((a, b) => b.items.length - a.items.length);
  }, [allFindings]);

  const toggleSelect = (id: string) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };
  const selectPage = () => setSelected(new Set(allFindings.map((f) => f.id)));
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
        title="Web Security"
        description="Non-destructive GET-only checks: headers, cookies, CORS/CSP, TLS. Deny wins, redirects re-checked. Output starts unverified."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <ProjectPicker projects={activeProjects} value={effectiveProjectId} onChange={(id) => app.setActiveProjectId(id)} />
            <Button size="sm" onClick={() => setStartOpen(true)} disabled={!effectiveProjectId}>
              <Play className="h-4 w-4" /> Run web assessment
            </Button>
          </div>
        }
      />

      <div className="mb-4 flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
        <span className="flex items-center gap-1.5 rounded-md border bg-card px-2.5 py-1.5">
          <VerdictBadge verdict="allow" /> In-scope only
        </span>
        <span className="flex items-center gap-1.5 rounded-md border bg-card px-2.5 py-1.5">
          <VerdictBadge verdict="deny" /> Deny wins incl. redirects
        </span>
        <span className="rounded-md border bg-card px-2.5 py-1.5">GET-only · rate-limited</span>
        {facets ? (
          <span className="ml-auto">
            <strong className="text-foreground">{facets.total}</strong> web finding(s)
          </span>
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
          page {page + 1} of {pageCount}
        </span>
      </div>

      <div className="mb-3 flex flex-wrap items-center gap-2">
        <div className="relative min-w-52 flex-1 sm:max-w-xs">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" aria-hidden />
          <Input
            value={query}
            onChange={(e) => { setQuery(e.target.value); setPage(0); }}
            placeholder="Full-text: title, host, header…"
            aria-label="Search web findings"
            className="pl-8"
          />
        </div>
        <Select value={severity} onValueChange={(v) => { setSeverity(v); setPage(0); }}>
          <SelectTrigger className="w-40" aria-label="Filter by severity">
            <SelectValue placeholder="All severities" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="__all__">All severities</SelectItem>
            {SEVERITIES.map((s) => (
              <SelectItem key={s} value={s} className="capitalize">{s}</SelectItem>
            ))}
          </SelectContent>
        </Select>
        {facets && facets.byCategory.length > 0 ? (
          <span className="flex flex-wrap gap-1.5">
            {facets.byCategory.slice(0, 6).map((c) => (
              <Badge key={c.key} variant="outline" className="text-[11px]">
                {c.key} · {c.count}
              </Badge>
            ))}
          </span>
        ) : null}
      </div>

      {selected.size > 0 ? (
        <div
          className="mb-3 flex flex-wrap items-center gap-2 rounded-lg border border-primary/30 bg-primary/5 px-3 py-2"
          role="toolbar"
          aria-label="Bulk triage actions"
        >
          <span className="text-sm font-medium">{selected.size} selected</span>
          <Button size="sm" variant="outline" className="h-7 px-2.5 text-xs" disabled={bulkBusy} onClick={() => void applyBulk("confirmed", "Confirmed")}>Confirm all</Button>
          <Button size="sm" variant="outline" className="h-7 px-2.5 text-xs" disabled={bulkBusy} onClick={() => void applyBulk("false_positive", "False positive")}>False positive</Button>
          <Button size="sm" variant="outline" className="h-7 px-2.5 text-xs" disabled={bulkBusy} onClick={() => void applyBulk("accepted_risk", "Accepted risk")}>Accept risk</Button>
          <Button size="sm" variant="outline" className="h-7 px-2.5 text-xs" disabled={bulkBusy} onClick={() => void applyBulk("fixed", "Marked fixed")}>Mark fixed</Button>
          <Button size="sm" variant="ghost" className="h-7 px-2.5 text-xs" disabled={bulkBusy} onClick={clearSelection}>Clear</Button>
          {bulkBusy ? <span className="text-xs text-muted-foreground">working…</span> : null}
        </div>
      ) : null}

      {!profileId ? (
        <EmptyState title="No profile selected" description="Create a profile first." />
      ) : activeProjects.length === 0 ? (
        <EmptyState
          icon={<Shield className="h-8 w-8" aria-hidden />}
          title="No active projects"
          description="Create a project with web scope rules (domains or URLs), then run a Quick Web Assessment."
        />
      ) : error ? (
        <ErrorState error={error} onRetry={() => void refetch()} />
      ) : loading && !data ? (
        <LoadingState label="Loading web findings…" />
      ) : total === 0 ? (
        <EmptyState
          icon={<Shield className="h-8 w-8" aria-hidden />}
          title="No web findings match"
          description="Run a Quick Web Assessment, or widen the filters above. Header/cookie/CORS/CSP/TLS results land here with evidence."
          action={
            <Button onClick={() => setStartOpen(true)}>
              <Play className="h-4 w-4" /> Run web assessment
            </Button>
          }
        />
      ) : (
        <>
          <div className="panel overflow-hidden">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-10">
                    <input
                      type="checkbox"
                      aria-label="Select all web findings on this page"
                      checked={allFindings.length > 0 && allFindings.every((f) => selected.has(f.id))}
                      onChange={(e) => (e.target.checked ? selectPage() : clearSelection())}
                    />
                  </TableHead>
                  <TableHead>Finding</TableHead>
                  <TableHead>Severity</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead>Source</TableHead>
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
                          <TableRow key={group.title}>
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
                              <button type="button" className="flex items-center gap-1.5 text-left font-medium hover:underline" aria-expanded={expanded} onClick={toggleGroup}>
                                {expanded ? <ChevronDown className="h-4 w-4 shrink-0" aria-hidden /> : <ChevronRight className="h-4 w-4 shrink-0" aria-hidden />}
                                {group.title}
                                <Badge variant="secondary" className="shrink-0">×{group.items.length}</Badge>
                              </button>
                              {first.location ? (
                                <span className="mt-0.5 block max-w-lg truncate font-mono text-xs text-muted-foreground">{first.location}</span>
                              ) : null}
                            </TableCell>
                            <TableCell><SeverityBadge severity={first.severity} /></TableCell>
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
                                      <span className="block max-w-lg truncate font-mono text-xs text-muted-foreground">{f.location}</span>
                                    ) : null}
                                  </TableCell>
                                  <TableCell><SeverityBadge severity={f.severity} /></TableCell>
                                  <TableCell><FindingStatusBadge status={f.status} /></TableCell>
                                  <TableCell className="text-xs text-muted-foreground">{f.category ?? "—"}</TableCell>
                                  <TableCell className="text-muted-foreground">{relativeTime(f.lastDetectedAt)}</TableCell>
                                </TableRow>
                              ))
                            : null}
                        </>
                      );
                    })
                  : allFindings.map((f) => (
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
                            <span className="block max-w-lg truncate font-mono text-xs text-muted-foreground">{f.location}</span>
                          ) : null}
                        </TableCell>
                        <TableCell><SeverityBadge severity={f.severity} /></TableCell>
                        <TableCell><FindingStatusBadge status={f.status} /></TableCell>
                        <TableCell className="text-xs text-muted-foreground">{f.category ?? "—"}</TableCell>
                        <TableCell className="text-muted-foreground">{relativeTime(f.lastDetectedAt)}</TableCell>
                      </TableRow>
                    ))}
              </TableBody>
            </Table>
          </div>
          <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
            <span className="flex items-center gap-2 text-sm text-muted-foreground">
              Page {page + 1} of {pageCount} · {total} total
              <Select value={String(pageSize)} onValueChange={(v) => { setPageSize(Number(v)); setPage(0); }}>
                <SelectTrigger className="h-7 w-20 text-xs" aria-label="Web findings per page">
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

      <FindingPreviewModal
        findingId={previewId}
        open={previewId !== null}
        onOpenChange={(o) => { if (!o) setPreviewId(null); }}
        onChanged={() => { void refetch(); void facetsReq.refetch(); }}
      />

      {profileId && effectiveProjectId ? (
        <StartScanDialog
          open={startOpen}
          onOpenChange={setStartOpen}
          profileId={profileId}
          projectId={effectiveProjectId}
          projectName={project?.name}
          initialStages={["dns_resolve", "http_probe", "web_checks", "tls_inspect"]}
          title="Run web assessment"
          onStarted={() => void refetch()}
        />
      ) : null}
    </div>
  );
}
