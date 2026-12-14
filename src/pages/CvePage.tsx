import { useMemo, useState } from "react";
import {
  ChevronDown,
  ChevronRight,
  ExternalLink,
  KeyRound,
  Layers,
  List,
  Loader2,
  Radar,
  Search,
  ShieldAlert,
} from "lucide-react";

import { useApp } from "@/context/AppContext";
import { useToast } from "@/context/ToastContext";
import { useAsync, useDebouncedValue, useScanLiveRefresh } from "@/lib/hooks";
import * as api from "@/lib/api/client";
import type { CveLookupResult, Finding } from "@/lib/api/types";
import type { NvdKeyStatus } from "@/lib/api/client";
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
import { ProjectPicker } from "@/components/patterns/ProjectPicker";
import { EmptyState, ErrorState, LoadingState } from "@/components/patterns/states";
import { FindingStatusBadge, SeverityBadge } from "@/components/patterns/SeverityBadge";
import { FindingPreviewModal } from "@/components/patterns/FindingPreviewModal";
import { relativeTime } from "@/lib/utils";

/**
 * CVE Intelligence: detected technologies (with versions + asset counts)
 * matched online against OSV.dev + NVD. Matches land as unverified
 * findings — triage here with the same scale tools as Vulnerabilities:
 * server-side facets, status presets, FTS search, grouping by advisory,
 * bulk actions, and pagination. No client-side 200-row cap: findings are
 * filtered in SQL by category.
 */

const CVE_CATEGORY = "cve_intelligence";
const PAGE_SIZES = [25, 50, 100] as const;
const SEVERITIES = ["critical", "high", "medium", "low", "informational"] as const;

export function CvePage() {
  const app = useApp();
  const toast = useToast();
  const profileId = app.activeProfile?.id;
  const activeProjects = app.scopedActiveProjects;
  const effectiveProjectId = app.activeProject?.id ?? "";

  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<CveLookupResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [nvdKey, setNvdKey] = useState("");
  const [previewId, setPreviewId] = useState<string | null>(null);
  const [keyBusy, setKeyBusy] = useState(false);

  // Findings triage state (mirrors Vulnerabilities).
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
  const [techQuery, setTechQuery] = useState("");

  const statusParam =
    statusPreset === "open" ? null : statusPreset === "__all__" ? null : statusPreset;

  const techReq = useAsync(
    async () => {
      if (!profileId || !app.selectionReady || !effectiveProjectId) return null;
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
  const lastStatusReq = useAsync(
    async () => {
      if (!profileId || !effectiveProjectId) return null;
      return api.getCveLastStatus(profileId, effectiveProjectId);
    },
    [profileId, effectiveProjectId, result?.checkedAt],
  );
  const findingsReq = useAsync(
    async () => {
      if (!profileId || !app.selectionReady || !effectiveProjectId) return null;
      return api.listFindings(profileId, {
        projectId: effectiveProjectId,
        severity: severity === "__all__" ? null : severity,
        status: statusParam,
        category: CVE_CATEGORY,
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
        category: CVE_CATEGORY,
        query: debounced,
      });
    },
    [profileId, effectiveProjectId, app.selectionReady, severity, statusParam, debounced],
  );

  const technologies = useMemo(
    () => result?.technologies ?? techReq.data ?? [],
    [result?.technologies, techReq.data],
  );
  const filteredTechs = useMemo(() => {
    const q = techQuery.trim().toLowerCase();
    if (!q) return technologies;
    return technologies.filter(
      (t) =>
        t.name.toLowerCase().includes(q) ||
        t.slug.includes(q) ||
        (t.version ?? "").includes(q) ||
        t.category.toLowerCase().includes(q),
    );
  }, [technologies, techQuery]);

  useScanLiveRefresh(async () => {
    await Promise.all([techReq.refetch(), findingsReq.refetch(), facetsReq.refetch()]);
  }, false);

  const cveFindings: Finding[] = useMemo(
    () => (app.selectionReady ? (findingsReq.data?.[0] ?? []) : []),
    [findingsReq.data, app.selectionReady],
  );
  const total = app.selectionReady ? (findingsReq.data?.[1] ?? 0) : 0;
  const facets = facetsReq.data;
  const pageCount = Math.max(1, Math.ceil(total / pageSize));

  const titleGroups = useMemo(() => {
    const map = new Map<string, Finding[]>();
    for (const f of cveFindings) {
      const list = map.get(f.title) ?? [];
      list.push(f);
      map.set(f.title, list);
    }
    return [...map.entries()]
      .map(([title, items]) => ({ title, items }))
      .sort((a, b) => b.items.length - a.items.length);
  }, [cveFindings]);

  const toggleSelect = (id: string) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };
  const selectPage = () => setSelected(new Set(cveFindings.map((f) => f.id)));
  const clearSelection = () => setSelected(new Set());

  const applyBulk = async (newStatus: string, label: string) => {
    if (!profileId || selected.size === 0) return;
    setBulkBusy(true);
    try {
      const n = await api.bulkSetFindingStatus(profileId, [...selected], newStatus, `Bulk triage: ${label}`);
      toast.success(`Updated ${n} finding(s)`, label);
      clearSelection();
      await Promise.all([findingsReq.refetch(), facetsReq.refetch()]);
    } catch (e) {
      toast.error("Bulk update failed", toApiError(e).message);
    } finally {
      setBulkBusy(false);
    }
  };

  const handleLookup = async () => {
    if (!profileId || !effectiveProjectId) return;
    setBusy(true);
    setError(null);
    try {
      const out = await api.lookupCves(profileId, effectiveProjectId);
      setResult(out);
      void checkedReq.refetch();
      void lastStatusReq.refetch();
      void techReq.refetch();
      void findingsReq.refetch();
      void facetsReq.refetch();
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

  const osvState = result ? result.osvAvailable : lastStatusReq.data?.osvAvailable;
  const nvdState = result ? result.nvdAvailable : lastStatusReq.data?.nvdAvailable;

  return (
    <div className="page-shell">
      <PageHeader
        title="CVE Intelligence"
        description="Versioned technologies matched against OSV.dev + NVD. Matches are unverified findings — triage them here or under Vulnerabilities."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <ProjectPicker
              projects={activeProjects}
              value={effectiveProjectId}
              onChange={(id) => {
                app.setActiveProjectId(id);
                setResult(null);
                setError(null);
                setPage(0);
                clearSelection();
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
        <div className="space-y-4">
          {error ? (
            <p className="rounded-md border border-destructive/40 bg-destructive/5 px-3 py-2 text-sm text-destructive" role="alert">
              {error}
            </p>
          ) : null}

          <div className="flex flex-wrap items-center gap-2 text-xs" role="status">
            <Badge variant={osvState ? "success" : "outline"}>
              OSV {result || lastStatusReq.data ? (osvState ? "reachable" : "unavailable") : "not checked yet"}
            </Badge>
            <Badge variant={nvdState ? "success" : "outline"}>
              NVD {result || lastStatusReq.data ? (nvdState ? "reachable" : "not queried") : "not checked yet"}
            </Badge>
            <Badge variant="outline">
              {technologies.length} technolog{technologies.length === 1 ? "y" : "ies"} detected
            </Badge>
            <Badge variant="outline">
              {facets ? facets.total : total} CVE finding(s)
            </Badge>
            {checkedReq.data ? (
              <span className="text-muted-foreground">last checked {relativeTime(checkedReq.data)}</span>
            ) : null}
            {result ? (
              <Badge variant="outline">
                {result.findingsCreated} new · {result.findingsRefreshed} refreshed
              </Badge>
            ) : null}
          </div>

          {busy ? (
            <p className="flex items-center gap-2 text-sm text-muted-foreground" role="status">
              <Loader2 className="h-4 w-4 animate-spin" aria-hidden />
              Querying OSV/NVD for {technologies.length} technolog{technologies.length === 1 ? "y" : "ies"}…
            </p>
          ) : null}

          {result?.notes.map((note, i) => (
            <p key={i} className="text-xs text-muted-foreground" role="note">
              {note}
            </p>
          ))}

          <div className="grid gap-4 xl:grid-cols-[1fr_360px]">
            <div className="min-w-0 space-y-4">
              {/* ---- Findings triage ---- */}
              <section aria-label="CVE findings">
                <div className="mb-2 flex flex-wrap items-center gap-2">
                  <h2 className="text-base font-semibold">
                    CVE findings ({facets ? facets.total : total})
                  </h2>
                  <span className="text-xs text-muted-foreground">
                    {selected.size > 0 ? `${selected.size} selected · ` : ""}
                    page {page + 1} of {pageCount}
                  </span>
                </div>

                {facets ? (
                  <div className="mb-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
                    {SEVERITIES.map((sev) => (
                      <span key={sev} className="flex items-center gap-1.5">
                        <SeverityBadge severity={sev} /> {facets.bySeverity[sev]}
                      </span>
                    ))}
                    <span>
                      new {facets.byStatus.new} · confirmed {facets.byStatus.confirmed} · fixed {facets.byStatus.fixed}
                    </span>
                  </div>
                ) : null}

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
                    {groupByTitle ? "Grouped by advisory" : "Flat list"}
                  </Button>
                </div>

                <div className="mb-3 flex flex-wrap items-center gap-2">
                  <div className="relative min-w-52 flex-1 sm:max-w-xs">
                    <Search className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" aria-hidden />
                    <Input
                      value={query}
                      onChange={(e) => { setQuery(e.target.value); setPage(0); }}
                      placeholder="Full-text: CVE id, tech, host…"
                      aria-label="Search CVE findings"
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
                </div>

                {selected.size > 0 ? (
                  <div
                    className="mb-2 flex flex-wrap items-center gap-2 rounded-lg border border-primary/30 bg-primary/5 px-3 py-2"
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

                {findingsReq.loading && !findingsReq.data ? (
                  <LoadingState label="Loading CVE findings…" />
                ) : findingsReq.error ? (
                  <ErrorState error={findingsReq.error} onRetry={() => void findingsReq.refetch()} />
                ) : total === 0 ? (
                  <p className="rounded-md border border-dashed px-4 py-6 text-center text-sm text-muted-foreground">
                    {debounced || severity !== "__all__" || statusPreset !== "open"
                      ? "No CVE findings match these filters. Widen the preset or clear search."
                      : "No CVE findings yet. Click “Check for CVEs online” — matches appear here as unverified findings with fixed-version guidance."}
                  </p>
                ) : (
                  <>
                    <div className="panel">
                      <Table>
                        <TableHeader>
                          <TableRow>
                            <TableHead className="w-10">
                              <input
                                type="checkbox"
                                aria-label="Select all CVE findings on this page"
                                checked={cveFindings.length > 0 && cveFindings.every((f) => selected.has(f.id))}
                                onChange={(e) => (e.target.checked ? selectPage() : clearSelection())}
                              />
                            </TableHead>
                            <TableHead>Advisory</TableHead>
                            <TableHead>Severity</TableHead>
                            <TableHead>Status</TableHead>
                            <TableHead>Detected</TableHead>
                            <TableHead className="text-right">Refs</TableHead>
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
                                          <span className="mt-0.5 block font-mono text-[11px] text-muted-foreground">{first.location}</span>
                                        ) : null}
                                        {first.remediation ? (
                                          <span className="block text-xs text-emerald-600 dark:text-emerald-400">{first.remediation}</span>
                                        ) : null}
                                      </TableCell>
                                      <TableCell><SeverityBadge severity={first.severity} /></TableCell>
                                      <TableCell><FindingStatusBadge status={first.status} /></TableCell>
                                      <TableCell className="text-muted-foreground">{relativeTime(first.lastDetectedAt)}</TableCell>
                                      <TableCell>
                                        <FindingRefs finding={first} />
                                      </TableCell>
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
                                                <span className="block font-mono text-[11px] text-muted-foreground">{f.location}</span>
                                              ) : null}
                                              {f.remediation ? (
                                                <span className="block text-xs text-emerald-600 dark:text-emerald-400">{f.remediation}</span>
                                              ) : null}
                                            </TableCell>
                                            <TableCell><SeverityBadge severity={f.severity} /></TableCell>
                                            <TableCell><FindingStatusBadge status={f.status} /></TableCell>
                                            <TableCell className="text-muted-foreground">{relativeTime(f.lastDetectedAt)}</TableCell>
                                            <TableCell><FindingRefs finding={f} /></TableCell>
                                          </TableRow>
                                        ))
                                      : null}
                                  </>
                                );
                              })
                            : cveFindings.map((f) => (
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
                                      <span className="block font-mono text-[11px] text-muted-foreground">{f.location}</span>
                                    ) : null}
                                    {f.remediation ? (
                                      <span className="block text-xs text-emerald-600 dark:text-emerald-400">{f.remediation}</span>
                                    ) : null}
                                  </TableCell>
                                  <TableCell><SeverityBadge severity={f.severity} /></TableCell>
                                  <TableCell><FindingStatusBadge status={f.status} /></TableCell>
                                  <TableCell className="text-muted-foreground">{relativeTime(f.lastDetectedAt)}</TableCell>
                                  <TableCell><FindingRefs finding={f} /></TableCell>
                                </TableRow>
                              ))}
                        </TableBody>
                      </Table>
                    </div>
                    <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
                      <span className="flex items-center gap-2 text-sm text-muted-foreground">
                        Page {page + 1} of {pageCount} · {total} total
                        <Select value={String(pageSize)} onValueChange={(v) => { setPageSize(Number(v)); setPage(0); }}>
                          <SelectTrigger className="h-7 w-20 text-xs" aria-label="CVE findings per page">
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
              </section>

              {/* ---- Technologies ---- */}
              <section aria-label="Detected technologies">
                <div className="mb-2 flex flex-wrap items-center gap-2">
                  <h2 className="text-base font-semibold">
                    Detected technologies ({filteredTechs.length}
                    {filteredTechs.length !== technologies.length ? ` of ${technologies.length}` : ""})
                  </h2>
                  <div className="relative ml-auto w-52">
                    <Search className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" aria-hidden />
                    <Input
                      value={techQuery}
                      onChange={(e) => setTechQuery(e.target.value)}
                      placeholder="Filter technologies…"
                      aria-label="Filter technologies"
                      className="h-8 pl-8 text-xs"
                    />
                  </div>
                </div>
                {techReq.loading && !techReq.data && !result ? (
                  <LoadingState label="Loading technologies…" />
                ) : techReq.error ? (
                  <ErrorState error={techReq.error} onRetry={() => void techReq.refetch()} />
                ) : filteredTechs.length === 0 ? (
                  <p className="rounded-md border border-dashed px-4 py-6 text-center text-sm text-muted-foreground">
                    {technologies.length === 0
                      ? "No technologies detected yet. Run Discovery or Web checks first — fingerprinting (server, PHP, WordPress, jQuery, Next.js, …) populates this list, then check for CVEs."
                      : "No technologies match this filter."}
                  </p>
                ) : (
                  <div className="panel overflow-hidden">
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>Technology</TableHead>
                          <TableHead>Version</TableHead>
                          <TableHead>Ecosystem / CPE</TableHead>
                          <TableHead className="text-right">Assets</TableHead>
                          <TableHead className="text-right">CVE findings</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {filteredTechs.map((t) => (
                          <TableRow key={t.slug}>
                            <TableCell>
                              <span className="font-medium">{t.name}</span>
                              <span className="ml-1.5 text-xs text-muted-foreground">{t.category}</span>
                              <span className="block text-[11px] text-muted-foreground">{t.evidence[0] ?? ""}</span>
                            </TableCell>
                            <TableCell className="font-mono text-xs">{t.version ?? "—"}</TableCell>
                            <TableCell className="max-w-56 truncate font-mono text-[11px] text-muted-foreground" title={t.cpe ?? undefined}>
                              {t.ecosystem ? `${t.ecosystem}${t.package ? ` · ${t.package}` : ""}` : t.cpe ?? "—"}
                            </TableCell>
                            <TableCell className="text-right">{t.assetCount}</TableCell>
                            <TableCell className="text-right">
                              {t.findingCount > 0 ? (
                                <Badge variant="destructive">{t.findingCount}</Badge>
                              ) : (
                                <span className="text-xs text-muted-foreground">—</span>
                              )}
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </div>
                )}
              </section>
            </div>

            <aside className="space-y-4">
              <section className="panel px-4 py-3" aria-label="NVD API key">
                <h2 className="mb-1 flex items-center gap-2 text-sm font-semibold">
                  <KeyRound className="h-4 w-4" aria-hidden /> NVD API key (optional)
                </h2>
                <p className="text-xs leading-relaxed text-muted-foreground">
                  Without a key NVD allows ~5 requests/30s (we pace automatically).
                  A free key raises limits; stored locally only, never logged.
                  Also honors <code className="font-mono">NVD_API_KEY</code>.
                </p>
                {keyStatus?.saved ? (
                  <p className="mt-2 flex flex-wrap items-center gap-2 text-xs" role="status">
                    <Badge variant="success">Key saved</Badge>
                    <span className="font-mono text-muted-foreground">{keyStatus.masked}</span>
                    <span className="text-muted-foreground">via {keyStatus.source}</span>
                  </p>
                ) : keyStatusReq.loading ? (
                  <p className="mt-2 flex items-center gap-1.5 text-xs text-muted-foreground">
                    <Loader2 className="h-3 w-3 animate-spin" aria-hidden /> Checking saved key…
                  </p>
                ) : (
                  <p className="mt-2 text-xs text-muted-foreground" role="status">
                    No key saved — lookups pace at the public rate limit.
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

              <section className="panel px-4 py-3 text-xs leading-relaxed text-muted-foreground" aria-label="How matching works">
                <h2 className="mb-1 text-sm font-semibold text-foreground">How matching works</h2>
                <p>
                  OSV.dev batch-queries ecosystem packages (npm/PyPI/Maven/Go/…) with the
                  detected version; NVD matches CPE 2.3 names for versioned products
                  (servers, PHP, CMS). Results deduplicate by fingerprint and link to the
                  asset carrying the technology. Unversioned techs can only match via OSV
                  package queries — check the version column above.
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
        onChanged={() => { void findingsReq.refetch(); void facetsReq.refetch(); void techReq.refetch(); }}
      />
    </div>
  );
}

function FindingRefs({ finding }: { finding: Finding }) {
  if (finding.externalRefs.length === 0) {
    return <span className="text-xs text-muted-foreground">—</span>;
  }
  return (
    <div className="flex justify-end gap-1">
      {finding.externalRefs.slice(0, 2).map((ref) => (
        <a
          key={ref}
          href={ref}
          target="_blank"
          rel="noreferrer"
          className="inline-flex items-center gap-1 text-xs text-primary hover:underline"
          aria-label={`Open advisory ${ref}`}
          onClick={(e) => e.stopPropagation()}
        >
          <ExternalLink className="h-3 w-3" aria-hidden /> CVE
        </a>
      ))}
      {finding.externalRefs.length > 2 ? (
        <span className="text-xs text-muted-foreground">+{finding.externalRefs.length - 2}</span>
      ) : null}
    </div>
  );
}
