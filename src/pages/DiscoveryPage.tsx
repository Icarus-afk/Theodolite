import { useEffect, useMemo, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { listen } from "@tauri-apps/api/event";
import { ChevronDown, ChevronRight, Loader2, Play, Radar, Square } from "lucide-react";

import { useApp } from "@/context/AppContext";
import { useToast } from "@/context/ToastContext";
import { useAsync, useNowTick } from "@/lib/hooks";
import * as api from "@/lib/api/client";
import type { Scan, ScanProgressEvent, ScanStage } from "@/lib/api/types";
import { toApiError } from "@/lib/api/types";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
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
import { StartScanDialog } from "@/components/dialogs/StartScanDialog";
import { ScanLogTail } from "@/components/patterns/ScanLogTail";
import { SCAN_STATUS_LABELS } from "@/components/labels";
import { cn, formatDateTime, relativeTime } from "@/lib/utils";

const STAGE_LABELS: Record<string, string> = {
  subdomain_passive: "Passive subdomains",
  dns_resolve: "DNS resolution",
  http_probe: "HTTP probing",
  web_checks: "Web checks",
  tls_inspect: "TLS inspection",
  port_scan: "Port scan",
  crawl: "Crawl",
  template_checks: "Template checks",
};

export function DiscoveryPage() {
  const app = useApp();
  const toast = useToast();
  const profileId = app.activeProfile?.id;
  const activeProjects = useMemo(
    () => app.projects.filter((p) => p.status === "active"),
    [app.projects],
  );
  const [searchParams] = useSearchParams();
  const [projectId, setProjectId] = useState(() => searchParams.get("project") ?? "");
  // Deep-linked project wins once; global context otherwise.
  useEffect(() => { const dp = searchParams.get("project"); if (dp) app.setActiveProjectId(dp); // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  const [startOpen, setStartOpen] = useState(false);
  const [expandedScan, setExpandedScan] = useState<string | null>(null);
  const [stagesByScan, setStagesByScan] = useState<Record<string, ScanStage[]>>({});

  const effectiveProjectId = projectId || app.activeProject?.id || "";
  const project = app.projects.find((p) => p.id === effectiveProjectId);

  const { data, error, loading, refetch } = useAsync(
    async () => {
      if (!profileId || !effectiveProjectId) return null;
      return api.listScans(profileId, effectiveProjectId, 50, 0);
    },
    [profileId, effectiveProjectId],
  );

  const scans = data?.[0] ?? [];
  const refetchRef = useRef(refetch);
  refetchRef.current = refetch;
  const expandedScanRef = useRef<string | null>(null);
  expandedScanRef.current = expandedScan;
  const stagesFetchRef = useRef<Map<string, string>>(new Map());

  const fetchStages = async (scanId: string) => {
    if (!profileId) return;
    try {
      const stages = await api.getScanStages(profileId, scanId);
      setStagesByScan((prev) => ({ ...prev, [scanId]: stages }));
    } catch {
      /* poll/event retry will recover; initial open surfaces errors */
    }
  };

  // Silent live refresh (no visible strip — the log tail is the display):
  // refetch scan list on log/stage-terminal events, refresh the expanded
  // stage table on any event for that scan, and poll every 3s while active.
  useEffect(() => {
    let unlisten: (() => void) | undefined;
    let mounted = true;
    (async () => {
      try {
        const fn = await listen<ScanProgressEvent>("scan-progress", (event) => {
          if (!mounted) return;
          const p = event.payload;
          const terminal =
            p.status === "completed" ||
            p.status === "completed_with_errors" ||
            p.status === "failed" ||
            p.status === "cancelled";
          if (p.stageKey === "scan" || p.status === "log" || terminal) {
            void refetchRef.current();
          }
          if (expandedScanRef.current === p.scanId && (p.status === "log" || terminal || p.status === "running")) {
            void fetchStages(p.scanId);
          }
        });
        unlisten = fn;
      } catch {
        /* non-Tauri preview: polling below still applies */
      }
    })();
    return () => {
      mounted = false;
      unlisten?.();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [profileId]);

  const hasActiveScan = scans.some((sc) =>
    ["running", "queued", "cancelling", "awaiting_confirmation"].includes(sc.status),
  );
  useEffect(() => {
    if (!hasActiveScan) return;
    const id = window.setInterval(() => void refetchRef.current(), 3000);
    return () => window.clearInterval(id);
  }, [hasActiveScan]);

  // Keep the expanded stage table fresh: whenever the scan list refetch
  // delivers a newer updatedAt for the expanded scan, reload its stages.
  // Fall back to a 5s poll while the scan is active.
  const expandedScanObj = expandedScan ? scans.find((s) => s.id === expandedScan) : undefined;
  const expandedUpdatedAt = expandedScanObj?.updatedAt;
  useEffect(() => {
    if (!expandedScan || !expandedUpdatedAt) return;
    if (stagesFetchRef.current.get(expandedScan) === expandedUpdatedAt) return;
    stagesFetchRef.current.set(expandedScan, expandedUpdatedAt);
    void fetchStages(expandedScan);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [expandedScan, expandedUpdatedAt]);

  useEffect(() => {
    if (!expandedScan || !expandedScanObj) return;
    if (!["running", "queued", "cancelling", "awaiting_confirmation"].includes(expandedScanObj.status)) return;
    const id = window.setInterval(() => void fetchStages(expandedScan), 5000);
    return () => window.clearInterval(id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [expandedScan, expandedScanObj?.status]);

  // Tick every second so elapsed/relative times stay fresh ("2m ago" → "3m ago").
  useNowTick(1000);

  // Deep link: ?scan=<id> expands that scan once it appears in the list.
  const deepLinkScan = searchParams.get("scan");
  useEffect(() => {
    if (!deepLinkScan || expandedScan) return;
    const target = scans.find((s) => s.id === deepLinkScan);
    if (target) void toggleStages(target);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [deepLinkScan, scans.map((s) => s.id).join(",")]);

  const toggleStages = async (scan: Scan) => {
    if (!profileId) return;
    if (expandedScan === scan.id) {
      setExpandedScan(null);
      return;
    }
    setExpandedScan(scan.id);
    stagesFetchRef.current.delete(scan.id);
    try {
      const stages = await api.getScanStages(profileId, scan.id);
      setStagesByScan((prev) => ({ ...prev, [scan.id]: stages }));
      stagesFetchRef.current.set(scan.id, scan.updatedAt);
    } catch (e) {
      toast.error("Could not load stages", toApiError(e).message);
    }
  };

  const handleCancel = async (scanId: string) => {
    if (!profileId) return;
    try {
      await api.cancelScan(profileId, scanId);
      toast.success("Cancellation requested");
      void refetch();
    } catch (e) {
      toast.error("Could not cancel scan", toApiError(e).message);
    }
  };

  const isActive = (status: string) =>
    ["running", "queued", "cancelling", "awaiting_confirmation"].includes(status);

  return (
    <div className="page-shell">
      <PageHeader
        title="Discovery"
        description="Passive subdomain enumeration, DNS, HTTP probing, TLS, ports, and crawling — each stage scope-gated before any packet is sent. Out-of-scope hosts are recorded as skipped, never contacted."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <ProjectPicker
              projects={activeProjects}
              value={effectiveProjectId}
              onChange={(id) => { setProjectId(id); app.setActiveProjectId(id); }}
            />
            <Button
              size="sm"
              onClick={() => setStartOpen(true)}
              disabled={!effectiveProjectId}
            >
              <Play className="h-4 w-4" /> Run discovery
            </Button>
          </div>
        }
      />

      {!profileId ? (
        <EmptyState title="No profile selected" description="Create a profile first." />
      ) : activeProjects.length === 0 ? (
        <EmptyState
          icon={<Radar className="h-8 w-8" aria-hidden />}
          title="No active projects"
          description="Create a project and define its authorized scope, then run discovery."
        />
      ) : error ? (
        <ErrorState error={error} onRetry={() => void refetch()} />
      ) : loading && !data ? (
        <LoadingState label="Loading scans…" />
      ) : scans.length === 0 ? (
        <EmptyState
          icon={<Radar className="h-8 w-8" aria-hidden />}
          title="No discovery runs yet"
          description="Run Passive Discovery (subdomains + DNS) or a full Standard Domain Assessment. Results are normalized into the asset inventory; failed stages preserve earlier partial results."
          action={
            <Button onClick={() => setStartOpen(true)}>
              <Play className="h-4 w-4" /> Run discovery
            </Button>
          }
        />
      ) : (
        <div className="space-y-3">
          <p className="text-xs text-muted-foreground" role="status">
            {scans.length} run(s) · {scans.reduce((a, s) => a + num(s.summary.observations), 0).toLocaleString()} observations ·{" "}
            {scans.reduce((a, s) => a + num(s.summary.findings), 0).toLocaleString()} findings
            {hasActiveScan ? " · a scan is running" : ""}
          </p>
          <div className="panel overflow-hidden">
            {scans.map((scan, i) => (
              <ScanRow
                key={scan.id}
                scan={scan}
                expanded={expandedScan === scan.id}
                onToggle={() => void toggleStages(scan)}
                onCancel={() => void handleCancel(scan.id)}
                isActive={isActive(scan.status)}
                stages={stagesByScan[scan.id]}
                profileId={profileId}
                last={i === scans.length - 1}
              />
            ))}
          </div>
        </div>
      )}

      {profileId && effectiveProjectId ? (
        <StartScanDialog
          open={startOpen}
          onOpenChange={setStartOpen}
          profileId={profileId}
          projectId={effectiveProjectId}
          projectName={project?.name}
          onStarted={() => {
            void refetch();
          }}
        />
      ) : null}
    </div>
  );
}


function num(v: unknown): number {
  return typeof v === "number" ? v : 0;
}

function ScanRow({
  scan,
  expanded,
  onToggle,
  onCancel,
  isActive,
  stages,
  profileId,
  last,
}: {
  scan: Scan;
  expanded: boolean;
  onToggle: () => void;
  onCancel: () => void;
  isActive: boolean;
  stages?: ScanStage[];
  profileId?: string;
  last: boolean;
}) {
  const name = String(scan.profileSnapshot.label ?? scan.profileSnapshot.name ?? "Scan");
  const stageKeys = Array.isArray(scan.summary.stages)
    ? (scan.summary.stages as string[])
    : [];
  const obs = num(scan.summary.observations);
  const finds = num(scan.summary.findings);
  const newFinds = num(scan.summary.newFindings ?? scan.summary.new_findings);
  const statusDot =
    scan.status === "completed"
      ? "bg-emerald-500"
      : scan.status === "failed" || scan.status === "completed_with_errors"
        ? "bg-destructive"
        : scan.status === "cancelled"
          ? "bg-muted-foreground"
          : "bg-amber-500";
  return (
    <div className={last ? "" : "border-b border-border/60"}>
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-3">
        <span className={cn("h-2 w-2 shrink-0 rounded-full", statusDot)} aria-hidden />
        <span className="sr-only">{SCAN_STATUS_LABELS[scan.status] ?? scan.status}</span>
        <button
          type="button"
          className="flex min-w-0 items-center gap-1.5 text-left"
          onClick={onToggle}
          aria-expanded={expanded}
          aria-label={`${expanded ? "Hide" : "Show"} stages and log for ${name}`}
        >
          {expanded ? (
            <ChevronDown className="h-4 w-4 shrink-0 text-muted-foreground" aria-hidden />
          ) : (
            <ChevronRight className="h-4 w-4 shrink-0 text-muted-foreground" aria-hidden />
          )}
          <span className="truncate text-sm font-medium">{name}</span>
          <Badge variant="secondary" className="shrink-0 text-[11px]">
            {SCAN_STATUS_LABELS[scan.status] ?? scan.status}
          </Badge>
        </button>
        <span className="font-mono text-xs text-muted-foreground">
          corr {scan.correlationId.slice(0, 8)}…
        </span>
        {scan.scopeRevision != null ? (
          <span className="text-xs text-muted-foreground">scope r{scan.scopeRevision}</span>
        ) : null}
        <span className="text-xs text-muted-foreground">
          {formatDateTime(scan.startedAt ?? scan.createdAt)}
          {isActive && scan.startedAt
            ? <> · running {elapsedLabel(scan.startedAt)}</>
            : <> · {relativeTime(scan.createdAt)}</>}
        </span>
        <span className="ml-auto flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
          <span><strong className="font-semibold text-foreground">{obs.toLocaleString()}</strong> obs</span>
          <span><strong className="font-semibold text-foreground">{finds.toLocaleString()}</strong> findings</span>
          {newFinds > 0 ? (
            <span className="text-emerald-600 dark:text-emerald-400"><strong>{newFinds}</strong> new</span>
          ) : null}
        </span>
        {scan.status === "cancelling" ? (
          <span className="flex items-center gap-1.5 text-xs text-muted-foreground" role="status">
            <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden /> Cancelling…
          </span>
        ) : ["running", "queued", "awaiting_confirmation"].includes(scan.status) ? (
          <Button variant="destructive" size="sm" className="h-7 px-2 text-xs" onClick={onCancel}>
            <Square className="h-3 w-3" /> Cancel
          </Button>
        ) : null}
      </div>

      {stageKeys.length > 0 ? (
        <div className="px-4 pb-3 pl-11">
          <StageDots stageKeys={stageKeys} stages={stages} scanStatus={scan.status} />
        </div>
      ) : null}

      {scan.errorDetails ? (
        <p className="border-t border-border/60 px-4 py-2 text-xs text-destructive" role="alert">{scan.errorDetails}</p>
      ) : null}

      {expanded ? (
        <div className="space-y-3 border-t border-border/60 bg-muted/20 px-4 py-3">
          {!stages ? (
            <LoadingState label="Loading stages…" />
          ) : stages.length === 0 ? (
            <p className="text-sm text-muted-foreground">No stage records for this scan.</p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Stage</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead>Details</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {stages.map((stage) => (
                  <TableRow key={stage.id}>
                    <TableCell className="font-medium">
                      {STAGE_LABELS[stage.stageKey] ?? stage.stageKey}
                    </TableCell>
                    <TableCell>
                      <Badge variant={stage.status === "failed" ? "destructive" : stage.status === "completed" ? "success" : "secondary"}>
                        {stage.status.replace(/_/g, " ")}
                      </Badge>
                    </TableCell>
                    <TableCell className="text-xs text-muted-foreground">
                      {stage.errorDetails ? (
                        <span className="text-destructive">{stage.errorDetails}</span>
                      ) : (
                        <StageDetailSummary details={stage.details} />
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
          {profileId ? <ScanLogTail profileId={profileId} scanId={scan.id} /> : null}
        </div>
      ) : null}
    </div>
  );
}

function StageDots({
  stageKeys,
  stages,
  scanStatus,
}: {
  stageKeys: string[];
  stages?: ScanStage[];
  scanStatus: string;
}) {
  const byKey = new Map((stages ?? []).map((s) => [s.stageKey, s.status] as const));
  const done = stageKeys.filter((k) => {
    const st = byKey.get(k);
    return st === "completed" || st === "completed_with_errors" || st === "failed" || st === "skipped" || st === "cancelled";
  }).length;
  const runningKey = stageKeys.find((k) => byKey.get(k) === "running");
  return (
    <div className="flex flex-wrap items-center gap-1.5" aria-label="Scan stages">
      {stageKeys.map((k) => {
        const st = byKey.get(k) ?? (scanStatus === "completed" ? "completed" : "queued");
        const dot =
          st === "completed" || st === "completed_with_errors"
            ? "bg-emerald-500"
            : st === "failed"
              ? "bg-destructive"
              : st === "running"
                ? "bg-amber-500 animate-pulse"
                : st === "cancelled" || st === "skipped"
                  ? "bg-muted-foreground/50"
                  : "bg-muted-foreground/30";
        return (
          <span
            key={k}
            className={cn("h-2 w-2 rounded-full", dot)}
            title={`${STAGE_LABELS[k] ?? k}: ${st.replace(/_/g, " ")}`}
          />
        );
      })}
      <span className="ml-1 text-[11px] text-muted-foreground">
        {runningKey
          ? `Running ${STAGE_LABELS[runningKey] ?? runningKey}`
          : scanStatus === "completed"
            ? "Complete"
            : `${done}/${stageKeys.length} stages`}
      </span>
    </div>
  );
}

function elapsedLabel(startedIso: string): string {
  const secs = Math.max(0, Math.floor((Date.now() - new Date(startedIso).getTime()) / 1000));
  if (secs < 60) return `${secs}s`;
  const mins = Math.floor(secs / 60);
  return `${mins}m ${secs % 60}s`;
}

function StageDetailSummary({ details }: { details: Record<string, unknown> }) {
  const obs = typeof details.observations === "number" ? details.observations : null;
  const finds = typeof details.findings === "number" ? details.findings : null;
  const notes = Array.isArray(details.notes)
    ? (details.notes as unknown[]).filter((n): n is string => typeof n === "string")
    : [];
  if (obs === null && notes.length === 0) {
    return <span className="text-muted-foreground">—</span>;
  }
  return (
    <span>
      {obs !== null ? <>{obs} observation(s)</> : null}
      {finds !== null ? <> · {finds} finding(s)</> : null}
      {notes.length > 0 ? (
        <span className="mt-0.5 block text-[11px]">
          {notes.slice(0, 3).join(" · ")}
          {notes.length > 3 ? ` (+${notes.length - 3} more in log)` : ""}
        </span>
      ) : null}
    </span>
  );
}
