import { useMemo, useState } from "react";
import { Play, Radar, Square } from "lucide-react";

import { useApp } from "@/context/AppContext";
import { useToast } from "@/context/ToastContext";
import { useAsync } from "@/lib/hooks";
import * as api from "@/lib/api/client";
import type { Scan, ScanStage } from "@/lib/api/types";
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
import { formatDateTime, relativeTime } from "@/lib/utils";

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
  const [projectId, setProjectId] = useState("");
  const [startOpen, setStartOpen] = useState(false);
  const [expandedScan, setExpandedScan] = useState<string | null>(null);
  const [stagesByScan, setStagesByScan] = useState<Record<string, ScanStage[]>>({});

  const effectiveProjectId = projectId || activeProjects[0]?.id || "";
  const project = app.projects.find((p) => p.id === effectiveProjectId);

  const { data, error, loading, refetch } = useAsync(
    async () => {
      if (!profileId || !effectiveProjectId) return null;
      return api.listScans(profileId, effectiveProjectId, 50, 0);
    },
    [profileId, effectiveProjectId],
  );

  const scans = data?.[0] ?? [];

  const toggleStages = async (scan: Scan) => {
    if (!profileId) return;
    if (expandedScan === scan.id) {
      setExpandedScan(null);
      return;
    }
    setExpandedScan(scan.id);
    if (!stagesByScan[scan.id]) {
      try {
        const stages = await api.getScanStages(profileId, scan.id);
        setStagesByScan((prev) => ({ ...prev, [scan.id]: stages }));
      } catch (e) {
        toast.error("Could not load stages", toApiError(e).message);
      }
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
              onChange={setProjectId}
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
          {scans.map((scan) => (
            <div key={scan.id} className="rounded-lg border bg-card">
              <div className="flex flex-wrap items-center gap-2 px-4 py-3">
                <Badge
                  variant={
                    scan.status === "completed"
                      ? "success"
                      : scan.status === "failed" || scan.status === "completed_with_errors"
                        ? "destructive"
                        : scan.status === "cancelled"
                          ? "secondary"
                          : "outline"
                  }
                >
                  {SCAN_STATUS_LABELS[scan.status] ?? scan.status}
                </Badge>
                <span className="text-sm font-medium">
                  {String(scan.profileSnapshot.label ?? scan.profileSnapshot.name ?? "Scan")}
                </span>
                <span className="font-mono text-xs text-muted-foreground">
                  corr {scan.correlationId.slice(0, 8)}…
                </span>
                {scan.scopeRevision != null ? (
                  <Badge variant="outline">scope r{scan.scopeRevision}</Badge>
                ) : null}
                <span className="ml-auto text-xs text-muted-foreground">
                  {formatDateTime(scan.startedAt ?? scan.createdAt)} · {relativeTime(scan.createdAt)}
                </span>
                {isActive(scan.status) ? (
                  <Button variant="destructive" size="sm" onClick={() => void handleCancel(scan.id)}>
                    <Square className="h-3.5 w-3.5" /> Cancel
                  </Button>
                ) : null}
                <Button variant="ghost" size="sm" onClick={() => void toggleStages(scan)}>
                  {expandedScan === scan.id ? "Hide stages" : "Stages"}
                </Button>
              </div>
              <div className="flex flex-wrap gap-3 border-t px-4 py-2 text-xs text-muted-foreground">
                <span>Observations: <strong className="text-foreground">{String(scan.summary.observations ?? 0)}</strong></span>
                <span>Findings: <strong className="text-foreground">{String(scan.summary.findings ?? 0)}</strong></span>
                <span>New findings: <strong className="text-foreground">{String(scan.summary.new_findings ?? 0)}</strong></span>
                {scan.errorDetails ? <span className="text-destructive">{scan.errorDetails}</span> : null}
              </div>
              {expandedScan === scan.id ? (
                <div className="border-t px-4 py-3">
                  {!stagesByScan[scan.id] ? (
                    <LoadingState label="Loading stages…" />
                  ) : stagesByScan[scan.id].length === 0 ? (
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
                        {stagesByScan[scan.id].map((stage) => (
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
                              {stage.errorDetails
                                ? <span className="text-destructive">{stage.errorDetails}</span>
                                : JSON.stringify(stage.details)}
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  )}
                </div>
              ) : null}
              {expandedScan === scan.id && profileId ? (
                <div className="border-t px-4 py-3">
                  <ScanLogTail profileId={profileId} scanId={scan.id} />
                </div>
              ) : null}
            </div>
          ))}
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
