import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { AlertTriangle, FolderKanban, Plus, Users, Wrench } from "lucide-react";

import { useApp } from "@/context/AppContext";
import { useToast } from "@/context/ToastContext";
import { useAsync, useScanLiveRefresh } from "@/lib/hooks";
import * as api from "@/lib/api/client";
import { toApiError } from "@/lib/api/types";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { PageHeader } from "@/components/patterns/PageHeader";
import { EmptyState, ErrorState, LoadingState } from "@/components/patterns/states";
import { CreateWorkspaceDialog } from "@/components/dialogs/CreateWorkspaceDialog";
import { CreateProjectDialog } from "@/components/dialogs/CreateProjectDialog";
import { SCAN_STATUS_LABELS } from "@/components/labels";
import { formatDateTime, relativeTime } from "@/lib/utils";
import { Meter } from "@/components/patterns/charts";
import { SeverityBadge } from "@/components/patterns/SeverityBadge";
import { FindingPreviewModal } from "@/components/patterns/FindingPreviewModal";

/**
 * Overview (workspace-scoped): posture for the active workspace/project.
 *
 * Deliberately no "Workspaces: 1 / Projects: N" stat cards — when scoped,
 * those numbers are constant noise. The page answers, in order:
 * 1. What scope am I looking at? (workspace + project chips)
 * 2. What needs attention right now? (new critical/high + failed scans + tools)
 * 3. What's the posture? (findings by severity/status, assets, scans)
 * 4. What happened recently? (scans + activity)
 */

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "informational"] as const;

export function OverviewPage() {
  const app = useApp();
  const toast = useToast();
  const profileId = app.activeProfile?.id;
  const [workspaceOpen, setWorkspaceOpen] = useState(false);
  const [projectOpen, setProjectOpen] = useState(false);
  const [previewId, setPreviewId] = useState<string | null>(null);

  const workspaceId = app.activeWorkspaceId === "__all__" ? null : app.activeWorkspaceId;
  const workspaceName =
    app.activeWorkspaceId === "__all__"
      ? "All workspaces"
      : (app.workspaces.find((w) => w.id === app.activeWorkspaceId)?.name ?? "Workspace");
  const projectId = app.activeProject?.id ?? null;

  const { data, error, loading, refetch } = useAsync(
    async () => {
      if (!profileId) return null;
      return api.getOverview(profileId, projectId, workspaceId);
    },
    [profileId, projectId, workspaceId],
  );

  const queueReq = useAsync(
    async () => {
      if (!profileId || !app.selectionReady || !projectId) return null;
      const [crit, high] = await Promise.all([
        api.listFindings(profileId, {
          projectId,
          severity: "critical",
          status: "new",
          limit: 10,
          offset: 0,
        }),
        api.listFindings(profileId, {
          projectId,
          severity: "high",
          status: "new",
          limit: 10,
          offset: 0,
        }),
      ]);
      return [...crit[0], ...high[0]];
    },
    [profileId, projectId, app.selectionReady],
  );

  useScanLiveRefresh(async () => {
    await Promise.all([refetch(), queueReq.refetch()]);
  }, false);

  // Keep counts fresh while on the page (scan events handled above).
  useEffect(() => {
    const id = window.setInterval(() => void refetch(), 30000);
    return () => window.clearInterval(id);
  }, [refetch]);

  const counts = data?.counts;
  const queue = queueReq.data ?? [];
  const hasAttention =
    queue.length > 0 ||
    (counts?.failedScanCount ?? 0) > 0 ||
    (data?.toolsNeedingAttention ?? 0) > 0;

  return (
    <div className="page-shell">
      <PageHeader
        title="Overview"
        description={
          projectId
            ? `Posture for ${app.activeProject?.name ?? "project"} in ${workspaceName}.`
            : `Posture for ${workspaceName}. Pick a project in the topbar to narrow further.`
        }
        actions={
          <>
            <Button variant="outline" size="sm" onClick={() => setWorkspaceOpen(true)}>
              <Users className="h-4 w-4" /> Workspace
            </Button>
            <Button
              size="sm"
              onClick={() => setProjectOpen(true)}
              disabled={app.workspaces.length === 0}
              title={app.workspaces.length === 0 ? "Create a workspace first" : undefined}
            >
              <Plus className="h-4 w-4" /> Project
            </Button>
          </>
        }
      />

      {/* Scope strip: what you're looking at (replaces count cards) */}
      <div className="mb-4 flex flex-wrap items-center gap-2 text-xs" role="status" aria-label="Current scope">
        <span className="rounded-md border bg-card px-2.5 py-1.5">
          <span className="text-muted-foreground">Workspace </span>
          <strong className="font-semibold">{workspaceName}</strong>
        </span>
        <span className="rounded-md border bg-card px-2.5 py-1.5">
          <span className="text-muted-foreground">Project </span>
          <strong className="font-semibold">{app.activeProject?.name ?? "—"}</strong>
        </span>
        <span className="text-muted-foreground">Change scope in the topbar.</span>
        {counts ? (
          <span className="ml-auto text-muted-foreground">
            {counts.assetCount.toLocaleString()} assets · {counts.scanCount.toLocaleString()} scans ·{" "}
            {counts.findingsTotal.toLocaleString()} findings
          </span>
        ) : null}
      </div>

      {error ? (
        <ErrorState error={error} onRetry={() => void refetch()} />
      ) : loading && !data ? (
        <LoadingState label="Loading overview…" />
      ) : !profileId ? (
        <EmptyState title="No profile selected" description="Create a local profile to start. Theodolite stores everything on this machine — no account, no cloud." />
      ) : app.workspaces.length === 0 ? (
        <EmptyState
          icon={<FolderKanban className="h-8 w-8" aria-hidden />}
          title="No workspaces yet"
          description="A workspace groups projects. Create one, add a project, define its authorized scope — then Discovery sources everything else."
          action={
            <div className="flex gap-2">
              <Button onClick={() => setWorkspaceOpen(true)}>
                <Users className="h-4 w-4" /> Create workspace
              </Button>
            </div>
          }
        />
      ) : app.scopedActiveProjects.length === 0 && app.projects.filter((p) => p.workspaceId === app.activeWorkspaceId).length === 0 ? (
        <EmptyState
          icon={<FolderKanban className="h-8 w-8" aria-hidden />}
          title={`No projects in ${workspaceName}`}
          description="This workspace has no projects yet. Create one and define its authorized scope."
          action={
            <Button onClick={() => setProjectOpen(true)}>
              <Plus className="h-4 w-4" /> Create project
            </Button>
          }
        />
      ) : (
        <div className="space-y-4">
          {/* 1 — Needs attention */}
          <section className="panel px-4 py-3" aria-label="Needs attention">
            <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
              <h2 className="section-title">
                Needs attention
                {!hasAttention ? (
                  <span className="ml-2 text-xs font-normal text-muted-foreground">all clear</span>
                ) : null}
              </h2>
              <Link to="/vulnerabilities" className="text-sm font-medium text-primary hover:underline">
                Open triage queue
              </Link>
            </div>
            {queueReq.loading && !queueReq.data ? (
              <p className="text-sm text-muted-foreground">Loading attention queue…</p>
            ) : queue.length > 0 ? (
              <ul className="divide-y divide-border/60">
                {queue.slice(0, 8).map((f) => (
                  <li key={f.id}>
                    <button
                      type="button"
                      className="flex w-full flex-wrap items-center gap-2 py-2 text-left text-sm hover:bg-accent/60"
                      onClick={() => setPreviewId(f.id)}
                    >
                      <SeverityBadge severity={f.severity} />
                      <span className="min-w-0 flex-1 truncate font-medium">{f.title}</span>
                      <span className="hidden max-w-56 truncate font-mono text-xs text-muted-foreground sm:block">{f.location ?? ""}</span>
                      <span className="text-xs text-muted-foreground">{relativeTime(f.lastDetectedAt)}</span>
                    </button>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-sm text-muted-foreground">
                No new critical/high findings. New scanner output lands here for triage.
              </p>
            )}
            {(counts?.failedScanCount ?? 0) > 0 || (data?.toolsNeedingAttention ?? 0) > 0 ? (
              <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 border-t border-border/60 pt-2 text-xs">
                {(counts?.failedScanCount ?? 0) > 0 ? (
                  <span className="flex items-center gap-1.5 text-destructive">
                    <AlertTriangle className="h-3.5 w-3.5" aria-hidden />
                    {counts?.failedScanCount} scan(s) failed or partial.{" "}
                    <Link to="/discovery" className="font-medium underline hover:no-underline">Review</Link>
                  </span>
                ) : null}
                {(data?.toolsNeedingAttention ?? 0) > 0 ? (
                  <span className="flex items-center gap-1.5 text-muted-foreground">
                    <Wrench className="h-3.5 w-3.5" aria-hidden />
                    {data?.toolsNeedingAttention} tool(s) need attention.{" "}
                    <Link to="/tools" className="font-medium text-primary hover:underline">Tool Manager</Link>
                  </span>
                ) : null}
              </div>
            ) : null}
          </section>

          {/* 2 — Posture: severity + status, no donut */}
          <div className="grid gap-4 lg:grid-cols-2">
            <section className="panel px-4 py-3" aria-label="Findings posture">
              <div className="mb-1 flex items-baseline justify-between gap-2">
                <h2 className="section-title">Findings</h2>
                <span className="text-xs text-muted-foreground">
                  {counts ? `${counts.findingsTotal.toLocaleString()} total` : "—"}
                </span>
              </div>
              {counts && counts.findingsTotal > 0 ? (
                <>
                  <div className="divide-y divide-border/60">
                    {SEVERITY_ORDER.map((sev) => {
                      const n = counts.findingsBySeverity[sev];
                      return (
                        <div key={sev} className="flex items-center justify-between py-1.5 text-sm">
                          <SeverityBadge severity={sev} />
                          <span className="font-medium tabular-nums">{n.toLocaleString()}</span>
                        </div>
                      );
                    })}
                  </div>
                  <div className="mt-3 space-y-1.5 border-t border-border/60 pt-3">
                    <p className="stat-label">By status</p>
                    <Meter label="New" value={counts.findingsByStatus.new} max={counts.findingsTotal} />
                    <Meter label="Confirmed" value={counts.findingsByStatus.confirmed} max={counts.findingsTotal} />
                    <Meter label="Reopened" value={counts.findingsByStatus.reopened} max={counts.findingsTotal} />
                    <Meter label="Fixed" value={counts.findingsByStatus.fixed} max={counts.findingsTotal} />
                  </div>
                </>
              ) : (
                <p className="py-4 text-sm text-muted-foreground">
                  No findings yet in this scope. Run Discovery — unverified scanner output appears here for triage.
                </p>
              )}
            </section>

            <section className="panel px-4 py-3" aria-label="Inventory">
              <h2 className="section-title mb-2">Inventory</h2>
              <dl className="divide-y divide-border/60 text-sm">
                <div className="flex items-center justify-between py-2">
                  <dt className="text-muted-foreground">Assets discovered</dt>
                  <dd className="font-semibold tabular-nums">{counts ? counts.assetCount.toLocaleString() : "—"}</dd>
                </div>
                <div className="flex items-center justify-between py-2">
                  <dt className="text-muted-foreground">Scans run</dt>
                  <dd className="font-semibold tabular-nums">{counts ? counts.scanCount.toLocaleString() : "—"}</dd>
                </div>
                <div className="flex items-center justify-between py-2">
                  <dt className="text-muted-foreground">Failed / partial scans</dt>
                  <dd className={counts && counts.failedScanCount > 0 ? "font-semibold text-destructive tabular-nums" : "font-semibold tabular-nums"}>
                    {counts ? counts.failedScanCount.toLocaleString() : "—"}
                  </dd>
                </div>
              </dl>
              <div className="mt-2 flex flex-wrap gap-2 text-xs">
                <Link to="/assets" className="rounded-md border bg-card px-2.5 py-1.5 font-medium hover:bg-accent">Browse assets</Link>
                <Link to="/discovery" className="rounded-md border bg-card px-2.5 py-1.5 font-medium hover:bg-accent">Run discovery</Link>
                <Link to="/vulnerabilities" className="rounded-md border bg-card px-2.5 py-1.5 font-medium hover:bg-accent">Triage findings</Link>
              </div>
            </section>
          </div>

          {/* 3 — Recent */}
          <div className="grid gap-4 lg:grid-cols-2">
            <section className="panel px-4 py-3" aria-label="Recent scans">
              <div className="mb-1 flex items-center justify-between gap-2">
                <h2 className="section-title">Recent scans</h2>
                <Link to="/discovery" className="text-xs font-medium text-primary hover:underline">All scans</Link>
              </div>
              {data && data.recentScans.length > 0 ? (
                <ul className="divide-y divide-border/60">
                  {data.recentScans.slice(0, 6).map((scan) => (
                    <li key={scan.id} className="flex items-center justify-between gap-3 py-2 text-sm">
                      <span className="min-w-0">
                        <Link
                          to={`/discovery?project=${encodeURIComponent(scan.projectId)}&scan=${encodeURIComponent(scan.id)}`}
                          className="font-medium hover:underline"
                        >
                          {scan.projectName}
                        </Link>
                        <span className="block text-xs text-muted-foreground">
                          {formatDateTime(scan.startedAt ?? scan.createdAt)}
                        </span>
                      </span>
                      <Badge variant={scan.status === "completed" ? "success" : scan.status === "failed" || scan.status === "completed_with_errors" ? "destructive" : "secondary"}>
                        {SCAN_STATUS_LABELS[scan.status] ?? scan.status}
                      </Badge>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="py-4 text-sm text-muted-foreground">
                  No scans yet in this scope.{" "}
                  <Link to="/discovery" className="font-medium text-primary hover:underline">Run discovery</Link>
                </p>
              )}
            </section>

            <section className="panel px-4 py-3" aria-label="Recent activity">
              <h2 className="section-title mb-1">Recent activity</h2>
              {data && data.recentChanges.length > 0 ? (
                <ul className="divide-y divide-border/60">
                  {data.recentChanges.slice(0, 6).map((change, i) => (
                    <li key={`${change.kind}-${change.createdAt}-${i}`} className="py-2 text-sm">
                      <span>{change.message}</span>{" "}
                      <span className="text-xs text-muted-foreground">· {relativeTime(change.createdAt)}</span>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="py-4 text-sm text-muted-foreground">
                  No activity recorded in this scope yet.
                </p>
              )}
            </section>
          </div>

          {(data?.toolsNeedingAttention ?? 0) > 0 ? (
            <p className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground" role="status">
              <Wrench className="h-3.5 w-3.5" aria-hidden />
              {data?.toolsNeedingAttention} tool(s) need attention — engines are detected, never assumed.{" "}
              <Link to="/tools" className="font-medium text-primary hover:underline">Open Tool Manager</Link>
            </p>
          ) : null}
        </div>
      )}

      <FindingPreviewModal
        findingId={previewId}
        open={previewId !== null}
        onOpenChange={(o) => { if (!o) setPreviewId(null); }}
        onChanged={() => { void refetch(); void queueReq.refetch(); }}
      />

      {profileId ? (
        <>
          <CreateWorkspaceDialog
            open={workspaceOpen}
            onOpenChange={setWorkspaceOpen}
            profileId={profileId}
            onCreated={(ws) => {
              toast.success(`Workspace "${ws.name}" created`, "Switched into it — add a project next.");
            }}
          />
          <CreateProjectDialog
            open={projectOpen}
            onOpenChange={setProjectOpen}
            profileId={profileId}
            workspaces={app.workspaces}
            onCreated={(project) => {
              void app.refreshWorkspacesAndProjects();
              app.setActiveProjectId(project.id);
              toast.success(`Project "${project.name}" created`, "Define its authorized scope next.");
            }}
          />
        </>
      ) : null}

      {app.error ? (
        <p className="mt-4 text-sm text-destructive" role="alert">
          {app.error} —{" "}
          <button type="button" className="underline" onClick={app.clearError}>
            dismiss
          </button>
        </p>
      ) : null}
      {error && profileId ? (
        <span className="sr-only">{toApiError(error).message}</span>
      ) : null}
    </div>
  );
}
