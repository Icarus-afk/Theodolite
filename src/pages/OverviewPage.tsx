import {useEffect, useState} from "react";
import { Link } from "react-router-dom";
import { AlertTriangle, FolderKanban, Globe, Plus, Radar, ShieldAlert, Users, Wrench } from "lucide-react";

import { useApp } from "@/context/AppContext";
import { useToast } from "@/context/ToastContext";
import { useAsync, useScanLiveRefresh } from "@/lib/hooks";
import * as api from "@/lib/api/client";
import { toApiError } from "@/lib/api/types";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { PageHeader } from "@/components/patterns/PageHeader";
import { EmptyState, ErrorState, LoadingState } from "@/components/patterns/states";
import { CreateWorkspaceDialog } from "@/components/dialogs/CreateWorkspaceDialog";
import { CreateProjectDialog } from "@/components/dialogs/CreateProjectDialog";
import { SCAN_STATUS_LABELS } from "@/components/labels";
import { formatDateTime, relativeTime } from "@/lib/utils";
import { Meter, SeverityDonut } from "@/components/patterns/charts";
import { SeverityBadge } from "@/components/patterns/SeverityBadge";
import { FindingPreviewModal } from "@/components/patterns/FindingPreviewModal";

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "informational"] as const;

export function OverviewPage() {
  const app = useApp();
  const toast = useToast();
  const profileId = app.activeProfile?.id;
  const [projectFilter, setProjectFilter] = useState<string>("__all__");
  // Workspace switch invalidates any locally chosen project filter.
  useEffect(() => {
    setProjectFilter("__all__");
  }, [app.activeWorkspaceId]);
  const [workspaceOpen, setWorkspaceOpen] = useState(false);
  const [projectOpen, setProjectOpen] = useState(false);

  const activeProjects = app.scopedActiveProjects;
  const selectedProjectId =
    projectFilter === "__all__"
      ? (app.activeProject?.id ?? null)
      : projectFilter;

  const { data, error, loading, refetch } = useAsync(
    async () => {
      if (!profileId) return null;
      return api.getOverview(profileId, selectedProjectId, app.activeWorkspaceId === "__all__" ? null : app.activeWorkspaceId);
    },
    [profileId, selectedProjectId, app.activeWorkspaceId],
  );

  const queueReq = useAsync(
    async () => {
      if (!profileId) return null;
      // Critical+high still-new findings (service orders severity first).
      const [crit, high] = await Promise.all([
        api.listFindings(profileId, {
          projectId: selectedProjectId,
          severity: "critical",
          status: "new",
          limit: 10,
          offset: 0,
        }),
        api.listFindings(profileId, {
          projectId: selectedProjectId,
          severity: "high",
          status: "new",
          limit: 10,
          offset: 0,
        }),
      ]);
      return [...crit[0], ...high[0]];
    },
    [profileId, selectedProjectId],
  );

  useScanLiveRefresh(async () => {
    await Promise.all([refetch(), queueReq.refetch()]);
  }, false);
  const [previewId, setPreviewId] = useState<string | null>(null);

  const counts = data?.counts;

  return (
    <div className="page-shell">
      <PageHeader
        title="Overview"
        description="Security posture and recent activity for this profile. Metrics appear only once real data has been collected."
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

      <div className="mb-5 flex flex-wrap items-center gap-3">
        <label htmlFor="overview-project-filter" className="text-sm font-medium">
          Project
        </label>
        <Select
          value={projectFilter}
          onValueChange={setProjectFilter}
        >
          <SelectTrigger id="overview-project-filter" className="w-64" aria-label="Filter by project">
            <SelectValue placeholder="All projects" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="__all__">All projects</SelectItem>
            {activeProjects.map((p) => (
              <SelectItem key={p.id} value={p.id}>
                {p.name}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        {app.projects.length === 0 ? (
          <span className="text-sm text-muted-foreground">
            No projects yet — create one to begin.
          </span>
        ) : null}
      </div>

      {error ? (
        <ErrorState error={error} onRetry={() => void refetch()} />
      ) : loading && !data ? (
        <LoadingState label="Loading overview…" />
      ) : !profileId ? (
        <EmptyState
          icon={<ShieldAlert className="h-8 w-8" aria-hidden />}
          title="No profile selected"
          description="Create a local profile to start. Theodolite stores everything on this machine — no account, no cloud."
        />
      ) : app.projects.length === 0 ? (
        <EmptyState
          icon={<FolderKanban className="h-8 w-8" aria-hidden />}
          title="No projects yet"
          description="A project defines an authorized assessment boundary with explicit scope. Create a workspace, add a project, then define what may be tested — nothing runs without your allow rules."
          action={
            <div className="flex gap-2">
              <Button onClick={() => setWorkspaceOpen(true)}>
                <Users className="h-4 w-4" /> Create workspace
              </Button>
              <Button
                variant="outline"
                onClick={() => setProjectOpen(true)}
                disabled={app.workspaces.length === 0}
              >
                <Plus className="h-4 w-4" /> Create project
              </Button>
            </div>
          }
        />
      ) : (
        <>
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <StatCard
              label="Workspaces"
              value={counts?.workspaceCount}
              icon={<Users className="h-4 w-4" aria-hidden />}
            />
            <StatCard
              label="Projects"
              value={counts?.projectCount}
              icon={<FolderKanban className="h-4 w-4" aria-hidden />}
            />
            <StatCard
              label="Assets discovered"
              value={counts?.assetCount}
              icon={<Globe className="h-4 w-4" aria-hidden />}
              hint="Run Discovery to populate"
            />
            <StatCard
              label="Scans run"
              value={counts?.scanCount}
              icon={<Radar className="h-4 w-4" aria-hidden />}
              hint="See Discovery for runs"
            />
          </div>

          <Card className="mt-4 border-l-4 border-l-destructive/60">
            <CardHeader className="flex flex-row items-start justify-between gap-2">
              <div>
                <CardTitle className="text-base">Needs attention</CardTitle>
                <CardDescription>
                  New critical/high findings awaiting triage — click to review without leaving Overview.
                </CardDescription>
              </div>
              <Link to="/vulnerabilities" className="shrink-0 text-sm font-medium text-primary hover:underline">
                Open triage queue
              </Link>
            </CardHeader>
            <CardContent>
              {queueReq.data && queueReq.data.length > 0 ? (
                <ul className="space-y-1.5">
                  {queueReq.data.slice(0, 8).map((f) => (
                    <li key={f.id}>
                      <button
                        type="button"
                        className="flex w-full flex-wrap items-center gap-2 rounded-md border px-3 py-2 text-left text-sm hover:bg-accent"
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
              ) : queueReq.loading ? (
                <p className="text-sm text-muted-foreground">Loading attention queue…</p>
              ) : (
                <p className="text-sm text-muted-foreground">
                  No new critical/high findings. New scanner output lands here for triage.
                </p>
              )}
              {counts && counts.failedScanCount > 0 ? (
                <p className="mt-3 flex flex-wrap items-center gap-2 text-xs text-destructive">
                  <AlertTriangle className="h-3.5 w-3.5" aria-hidden />
                  {counts.failedScanCount} scan(s) failed or completed with errors.{" "}
                  <Link to="/discovery" className="font-medium underline hover:no-underline">Review in Discovery</Link>
                </p>
              ) : null}
            </CardContent>
          </Card>

          <div className="mt-4 grid gap-4 lg:grid-cols-2">
            <Card>
              <CardHeader>
                <CardTitle className="text-base">Findings by severity</CardTitle>
                <CardDescription>
                  Normalized findings only. Scanner output is never shown as
                  confirmed until you verify it.
                </CardDescription>
              </CardHeader>
              <CardContent>
                {counts && counts.findingsTotal > 0 ? (
                  <div className="grid gap-4 sm:grid-cols-[220px_1fr]">
                    <SeverityDonut
                      data={SEVERITY_ORDER.map((sev) => ({
                        name: sev === "informational" ? "Info" : sev,
                        key: sev,
                        value: counts.findingsBySeverity[sev],
                      })).filter((d) => d.value > 0)}
                    />
                    <div className="space-y-2 self-center">
                      {SEVERITY_ORDER.map((sev) => {
                        const n = counts.findingsBySeverity[sev];
                        return (
                          <div key={sev} className="flex items-center justify-between text-sm">
                            <Badge variant={sev === "informational" ? "info" : sev} className="capitalize">
                              {sev}
                            </Badge>
                            <span className="font-medium">{n}</span>
                          </div>
                        );
                      })}
                      <div className="border-t pt-2">
                        <p className="mb-1.5 text-xs font-medium text-muted-foreground">By status</p>
                        <div className="space-y-1.5">
                          <Meter label="New" value={counts.findingsByStatus.new} max={counts.findingsTotal} />
                          <Meter label="Confirmed" value={counts.findingsByStatus.confirmed} max={counts.findingsTotal} />
                          <Meter label="Fixed" value={counts.findingsByStatus.fixed} max={counts.findingsTotal} />
                          <Meter label="Reopened" value={counts.findingsByStatus.reopened} max={counts.findingsTotal} />
                        </div>
                      </div>
                    </div>
                  </div>
                ) : (
                  <div className="rounded-md border border-dashed px-4 py-6 text-center">
                    <p className="text-sm font-medium">No findings collected yet</p>
                    <p className="mt-1 text-xs text-muted-foreground">
                      Findings will appear here after you run an assessment. Nothing is fabricated in the meantime.
                    </p>
                  </div>
                )}
                {counts && counts.failedScanCount > 0 ? (
                  <p className="mt-3 flex items-center gap-1.5 text-xs text-destructive">
                    <AlertTriangle className="h-3.5 w-3.5" aria-hidden />
                    {counts.failedScanCount} scan(s) failed or completed with errors.
                  </p>
                ) : null}
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle className="text-base">Recent scans</CardTitle>
                <CardDescription>Latest scan runs in this profile.</CardDescription>
              </CardHeader>
              <CardContent>
                {data && data.recentScans.length > 0 ? (
                  <ul className="space-y-2">
                    {data.recentScans.map((scan) => (
                      <li
                        key={scan.id}
                        className="flex items-center justify-between gap-3 text-sm"
                      >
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
                        <Badge variant="secondary">
                          {SCAN_STATUS_LABELS[scan.status] ?? scan.status}
                        </Badge>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <div className="rounded-md border border-dashed px-4 py-6 text-center">
                    <p className="text-sm font-medium">No scans have run yet</p>
                    <p className="mt-1 text-xs text-muted-foreground">
                      Runs and their outcomes appear here with partial results preserved on failure.
                    </p>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>

          <div className="mt-4 grid gap-4 lg:grid-cols-2">
            <Card>
              <CardHeader>
                <CardTitle className="text-base">Recent activity</CardTitle>
                <CardDescription>Changes recorded for this profile.</CardDescription>
              </CardHeader>
              <CardContent>
                {data && data.recentChanges.length > 0 ? (
                  <ul className="space-y-2.5">
                    {data.recentChanges.map((change, i) => (
                      <li key={`${change.kind}-${change.createdAt}-${i}`} className="text-sm">
                        <span>{change.message}</span>{" "}
                        <span className="text-xs text-muted-foreground">
                          · {relativeTime(change.createdAt)}
                        </span>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-sm text-muted-foreground">
                    No activity recorded yet. Actions you take — creating
                    projects, editing scope — will appear here.
                  </p>
                )}
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle className="text-base">Tools</CardTitle>
                <CardDescription>External engines are detected, never assumed.</CardDescription>
              </CardHeader>
              <CardContent>
                {data && data.toolsNeedingAttention > 0 ? (
                  <p className="flex items-center gap-2 text-sm text-severity-medium">
                    <Wrench className="h-4 w-4" aria-hidden />
                    {data.toolsNeedingAttention} tool(s) need attention. Open
                    the Tool Manager to install or review them.
                  </p>
                ) : (
                  <p className="text-sm text-muted-foreground">
                    All detected tools are healthy, or none are probed yet.
                    The Tool Manager reports installed versions and offers
                    verified installs for missing engines.
                  </p>
                )}
              </CardContent>
            </Card>
          </div>
        </>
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

function StatCard({
  label,
  value,
  icon,
  hint,
}: {
  label: string;
  value: number | undefined;
  icon: React.ReactNode;
  hint?: string;
}) {
  return (
    <Card>
      <CardContent className="pt-5">
        <div className="flex items-center justify-between">
          <p className="text-sm font-medium text-muted-foreground">{label}</p>
          <span className="text-muted-foreground">{icon}</span>
        </div>
        <p className="mt-1 text-2xl font-semibold tracking-tight">
          {value === undefined ? "—" : value}
        </p>
        {hint ? <p className="mt-1 text-xs text-muted-foreground">{hint}</p> : null}
      </CardContent>
    </Card>
  );
}
