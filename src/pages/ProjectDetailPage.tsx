import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import {
  Archive,
  ArchiveRestore,
  History,
  Pencil,
  Plus,
  ShieldCheck,
  Trash2,
} from "lucide-react";

import { useApp } from "@/context/AppContext";
import { useToast } from "@/context/ToastContext";
import { useAsync } from "@/lib/hooks";
import * as api from "@/lib/api/client";
import {
  toApiError,
  type EffectiveScope,
  type ScopePreview,
  type ScopeRevision,
  type ScopeRule,
} from "@/lib/api/types";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Separator } from "@/components/ui/separator";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { PageHeader } from "@/components/patterns/PageHeader";
import { ConfirmDialog } from "@/components/patterns/ConfirmDialog";
import { EffectBadge, ScopeKindBadge } from "@/components/patterns/ScopeKindBadge";
import { VerdictBadge, verdictLabel } from "@/components/patterns/VerdictBadge";
import { EmptyState, ErrorState, InlineError, LoadingState } from "@/components/patterns/states";
import { AddScopeRuleDialog } from "@/components/dialogs/AddScopeRuleDialog";
import { EditProjectDialog } from "@/components/dialogs/EditProjectDialog";
import { PROJECT_STATUS_LABELS } from "@/components/labels";
import { formatDateTime, relativeTime } from "@/lib/utils";

export function ProjectDetailPage() {
  const navigate = useNavigate();
  const { projectId } = useParams<{ projectId: string }>();
  const app = useApp();
  const toast = useToast();
  const profileId = app.activeProfile?.id;

  const project = app.projects.find((p) => p.id === projectId);
  const workspace = app.workspaces.find((w) => w.id === project?.workspaceId);

  const [addOpen, setAddOpen] = useState(false);
  const [editOpen, setEditOpen] = useState(false);
  const [confirmDeleteProject, setConfirmDeleteProject] = useState(false);
  const [ruleToDelete, setRuleToDelete] = useState<ScopeRule | null>(null);
  const [busy, setBusy] = useState(false);
  const [previewTarget, setPreviewTarget] = useState("");
  const [previewBusy, setPreviewBusy] = useState(false);

  const rulesReq = useAsync(
    async () => {
      if (!profileId || !projectId) return null;
      return api.listScopeRules(profileId, projectId);
    },
    [profileId, projectId],
  );
  const effReq = useAsync(
    async () => {
      if (!profileId || !projectId) return null;
      return api.getEffectiveScope(profileId, projectId);
    },
    [profileId, projectId],
  );
  const revReq = useAsync(
    async () => {
      if (!profileId || !projectId) return null;
      return api.listScopeRevisions(profileId, projectId);
    },
    [profileId, projectId],
  );

  const overviewReq = useAsync(
    async () => {
      if (!profileId || !projectId) return null;
      return api.getOverview(profileId, projectId);
    },
    [profileId, projectId],
  );

  const [preview, setPreview] = useState<ScopePreview | null>(null);

  const refreshAll = async () => {
    await Promise.all([rulesReq.refetch(), effReq.refetch(), revReq.refetch()]);
  };

  const handlePreview = async () => {
    if (!profileId || !projectId || !previewTarget.trim()) return;
    setPreviewBusy(true);
    try {
      const result = await api.previewScope(profileId, projectId, previewTarget.trim());
      setPreview(result);
    } catch (err) {
      toast.error("Preview failed", toApiError(err).message);
      setPreview(null);
    } finally {
      setPreviewBusy(false);
    }
  };

  const handleDeleteRule = async () => {
    if (!profileId || !projectId || !ruleToDelete) return;
    setBusy(true);
    try {
      await api.deleteScopeRule(profileId, projectId, ruleToDelete.id);
      toast.success("Scope rule removed", "A new scope revision was recorded.");
      setRuleToDelete(null);
      await refreshAll();
    } catch (err) {
      toast.error("Could not remove rule", toApiError(err).message);
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteProject = async () => {
    if (!profileId || !projectId) return;
    setBusy(true);
    try {
      await api.deleteProject(profileId, projectId);
      toast.success("Project deleted");
      await app.refreshWorkspacesAndProjects();
      navigate("/projects");
    } catch (err) {
      toast.error("Could not delete project", toApiError(err).message);
    } finally {
      setBusy(false);
    }
  };

  const handleArchiveToggle = async () => {
    if (!profileId || !project) return;
    setBusy(true);
    try {
      if (project.status === "active") {
        await api.archiveProject(profileId, project.id);
        toast.success("Project archived");
      } else {
        await api.restoreProject(profileId, project.id);
        toast.success("Project restored");
      }
      await app.refreshWorkspacesAndProjects();
    } catch (err) {
      toast.error("Could not update project", toApiError(err).message);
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

  if (!project) {
    return (
      <div className="page-shell">
        <ErrorState
          error="This project was not found in the active profile. It may belong to another profile or have been deleted."
          title="Project not found"
          onRetry={() => void app.refreshWorkspacesAndProjects()}
        />
      </div>
    );
  }

  const rules = rulesReq.data ?? [];
  const effective: EffectiveScope | null = effReq.data;
  const revisions: ScopeRevision[] = revReq.data ?? [];

  return (
    <div className="page-shell">
      <PageHeader
        title={project.name}
        description={project.description ?? undefined}
        crumbs={[
          { label: "Projects", to: "/projects" },
          ...(workspace
            ? [{ label: workspace.name, to: `/projects` }]
            : []),
          { label: project.name },
        ]}
        actions={
          <>
            <Button variant="outline" size="sm" onClick={() => setEditOpen(true)}>
              <Pencil className="h-4 w-4" /> Edit
            </Button>
            <Button
              variant="outline"
              size="sm"
              onClick={() => void handleArchiveToggle()}
              disabled={busy}
            >
              {project.status === "active" ? (
                <>
                  <Archive className="h-4 w-4" /> Archive
                </>
              ) : (
                <>
                  <ArchiveRestore className="h-4 w-4" /> Restore
                </>
              )}
            </Button>
            <Button
              variant="outline"
              size="sm"
              className="text-destructive hover:text-destructive"
              onClick={() => setConfirmDeleteProject(true)}
            >
              <Trash2 className="h-4 w-4" /> Delete
            </Button>
          </>
        }
      />

      <div className="mb-5 flex flex-wrap items-center gap-2">
        <Badge variant={project.status === "active" ? "success" : "secondary"}>
          {PROJECT_STATUS_LABELS[project.status]}
        </Badge>
        <span className="font-mono text-xs text-muted-foreground">{project.slug}</span>
        {project.tags.map((tag) => (
          <Badge key={tag} variant="outline">
            {tag}
          </Badge>
        ))}
        <span className="text-sm text-muted-foreground">
          Created {relativeTime(project.createdAt)}
        </span>
      </div>

      {project.status === "archived" ? (
        <div className="mb-5 rounded-md border border-severity-medium/40 bg-severity-medium/10 px-4 py-3 text-sm">
          This project is archived. Restore it to run assessments again; scope
          rules are preserved.
        </div>
      ) : null}

      <Tabs defaultValue="scope" className="w-full">
        <TabsList aria-label="Project sections">
          <TabsTrigger value="scope">Scope</TabsTrigger>
          <TabsTrigger value="overview">Overview</TabsTrigger>
          <TabsTrigger value="history">Scope history</TabsTrigger>
        </TabsList>

        <TabsContent value="scope" className="mt-4 space-y-5">
          <section aria-labelledby="effective-scope-heading">
            <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
              <h2 id="effective-scope-heading" className="text-base font-semibold">
                Effective scope
              </h2>
              <Button size="sm" onClick={() => setAddOpen(true)}>
                <Plus className="h-4 w-4" /> Add rule
              </Button>
            </div>
            <p className="mb-3 max-w-3xl text-sm text-muted-foreground">
              This is exactly what the Rust core will enforce before any active
              scan. Deny rules always win. With no allow rules, active testing
              is disabled (fail closed).
            </p>

            {effective?.warnings.map((warning, i) => (
              <div
                key={i}
                className="mb-2 flex items-start gap-2 rounded-md border border-severity-medium/40 bg-severity-medium/10 px-3 py-2 text-sm"
                role="note"
              >
                <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-severity-medium" aria-hidden />
                <span>{warning}</span>
              </div>
            ))}

            {rulesReq.loading || effReq.loading ? (
              <LoadingState label="Loading scope…" />
            ) : rulesReq.error ? (
              <InlineError error={rulesReq.error} onRetry={() => void refreshAll()} />
            ) : rules.length === 0 ? (
              <EmptyState
                icon={<ShieldCheck className="h-8 w-8" aria-hidden />}
                title="No scope rules defined"
                description="Active scanning is disabled until you add at least one allow rule for targets you are authorized to assess."
                action={
                  <Button onClick={() => setAddOpen(true)}>
                    <Plus className="h-4 w-4" /> Add your first rule
                  </Button>
                }
              />
            ) : (
              <div className="rounded-lg border bg-card">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Effect</TableHead>
                      <TableHead>Type</TableHead>
                      <TableHead>Value</TableHead>
                      <TableHead>Meaning</TableHead>
                      <TableHead className="text-right">Actions</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {rules.map((rule) => {
                      const entry = effective?.entries.find((e) => e.ruleId === rule.id);
                      return (
                        <TableRow key={rule.id}>
                          <TableCell>
                            <EffectBadge effect={rule.effect} />
                          </TableCell>
                          <TableCell>
                            <ScopeKindBadge kind={rule.kind} />
                          </TableCell>
                          <TableCell>
                            <span className="font-mono text-sm">{rule.value}</span>
                            {rule.label ? (
                              <span className="block text-xs text-muted-foreground">
                                {rule.label}
                              </span>
                            ) : null}
                            {rule.warnings.map((w, i) => (
                              <span key={i} className="mt-0.5 block text-xs text-severity-medium">
                                {w}
                              </span>
                            ))}
                          </TableCell>
                          <TableCell className="text-muted-foreground">
                            {entry?.description ?? "—"}
                          </TableCell>
                          <TableCell>
                            <div className="flex justify-end">
                              <Button
                                variant="ghost"
                                size="sm"
                                className="text-destructive hover:text-destructive"
                                onClick={() => setRuleToDelete(rule)}
                                aria-label={`Remove ${rule.effect} rule for ${rule.value}`}
                              >
                                <Trash2 className="h-3.5 w-3.5" /> Remove
                              </Button>
                            </div>
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              </div>
            )}

            {effective && rules.length > 0 ? (
              <p className="mt-2 text-xs text-muted-foreground">
                {effective.allowCount} allow rule(s) · {effective.denyCount} deny
                rule(s). Every change creates a new scope revision; scans pin
                the revision that authorized them.
              </p>
            ) : null}
          </section>

          <Separator />

          <section aria-labelledby="preview-heading">
            <h2 id="preview-heading" className="mb-1 text-base font-semibold">
              Test a target against this scope
            </h2>
            <p className="mb-3 max-w-3xl text-sm text-muted-foreground">
              Evaluated by the same Rust logic that gates real scans — before
              any network traffic. Try a hostname, URL, IP, or CIDR.
            </p>
            <form
              className="flex flex-wrap items-end gap-2"
              onSubmit={(e) => {
                e.preventDefault();
                void handlePreview();
              }}
            >
              <div className="w-full max-w-md space-y-1.5">
                <Label htmlFor="preview-target">Target to evaluate</Label>
                <Input
                  id="preview-target"
                  value={previewTarget}
                  onChange={(e) => setPreviewTarget(e.target.value)}
                  placeholder="api.example.com or https://app.example.com/api"
                  autoComplete="off"
                  spellCheck={false}
                />
              </div>
              <Button type="submit" disabled={previewBusy || !previewTarget.trim()}>
                {previewBusy ? "Evaluating…" : "Evaluate"}
              </Button>
            </form>

            {preview ? (
              <div
                className="mt-3 flex flex-wrap items-center gap-3 rounded-md border bg-card px-3 py-2.5"
                role="status"
                aria-live="polite"
              >
                <VerdictBadge verdict={preview.verdict} />
                <div className="min-w-0">
                  <p className="truncate font-mono text-sm">{preview.target}</p>
                  <p className="text-xs text-muted-foreground">
                    {verdictLabel(preview.verdict)} — {preview.reason}
                  </p>
                </div>
                {preview.verdict === "deny" && preview.matchedAllowRuleId ? (
                  <Badge variant="outline">deny overrode an allow</Badge>
                ) : null}
              </div>
            ) : null}
          </section>
        </TabsContent>

        <TabsContent value="overview" className="mt-4 space-y-4">
          <div className="rounded-lg border bg-card p-5">
            <h2 className="text-base font-semibold">About this project</h2>
            <dl className="mt-3 grid gap-3 text-sm sm:grid-cols-2">
              <div>
                <dt className="text-muted-foreground">Workspace</dt>
                <dd>
                  {workspace ? (
                    <Link
                      to={`/projects`}
                      className="text-primary hover:underline"
                    >
                      {workspace.name}
                    </Link>
                  ) : (
                    "—"
                  )}
                </dd>
              </div>
              <div>
                <dt className="text-muted-foreground">Status</dt>
                <dd>{PROJECT_STATUS_LABELS[project.status]}</dd>
              </div>
              <div>
                <dt className="text-muted-foreground">Created</dt>
                <dd>{formatDateTime(project.createdAt)}</dd>
              </div>
              <div>
                <dt className="text-muted-foreground">Last updated</dt>
                <dd>{formatDateTime(project.updatedAt)}</dd>
              </div>
              <div className="sm:col-span-2">
                <dt className="text-muted-foreground">Description</dt>
                <dd>{project.description ?? "No description."}</dd>
              </div>
            </dl>
          </div>

          <div className="grid gap-4 sm:grid-cols-2">
            <ProjectStatCard
              title="Assets"
              value={overviewReq.data?.counts.assetCount}
              loading={overviewReq.loading}
              body="Discovered domains, hosts, IPs, services, and certificates with full observation history."
              href="/assets"
              linkLabel="Open asset inventory"
            />
            <ProjectStatCard
              title="Scans"
              value={overviewReq.data?.counts.scanCount}
              loading={overviewReq.loading}
              body="Discovery and assessment runs, scope-pinned with progress, cancellation, and partial results preserved."
              href="/discovery"
              linkLabel="Open Discovery"
            />
            <ProjectStatCard
              title="Findings"
              value={overviewReq.data?.counts.findingsTotal}
              loading={overviewReq.loading}
              body="Normalized, deduplicated findings with evidence. Scanner output is never auto-confirmed."
              href="/vulnerabilities"
              linkLabel="Open Vulnerabilities"
            />
            <ProjectStatCard
              title="Failed scans"
              value={overviewReq.data?.counts.failedScanCount}
              loading={overviewReq.loading}
              body="Runs that failed or completed with errors. Partial results from earlier stages are preserved."
              href="/discovery"
              linkLabel="Review scans"
            />
          </div>
          {overviewReq.data && overviewReq.data.recentScans.length > 0 ? (
            <div className="rounded-lg border bg-card px-4 py-3">
              <h3 className="mb-2 text-sm font-semibold">Recent scans for this project</h3>
              <ul className="space-y-1.5 text-sm">
                {overviewReq.data.recentScans.slice(0, 5).map((s) => (
                  <li key={s.id} className="flex items-center justify-between gap-3">
                    <span className="text-muted-foreground">{formatDateTime(s.startedAt ?? s.createdAt)}</span>
                    <Badge variant="secondary">{s.status.replace(/_/g, " ")}</Badge>
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
        </TabsContent>

        <TabsContent value="history" className="mt-4">
          <h2 className="mb-1 flex items-center gap-2 text-base font-semibold">
            <History className="h-4 w-4" aria-hidden /> Scope revisions
          </h2>
          <p className="mb-3 max-w-3xl text-sm text-muted-foreground">
            Every add or remove snapshots the full rule set. Scans record the
            revision they ran under so historical results stay explainable.
          </p>
          {revReq.loading ? (
            <LoadingState label="Loading revisions…" />
          ) : revReq.error ? (
            <InlineError error={revReq.error} onRetry={() => void revReq.refetch()} />
          ) : revisions.length === 0 ? (
            <EmptyState
              title="No revisions yet"
              description="Revisions are created automatically when you add or remove scope rules."
            />
          ) : (
            <div className="space-y-3">
              {revisions.map((rev) => (
                <div key={rev.id} className="rounded-lg border bg-card px-4 py-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge variant="secondary">Revision {rev.revision}</Badge>
                    <span className="text-xs text-muted-foreground">
                      {formatDateTime(rev.createdAt)} · {rev.rules.length} rule(s)
                    </span>
                    <span className="font-mono text-[11px] text-muted-foreground">
                      sha256 {rev.rulesHash.slice(0, 12)}…
                    </span>
                  </div>
                  {rev.rules.length > 0 ? (
                    <ul className="mt-2 space-y-1 text-sm">
                      {rev.rules.map((rule) => (
                        <li key={rule.id} className="flex flex-wrap items-center gap-2">
                          <EffectBadge effect={rule.effect} />
                          <ScopeKindBadge kind={rule.kind} />
                          <span className="font-mono">{rule.value}</span>
                          {rule.label ? (
                            <span className="text-xs text-muted-foreground">{rule.label}</span>
                          ) : null}
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <p className="mt-2 text-sm text-muted-foreground">
                      Empty rule set — active testing disabled at this revision.
                    </p>
                  )}
                </div>
              ))}
            </div>
          )}
        </TabsContent>
      </Tabs>

      <AddScopeRuleDialog
        open={addOpen}
        onOpenChange={setAddOpen}
        profileId={profileId}
        projectId={project.id}
        onAdded={async (rule) => {
          toast.success(
            `${rule.effect === "allow" ? "Allow" : "Deny"} rule added for ${rule.value}`,
            "A new scope revision was recorded.",
          );
          setPreview(null);
          await refreshAll();
        }}
      />
      <EditProjectDialog
        open={editOpen}
        onOpenChange={setEditOpen}
        profileId={profileId}
        project={project}
        onUpdated={async () => {
          await app.refreshWorkspacesAndProjects();
          toast.success("Project updated");
        }}
      />
      <ConfirmDialog
        open={ruleToDelete !== null}
        onOpenChange={(open) => {
          if (!open) setRuleToDelete(null);
        }}
        title={`Remove ${ruleToDelete?.effect} rule for ${ruleToDelete?.value}?`}
        description="The rule is removed from the effective scope immediately and a new revision is recorded. Past scans keep their original snapshot."
        confirmLabel="Remove rule"
        busy={busy}
        onConfirm={handleDeleteRule}
      />
      <ConfirmDialog
        open={confirmDeleteProject}
        onOpenChange={setConfirmDeleteProject}
        title={`Delete project "${project.name}"?`}
        description="This permanently deletes the project and its scope rules, revisions, and (future) assets and findings. This cannot be undone."
        confirmLabel="Delete project"
        busy={busy}
        onConfirm={handleDeleteProject}
      />
    </div>
  );
}

function ProjectStatCard({
  title,
  value,
  loading,
  body,
  href,
  linkLabel,
}: {
  title: string;
  value: number | undefined;
  loading: boolean;
  body: string;
  href: string;
  linkLabel: string;
}) {
  return (
    <div className="rounded-lg border bg-card p-4">
      <div className="flex items-center justify-between gap-2">
        <h3 className="text-sm font-semibold">{title}</h3>
        <span className="text-2xl font-semibold tracking-tight">
          {loading && value === undefined ? "—" : (value ?? 0)}
        </span>
      </div>
      <p className="mt-1.5 text-sm text-muted-foreground">{body}</p>
      <Link to={href} className="mt-2 inline-block text-sm font-medium text-primary hover:underline">
        {linkLabel}
      </Link>
    </div>
  );
}
