import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { Archive, ArchiveRestore, FolderKanban, Plus, Search, Users } from "lucide-react";

import { useApp } from "@/context/AppContext";
import { useToast } from "@/context/ToastContext";
import * as api from "@/lib/api/client";
import { toApiError } from "@/lib/api/types";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { PageHeader } from "@/components/patterns/PageHeader";
import { EmptyState } from "@/components/patterns/states";
import { CreateProjectDialog } from "@/components/dialogs/CreateProjectDialog";
import { CreateWorkspaceDialog } from "@/components/dialogs/CreateWorkspaceDialog";
import { PROJECT_STATUS_LABELS } from "@/components/labels";
import { relativeTime } from "@/lib/utils";
import { cn } from "@/lib/utils";

export function ProjectsPage() {
  const app = useApp();
  const toast = useToast();
  const profileId = app.activeProfile?.id;
  const [query, setQuery] = useState("");
  const [workspaceFilter, setWorkspaceFilter] = useState<string>("__all__");
  // Honor the topbar workspace switcher until the user overrides locally.
  const [filterTouched, setFilterTouched] = useState(false);
  const effectiveWorkspaceFilter = filterTouched ? workspaceFilter : app.activeWorkspaceId;
  const [statusFilter, setStatusFilter] = useState<string>("__all__");
  const [createOpen, setCreateOpen] = useState(false);
  const [workspaceOpen, setWorkspaceOpen] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);

  const workspaceName = (id: string) =>
    app.workspaces.find((w) => w.id === id)?.name ?? "Unknown workspace";

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return app.projects.filter((p) => {
      if (effectiveWorkspaceFilter !== "__all__" && p.workspaceId !== effectiveWorkspaceFilter) return false;
      if (statusFilter !== "__all__" && p.status !== statusFilter) return false;
      if (!q) return true;
      return (
        p.name.toLowerCase().includes(q) ||
        p.slug.toLowerCase().includes(q) ||
        (p.description ?? "").toLowerCase().includes(q) ||
        p.tags.some((t) => t.toLowerCase().includes(q))
      );
    });
  }, [app.projects, query, effectiveWorkspaceFilter, statusFilter]);

  const grouped = useMemo(() => {
    const byWs = new Map<string, typeof filtered>();
    for (const proj of filtered) {
      const list = byWs.get(proj.workspaceId) ?? [];
      list.push(proj);
      byWs.set(proj.workspaceId, list);
    }
    return [...byWs.entries()].map(([wsId, projects]) => ({
      workspaceId: wsId,
      workspaceName:
        app.workspaces.find((w) => w.id === wsId)?.name ?? "Unknown workspace",
      projects,
    }));
  }, [filtered, app.workspaces]);

  const handleArchiveToggle = async (projectId: string, status: string) => {
    if (!profileId) return;
    setBusyId(projectId);
    try {
      if (status === "active") {
        await api.archiveProject(profileId, projectId);
        toast.success("Project archived");
      } else {
        await api.restoreProject(profileId, projectId);
        toast.success("Project restored");
      }
      await app.refreshWorkspacesAndProjects();
    } catch (err) {
      toast.error("Could not update project", toApiError(err).message);
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="page-shell">
      <PageHeader
        title="Projects"
        description="Each project is an authorized assessment boundary. Active testing is permitted only inside its allow rules — deny always wins."
        actions={
          <>
            <Button variant="outline" size="sm" onClick={() => setWorkspaceOpen(true)} disabled={!profileId}>
              <Users className="h-4 w-4" /> New workspace
            </Button>
            <Button
              size="sm"
              onClick={() => setCreateOpen(true)}
              disabled={!profileId || app.workspaces.length === 0}
              title={app.workspaces.length === 0 ? "Create a workspace first" : undefined}
            >
              <Plus className="h-4 w-4" /> New project
            </Button>
          </>
        }
      />

      {!profileId ? (
        <EmptyState title="No profile selected" description="Create a profile first." />
      ) : app.projects.length === 0 ? (
        <EmptyState
          icon={<FolderKanban className="h-8 w-8" aria-hidden />}
          title="No projects yet"
          description={
            app.workspaces.length === 0
              ? "Projects live inside workspaces. Create a workspace first, then add a project."
              : "Create a project, then define the domains, hosts, and ranges you are authorized to assess."
          }
          action={
            app.workspaces.length === 0 ? (
              <Button onClick={() => setWorkspaceOpen(true)}>
                <Users className="h-4 w-4" /> Create workspace
              </Button>
            ) : undefined
          }
        />
      ) : (
        <>
          <div className="mb-4 flex flex-wrap items-center gap-2">
            <div className="relative min-w-48 flex-1 sm:max-w-xs">
              <Search
                className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground"
                aria-hidden
              />
              <Input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Filter by name, slug, tag…"
                aria-label="Filter projects"
                className="pl-8"
              />
            </div>
            <Select value={effectiveWorkspaceFilter} onValueChange={(v) => { setFilterTouched(true); setWorkspaceFilter(v); }}>
              <SelectTrigger className="w-48" aria-label="Filter by workspace">
                <SelectValue placeholder="All workspaces" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="__all__">All workspaces</SelectItem>
                {app.workspaces.map((ws) => (
                  <SelectItem key={ws.id} value={ws.id}>
                    {ws.name}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Select value={statusFilter} onValueChange={setStatusFilter}>
              <SelectTrigger className="w-40" aria-label="Filter by status">
                <SelectValue placeholder="All statuses" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="__all__">All statuses</SelectItem>
                <SelectItem value="active">Active</SelectItem>
                <SelectItem value="archived">Archived</SelectItem>
              </SelectContent>
            </Select>
            <span className="text-sm text-muted-foreground">
              {filtered.length} of {app.projects.length}
            </span>
          </div>

          {filtered.length === 0 ? (
            <EmptyState
              title="No projects match these filters"
              description="Try a different search term or status filter."
            />
          ) : (
            <div className="rounded-lg border bg-card">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Project</TableHead>
                    <TableHead>Workspace</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead>Tags</TableHead>
                    <TableHead>Updated</TableHead>
                    <TableHead className="text-right">Actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {grouped.map((group) => (
                    <>
                      <TableRow key={`ws-${group.workspaceId}`} className="bg-muted/50 hover:bg-muted/50">
                        <TableCell colSpan={6} className="py-1.5">
                          <span className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                            <Users className="h-3.5 w-3.5" aria-hidden />
                            {group.workspaceName}
                            <span className="font-normal normal-case">({group.projects.length})</span>
                          </span>
                        </TableCell>
                      </TableRow>
                      {group.projects.map((project) => (
                    <TableRow key={project.id} className={cn(project.status === "archived" && "opacity-60")}>
                      <TableCell>
                        <Link
                          to={`/projects/${project.id}`}
                          className="font-medium text-primary hover:underline"
                        >
                          {project.name}
                        </Link>
                        <span className="block font-mono text-xs text-muted-foreground">
                          {project.slug}
                        </span>
                        {project.description ? (
                          <span className="block max-w-md truncate text-xs text-muted-foreground">
                            {project.description}
                          </span>
                        ) : null}
                      </TableCell>
                      <TableCell className="text-sm text-muted-foreground">
                        {workspaceName(project.workspaceId)}
                      </TableCell>
                      <TableCell>
                        <Badge variant={project.status === "active" ? "success" : "secondary"}>
                          {PROJECT_STATUS_LABELS[project.status]}
                        </Badge>
                      </TableCell>
                      <TableCell>
                        <div className="flex flex-wrap gap-1">
                          {project.tags.map((tag) => (
                            <Badge key={tag} variant="outline">
                              {tag}
                            </Badge>
                          ))}
                          {project.tags.length === 0 ? (
                            <span className="text-muted-foreground">—</span>
                          ) : null}
                        </div>
                      </TableCell>
                      <TableCell className="text-muted-foreground">
                        {relativeTime(project.updatedAt)}
                      </TableCell>
                      <TableCell>
                        <div className="flex items-center justify-end gap-1">
                          <Button
                            variant="ghost"
                            size="sm"
                            disabled={busyId === project.id}
                            onClick={() => void handleArchiveToggle(project.id, project.status)}
                          >
                            {project.status === "active" ? (
                              <>
                                <Archive className="h-3.5 w-3.5" /> Archive
                              </>
                            ) : (
                              <>
                                <ArchiveRestore className="h-3.5 w-3.5" /> Restore
                              </>
                            )}
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                      ))}
                    </>
                  ))}
                </TableBody>
              </Table>
            </div>
          )}
        </>
      )}

      {profileId ? (
        <>
        <CreateWorkspaceDialog
          open={workspaceOpen}
          onOpenChange={setWorkspaceOpen}
          profileId={profileId}
          onCreated={async (ws) => {
            await app.refreshWorkspacesAndProjects();
            toast.success(`Workspace "${ws.name}" created`, "Now add a project to it.");
          }}
        />
        <CreateProjectDialog
          open={createOpen}
          onOpenChange={setCreateOpen}
          profileId={profileId}
          workspaces={app.workspaces}
          onCreated={async (project) => {
            await app.refreshWorkspacesAndProjects();
            toast.success(`Project "${project.name}" created`, "Define its scope to enable future scans.");
          }}
        />
        </>
      ) : null}
    </div>
  );
}
