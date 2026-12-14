import type { Project, Workspace } from "@/lib/api/types";

/**
 * Pure selection reconciliation for profile → workspace → project.
 * Kept free of React/localStorage so it is unit-testable and reused by
 * AppContext on every load/switch/workspace change.
 */

export function scopedProjects(
  projects: Project[],
  workspaceId: string,
): Project[] {
  if (!workspaceId || workspaceId === "__all__") return projects;
  return projects.filter((p) => p.workspaceId === workspaceId);
}

export function activeScopedProjects(
  projects: Project[],
  workspaceId: string,
): Project[] {
  return scopedProjects(projects, workspaceId).filter(
    (p) => p.status === "active",
  );
}

export interface SelectionState {
  workspaceId: string;
  projectId: string;
}

/**
 * Reconcile a possibly-stale persisted selection against freshly loaded
 * data. Rules:
 * - workspace "__all__" is always valid; a specific id must exist.
 * - project must be active AND in the (reconciled) workspace scope.
 * - invalid project falls back to first in-scope active project (not persisted as explicit choice unless caller saves it).
 */
export function reconcileSelection(
  workspaces: Workspace[],
  projects: Project[],
  current: SelectionState,
): SelectionState {
  const wsValid =
    current.workspaceId === "__all__" ||
    current.workspaceId === "" ||
    workspaces.some((w) => w.id === current.workspaceId);
  const workspaceId = wsValid && current.workspaceId ? current.workspaceId : "__all__";

  const inScope = activeScopedProjects(projects, workspaceId);
  const chosen = inScope.find((p) => p.id === current.projectId);
  if (chosen) return { workspaceId, projectId: chosen.id };
  return { workspaceId, projectId: inScope[0]?.id ?? "" };
}

/** Per-profile localStorage keys so selections never leak across profiles. */
export function selectionKeys(profileId: string | null): {
  workspace: string;
  project: string;
} {
  const suffix = profileId ?? "none";
  return {
    workspace: `theodolite:${suffix}:active-workspace`,
    project: `theodolite:${suffix}:active-project`,
  };
}
