import { describe, expect, it } from "vitest";

import {
  activeScopedProjects,
  reconcileSelection,
  scopedProjects,
  selectionKeys,
} from "./selection";
import type { Project, Workspace } from "./api/types";

const ws = (id: string): Workspace => ({
  id,
  profileId: "p1",
  name: id,
  description: null,
  createdAt: "2026-01-01T00:00:00Z",
  updatedAt: "2026-01-01T00:00:00Z",
});

const proj = (id: string, workspaceId: string, status: Project["status"] = "active"): Project => ({
  id,
  workspaceId,
  profileId: "p1",
  name: id,
  slug: id,
  description: null,
  tags: [],
  status,
  archivedAt: null,
  createdAt: "2026-01-01T00:00:00Z",
  updatedAt: "2026-01-01T00:00:00Z",
});

describe("selection scoping", () => {
  const workspaces = [ws("ws-a"), ws("ws-b")];
  const projects = [proj("a1", "ws-a"), proj("a2", "ws-a"), proj("b1", "ws-b"), proj("b-arch", "ws-b", "archived")];

  it("scopes projects to the workspace", () => {
    expect(scopedProjects(projects, "ws-a").map((p) => p.id)).toEqual(["a1", "a2"]);
    expect(scopedProjects(projects, "__all__")).toHaveLength(4);
    expect(scopedProjects(projects, "")).toHaveLength(4);
  });

  it("active scope excludes archived", () => {
    expect(activeScopedProjects(projects, "ws-b").map((p) => p.id)).toEqual(["b1"]);
  });

  it("reconcile falls back when project is in another workspace", () => {
    const r = reconcileSelection(workspaces, projects, { workspaceId: "ws-b", projectId: "a1" });
    expect(r).toEqual({ workspaceId: "ws-b", projectId: "b1" });
  });

  it("reconcile resets foreign workspace to all", () => {
    const r = reconcileSelection(workspaces, projects, { workspaceId: "ws-other-profile", projectId: "a2" });
    expect(r.workspaceId).toBe("__all__");
    expect(r.projectId).toBe("a2");
  });

  it("reconcile clears project when scope has no active projects", () => {
    const r = reconcileSelection(workspaces, [proj("x", "ws-b", "archived")], { workspaceId: "ws-b", projectId: "x" });
    expect(r).toEqual({ workspaceId: "ws-b", projectId: "" });
  });

  it("per-profile keys differ", () => {
    expect(selectionKeys("p1").workspace).not.toBe(selectionKeys("p2").workspace);
    expect(selectionKeys(null).project).toContain("none");
  });
});
