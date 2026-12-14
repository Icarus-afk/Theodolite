import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";

import * as api from "@/lib/api/client";
import type {
  LocalProfile,
  Project,
  Settings,
  ThemePreference,
  Workspace,
} from "@/lib/api/types";
import { toApiError } from "@/lib/api/types";
import { applyTheme, onSystemThemeChange, readCachedTheme } from "@/lib/theme";
import {
  activeScopedProjects,
  reconcileSelection,
  selectionKeys,
} from "@/lib/selection";

interface AppState {
  loading: boolean;
  profiles: LocalProfile[];
  /** The profile whose data is currently visible. Null before onboarding. */
  activeProfile: LocalProfile | null;
  activeProfileId: string | null;
  workspaces: Workspace[];
  projects: Project[];
  theme: ThemePreference;
  sidebarCollapsed: boolean;
  setTheme: (theme: ThemePreference) => Promise<void>;
  setSidebarCollapsed: (collapsed: boolean) => Promise<void>;
  switchProfile: (profileId: string) => Promise<void>;
  /** Workspace switcher selection ("__all__" = all workspaces).
   * Persisted per-profile; reconciled against loaded data. */
  activeWorkspaceId: string;
  setActiveWorkspaceId: (id: string) => void;
  /** Globally active project for project-scoped pages (per-profile persisted).
   * Always scoped to the active workspace when one is selected. */
  activeProjectId: string;
  setActiveProjectId: (id: string) => void;
  /** Resolved active project (choice if valid in scope, else first in scope). */
  activeProject: Project | null;
  /** Active projects within the current workspace scope (single source). */
  scopedActiveProjects: Project[];
  /** False until workspaces/projects for the active profile have loaded
   * and selection reconciled. Project-scoped pages must not query with
   * projectId=null (profile-wide) before this is true. */
  selectionReady: boolean;
  /** Unacknowledged notifications for the active profile (sidebar badge). */
  unreadNotifications: number;
  refreshNotificationCount: () => Promise<void>;
  /** True when the active profile has a password and is locked. */
  locked: boolean;
  unlockWithPassword: (password: string) => Promise<boolean>;
  lockNow: () => Promise<void>;
  refreshAuthState: () => Promise<void>;
  createProfile: (name: string) => Promise<LocalProfile>;
  deleteProfile: (profileId: string) => Promise<void>;
  setDefaultProfile: (profileId: string) => Promise<void>;
  refreshProfiles: () => Promise<void>;
  refreshWorkspacesAndProjects: () => Promise<void>;
  error: string | null;
  clearError: () => void;
}

const AppContext = createContext<AppState | null>(null);

const WORKSPACE_KEY = "theodolite-active-workspace";
const PROJECT_KEY = "theodolite-active-project";

function readSelection(profileId: string | null): { workspaceId: string; projectId: string } {
  const keys = selectionKeys(profileId);
  try {
    return {
      workspaceId: localStorage.getItem(keys.workspace) ?? "__all__",
      projectId: localStorage.getItem(keys.project) ?? "",
    };
  } catch {
    return { workspaceId: "__all__", projectId: "" };
  }
}

function writeSelection(
  profileId: string | null,
  sel: { workspaceId: string; projectId: string },
) {
  const keys = selectionKeys(profileId);
  try {
    localStorage.setItem(keys.workspace, sel.workspaceId);
    if (sel.projectId) localStorage.setItem(keys.project, sel.projectId);
    else localStorage.removeItem(keys.project);
  } catch {
    /* storage unavailable */
  }
}

export function AppProvider({ children }: { children: ReactNode }) {
  const [loading, setLoading] = useState(true);
  const [profiles, setProfiles] = useState<LocalProfile[]>([]);
  const [activeProfileId, setActiveProfileId] = useState<string | null>(null);
  const [workspaces, setWorkspaces] = useState<Workspace[]>([]);
  const [projects, setProjects] = useState<Project[]>([]);
  const [theme, setThemeState] = useState<ThemePreference>(() => readCachedTheme());
  const [sidebarCollapsed, setSidebarCollapsedState] = useState(false);
  const [locked, setLocked] = useState(false);
  const [activeWorkspaceId, setActiveWorkspaceIdState] = useState<string>("__all__");
  const [error, setError] = useState<string | null>(null);
  const [unreadNotifications, setUnreadNotifications] = useState(0);
  const [activeProjectId, setActiveProjectIdState] = useState<string>("");
  const [selectionReady, setSelectionReady] = useState(false);

  const clearError = useCallback(() => setError(null), []);

  const refreshNotificationCount = useCallback(async () => {
    if (!activeProfileId) {
      setUnreadNotifications(0);
      return;
    }
    try {
      setUnreadNotifications(await api.notificationCount(activeProfileId));
    } catch {
      /* badge is best-effort */
    }
  }, [activeProfileId]);

  // Keep the unread badge fresh (scan completions, monitoring events).
  useEffect(() => {
    if (!activeProfileId || locked) {
      setUnreadNotifications(0);
      return;
    }
    void refreshNotificationCount();
    const id = window.setInterval(() => void refreshNotificationCount(), 30000);
    return () => window.clearInterval(id);
  }, [activeProfileId, locked, refreshNotificationCount]);

  // ----------------------------------------------------------n initial load
  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const settings = await api.getSettings();
        if (cancelled) return;
        setThemeState(settings.theme);
        applyTheme(settings.theme);
        setSidebarCollapsedState(settings.sidebarCollapsed);
        setActiveProfileId(settings.activeProfileId);
        const sel = readSelection(settings.activeProfileId);
        setActiveWorkspaceIdState(sel.workspaceId);
        setActiveProjectIdState(sel.projectId);
        const list = await api.listProfiles();
        if (cancelled) return;
        setProfiles(list);
      } catch (err) {
        if (!cancelled) setError(toApiError(err).message);
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  // Follow OS theme while preference is "system".
  useEffect(() => {
    if (theme !== "system") return;
    const unsub = onSystemThemeChange(() => applyTheme("system"));
    return unsub;
  }, [theme]);

  const activeProfile = useMemo(
    () => profiles.find((p) => p.id === activeProfileId) ?? null,
    [profiles, activeProfileId],
  );

  // Password lock state for the active profile.
  const refreshAuthState = useCallback(async () => {
    if (!activeProfileId) {
      setLocked(false);
      return;
    }
    try {
      const state = await api.profileAuthState(activeProfileId);
      setLocked(state.hasPassword && !state.unlocked);
    } catch {
      setLocked(false);
    }
  }, [activeProfileId]);

  useEffect(() => {
    void refreshAuthState();
  }, [refreshAuthState]);

  const unlockWithPassword = useCallback(
    async (password: string): Promise<boolean> => {
      if (!activeProfileId) return false;
      const ok = await api.unlockProfile(activeProfileId, password);
      if (ok) setLocked(false);
      return ok;
    },
    [activeProfileId],
  );

  const setActiveWorkspaceId = useCallback(
    (id: string) => {
      setActiveWorkspaceIdState(id);
      // Reconcile project into the new workspace scope immediately.
      const next = reconcileSelection(workspaces, projects, {
        workspaceId: id,
        projectId: activeProjectId,
      });
      setActiveProjectIdState(next.projectId);
      writeSelection(activeProfileId, {
        workspaceId: id,
        projectId: next.projectId,
      });
    },
    [activeProfileId, workspaces, projects, activeProjectId],
  );

  const setActiveProjectId = useCallback(
    (id: string) => {
      setActiveProjectIdState(id);
      writeSelection(activeProfileId, {
        workspaceId: activeWorkspaceId,
        projectId: id,
      });
    },
    [activeProfileId, activeWorkspaceId],
  );

  const scopedActiveProjects = useMemo(
    () => activeScopedProjects(projects, activeWorkspaceId),
    [projects, activeWorkspaceId],
  );

  const activeProject = useMemo(() => {
    const chosen = scopedActiveProjects.find((p) => p.id === activeProjectId);
    if (chosen) return chosen;
    return scopedActiveProjects[0] ?? null;
  }, [scopedActiveProjects, activeProjectId]);

  const lockNow = useCallback(async () => {
    if (!activeProfileId) return;
    await api.lockProfile(activeProfileId);
    setLocked(true);
  }, [activeProfileId]);

  // ----------------------------------------------------------n data loading
  const refreshProfiles = useCallback(async () => {
    const list = await api.listProfiles();
    setProfiles(list);
  }, []);

  const refreshWorkspacesAndProjects = useCallback(async () => {
    if (!activeProfileId) {
      setWorkspaces([]);
      setProjects([]);
      return;
    }
    const [ws, proj] = await Promise.all([
      api.listWorkspaces(activeProfileId),
      api.listProjects(activeProfileId),
    ]);
    setWorkspaces(ws);
    setProjects(proj);
    const next = reconcileSelection(ws, proj, {
      workspaceId: activeWorkspaceId,
      projectId: activeProjectId,
    });
    setActiveWorkspaceIdState(next.workspaceId);
    setActiveProjectIdState(next.projectId);
    writeSelection(activeProfileId, next);
    setSelectionReady(true);
  }, [activeProfileId, activeWorkspaceId, activeProjectId]);

  useEffect(() => {
    if (!activeProfileId || locked) {
      setWorkspaces([]);
      setProjects([]);
      setSelectionReady(false);
      return;
    }
    // Clear immediately on profile change so no foreign rows flash/render.
    setWorkspaces([]);
    setProjects([]);
    setSelectionReady(false);
    let cancelled = false;
    (async () => {
      try {
        const [ws, proj] = await Promise.all([
          api.listWorkspaces(activeProfileId),
          api.listProjects(activeProfileId),
        ]);
        if (cancelled) return;
        setWorkspaces(ws);
        setProjects(proj);
        const sel = readSelection(activeProfileId);
        const next = reconcileSelection(ws, proj, sel);
        setActiveWorkspaceIdState(next.workspaceId);
        setActiveProjectIdState(next.projectId);
        writeSelection(activeProfileId, next);
        if (!cancelled) setSelectionReady(true);
      } catch (err) {
        if (!cancelled) setError(toApiError(err).message);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [activeProfileId, locked]);

  // ----------------------------------------------------------n actions
  const switchProfile = useCallback(async (profileId: string) => {
    await api.updateSettings({ activeProfileId: profileId });
    // Clear foreign data synchronously before the new profile loads.
    setWorkspaces([]);
    setProjects([]);
    setSelectionReady(false);
    setActiveProfileId(profileId);
    const sel = readSelection(profileId);
    setActiveWorkspaceIdState(sel.workspaceId);
    setActiveProjectIdState(sel.projectId);
  }, []);

  const createProfile = useCallback(
    async (name: string) => {
      const created = await api.createProfile(name);
      await refreshProfiles();
      // First profile becomes active automatically in the Rust core; make
      // sure the UI follows for subsequent creations too when none is active.
      if (!activeProfileId) {
        setActiveProfileId(created.id);
      }
      return created;
    },
    [activeProfileId, refreshProfiles],
  );

  const deleteProfile = useCallback(
    async (profileId: string) => {
      await api.deleteProfile(profileId);
      await refreshProfiles();
      if (profileId === activeProfileId) {
        const settings = await api.getSettings();
        setWorkspaces([]);
        setProjects([]);
        setSelectionReady(false);
        setActiveProfileId(settings.activeProfileId);
        const sel = readSelection(settings.activeProfileId);
        setActiveWorkspaceIdState(sel.workspaceId);
        setActiveProjectIdState(sel.projectId);
      }
    },
    [activeProfileId, refreshProfiles],
  );

  const setDefaultProfile = useCallback(
    async (profileId: string) => {
      await api.setDefaultProfile(profileId);
      await refreshProfiles();
    },
    [refreshProfiles],
  );

  const setTheme = useCallback(async (next: ThemePreference) => {
    setThemeState(next);
    applyTheme(next);
    try {
      await api.updateSettings({ theme: next });
    } catch {
      /* preference reverts on next load; applied theme stays for this session */
    }
  }, []);

  const setSidebarCollapsed = useCallback(async (collapsed: boolean) => {
    setSidebarCollapsedState(collapsed);
    try {
      await api.updateSettings({ sidebarCollapsed: collapsed });
    } catch {
      /* non-fatal */
    }
  }, []);

  const value = useMemo<AppState>(
    () => ({
      loading,
      profiles,
      activeProfile,
      activeProfileId,
      workspaces,
      projects,
      theme,
      sidebarCollapsed,
      setTheme,
      setSidebarCollapsed,
      switchProfile,
      activeWorkspaceId,
      setActiveWorkspaceId,
      activeProjectId,
      setActiveProjectId,
      activeProject,
      scopedActiveProjects,
      selectionReady,
      unreadNotifications,
      refreshNotificationCount,
      locked,
      unlockWithPassword,
      lockNow,
      refreshAuthState,
      createProfile,
      deleteProfile,
      setDefaultProfile,
      refreshProfiles,
      refreshWorkspacesAndProjects,
      error,
      clearError,
    }),
    [
      loading,
      profiles,
      activeProfile,
      activeProfileId,
      workspaces,
      projects,
      theme,
      sidebarCollapsed,
      setTheme,
      setSidebarCollapsed,
      switchProfile,
      activeWorkspaceId,
      setActiveWorkspaceId,
      activeProjectId,
      setActiveProjectId,
      activeProject,
      scopedActiveProjects,
      selectionReady,
      unreadNotifications,
      refreshNotificationCount,
      locked,
      unlockWithPassword,
      lockNow,
      refreshAuthState,
      createProfile,
      deleteProfile,
      setDefaultProfile,
      refreshProfiles,
      refreshWorkspacesAndProjects,
      error,
      clearError,
    ],
  );

  return <AppContext.Provider value={value}>{children}</AppContext.Provider>;
}

export function useApp(): AppState {
  const ctx = useContext(AppContext);
  if (!ctx) throw new Error("useApp must be used within AppProvider");
  return ctx;
}

// Re-exported so pages read active workspace/project selection helpers from
// one place. Selection itself is URL-driven; these keys exist only to
// remember the last context across sessions.
export const activeWorkspaceKey = WORKSPACE_KEY;
export const activeProjectKey = PROJECT_KEY;
export type { Settings };
