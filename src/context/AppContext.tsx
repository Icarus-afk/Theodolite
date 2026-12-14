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
  /** Workspace switcher selection ("__all__" = all workspaces). Persisted locally. */
  activeWorkspaceId: string;
  setActiveWorkspaceId: (id: string) => void;
  /** Globally active project for project-scoped pages (persisted locally).
   * Empty string means "no explicit choice" (pages fall back to first). */
  activeProjectId: string;
  setActiveProjectId: (id: string) => void;
  /** Resolved active project (explicit choice if valid, else first active). */
  activeProject: Project | null;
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

export function AppProvider({ children }: { children: ReactNode }) {
  const [loading, setLoading] = useState(true);
  const [profiles, setProfiles] = useState<LocalProfile[]>([]);
  const [activeProfileId, setActiveProfileId] = useState<string | null>(null);
  const [workspaces, setWorkspaces] = useState<Workspace[]>([]);
  const [projects, setProjects] = useState<Project[]>([]);
  const [theme, setThemeState] = useState<ThemePreference>(() => readCachedTheme());
  const [sidebarCollapsed, setSidebarCollapsedState] = useState(false);
  const [locked, setLocked] = useState(false);
  const [activeWorkspaceId, setActiveWorkspaceIdState] = useState<string>(() => {
    try {
      return localStorage.getItem(WORKSPACE_KEY) ?? "__all__";
    } catch {
      return "__all__";
    }
  });
  const [error, setError] = useState<string | null>(null);
  const [unreadNotifications, setUnreadNotifications] = useState(0);
  const [activeProjectId, setActiveProjectIdState] = useState<string>(() => {
    try {
      return localStorage.getItem(PROJECT_KEY) ?? "";
    } catch {
      return "";
    }
  });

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

  const setActiveWorkspaceId = useCallback((id: string) => {
    setActiveWorkspaceIdState(id);
    try {
      localStorage.setItem(WORKSPACE_KEY, id);
    } catch {
      /* storage unavailable */
    }
  }, []);

  const setActiveProjectId = useCallback((id: string) => {
    setActiveProjectIdState(id);
    try {
      if (id) localStorage.setItem(PROJECT_KEY, id);
      else localStorage.removeItem(PROJECT_KEY);
    } catch {
      /* storage unavailable */
    }
  }, []);

  const activeProject = useMemo(() => {
    const chosen = projects.find((p) => p.id === activeProjectId && p.status === "active");
    if (chosen) return chosen;
    return projects.find((p) => p.status === "active") ?? null;
  }, [projects, activeProjectId]);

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
  }, [activeProfileId]);

  useEffect(() => {
    if (!activeProfileId || locked) {
      setWorkspaces([]);
      setProjects([]);
      return;
    }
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
    setActiveProfileId(profileId);
    try {
      localStorage.removeItem(WORKSPACE_KEY);
      localStorage.removeItem(PROJECT_KEY);
    } catch {
      /* ignore */
    }
    setActiveWorkspaceIdState("__all__");
    setActiveProjectIdState("");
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
        setActiveProfileId(settings.activeProfileId);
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
