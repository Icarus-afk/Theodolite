import { useState } from "react";
import {
  Check,
  ChevronDown,
  CreditCard,
  FolderKanban,
  PanelLeft,
  Plus,
  Search,
  Lock,
  Settings as SettingsIcon,
  Trash2,
  UserPlus,
  Users,
} from "lucide-react";
import { useNavigate } from "react-router-dom";

import { useApp } from "@/context/AppContext";
import { useToast } from "@/context/ToastContext";
import { toApiError } from "@/lib/api/types";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { ProfileAvatar } from "@/components/patterns/Avatar";
import { ConfirmDialog } from "@/components/patterns/ConfirmDialog";
import { CommandPalette } from "@/components/CommandPalette";
import { CreateProfileDialog } from "@/components/dialogs/CreateProfileDialog";

export function Topbar({
  paletteOpen,
  onPaletteOpenChange,
}: {
  paletteOpen: boolean;
  onPaletteOpenChange: (open: boolean) => void;
}) {
  const navigate = useNavigate();
  const app = useApp();
  const toast = useToast();
  const setPaletteOpen = onPaletteOpenChange;
  const [createOpen, setCreateOpen] = useState(false);
  const [pendingDelete, setPendingDelete] = useState<string | null>(null);
  const [deleting, setDeleting] = useState(false);

  const active = app.activeProfile;

  const handleSwitch = async (profileId: string) => {
    try {
      await app.switchProfile(profileId);
      toast.success("Profile switched", "You are now viewing this profile's data. Other profiles' projects remain hidden.");
    } catch (err) {
      toast.error("Could not switch profile", toApiError(err).message);
    }
  };

  const handleDelete = async () => {
    if (!pendingDelete) return;
    setDeleting(true);
    try {
      await app.deleteProfile(pendingDelete);
      toast.success("Profile deleted", "Its workspaces and projects were removed with it.");
      setPendingDelete(null);
      navigate("/");
    } catch (err) {
      toast.error("Could not delete profile", toApiError(err).message);
    } finally {
      setDeleting(false);
    }
  };

  const pendingProfile = app.profiles.find((p) => p.id === pendingDelete);

  return (
    <>
      <header className="flex h-12 shrink-0 items-center gap-2 border-b bg-card px-3 shadow-sm">
        <Button
          variant="ghost"
          size="icon"
          className="h-8 w-8"
          onClick={() => void app.setSidebarCollapsed(!app.sidebarCollapsed)}
          aria-label={app.sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"}
        >
          <PanelLeft className="h-4 w-4" />
        </Button>

        <button
          type="button"
          onClick={() => setPaletteOpen(true)}
          className="flex h-8 min-w-0 flex-1 items-center gap-2 rounded-md border bg-muted/50 px-2.5 text-left text-[13px] text-muted-foreground transition-colors hover:bg-accent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring sm:max-w-md"
          aria-label="Search everything (Ctrl+K)"
          aria-keyshortcuts="Control+K"
        >
          <Search className="h-3.5 w-3.5 shrink-0" />
          <span className="truncate">Search findings, assets, projects…</span>
          <kbd className="ml-auto hidden rounded border bg-background px-1 font-mono text-[10px] sm:block">
            Ctrl K
          </kbd>
        </button>

        <div className="ml-auto flex items-center gap-1">
          {app.projects.length > 0 ? (
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button
                  variant="ghost"
                  className="hidden h-9 gap-1.5 px-2 text-sm text-muted-foreground hover:text-foreground md:inline-flex"
                  aria-label="Switch active project"
                  title="Active project for Discovery, Assets, Web Security, Findings scopes"
                >
                  <FolderKanban className="h-3.5 w-3.5" aria-hidden />
                  <span className="max-w-36 truncate">
                    {app.activeProject?.name ?? "No project"}
                  </span>
                  <ChevronDown className="h-3.5 w-3.5" aria-hidden />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end" className="w-64">
                <DropdownMenuLabel>Active project</DropdownMenuLabel>
                <DropdownMenuSeparator />
                {app.projects
                  .filter((pr) => pr.status === "active")
                  .map((pr) => {
                    const isActive = pr.id === app.activeProject?.id;
                    return (
                      <DropdownMenuItem
                        key={pr.id}
                        onSelect={() => app.setActiveProjectId(pr.id)}
                        className="gap-2"
                      >
                        <span className="flex-1 truncate">{pr.name}</span>
                        {isActive ? <Check className="h-4 w-4 text-primary" aria-label="Active" /> : null}
                      </DropdownMenuItem>
                    );
                  })}
                <DropdownMenuSeparator />
                <DropdownMenuItem onSelect={() => navigate("/projects")}>
                  <FolderKanban className="h-4 w-4" aria-hidden /> Manage projects
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          ) : null}

          {app.workspaces.length > 0 ? (
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button
                  variant="ghost"
                  className="hidden h-9 gap-1.5 px-2 text-sm text-muted-foreground hover:text-foreground md:inline-flex"
                  aria-label="Switch workspace"
                >
                  <Users className="h-3.5 w-3.5" aria-hidden />
                  <span className="max-w-32 truncate">
                    {app.activeWorkspaceId === "__all__"
                      ? "All workspaces"
                      : app.workspaces.find((w) => w.id === app.activeWorkspaceId)?.name ?? "Workspace"}
                  </span>
                  <ChevronDown className="h-3.5 w-3.5" aria-hidden />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end" className="w-56">
                <DropdownMenuLabel>Workspace</DropdownMenuLabel>
                <DropdownMenuSeparator />
                <DropdownMenuItem onSelect={() => { app.setActiveWorkspaceId("__all__"); navigate("/projects"); }}>
                  All workspaces
                  {app.activeWorkspaceId === "__all__" ? <Check className="ml-auto h-4 w-4 text-primary" aria-hidden /> : null}
                </DropdownMenuItem>
                {app.workspaces.map((ws) => (
                  <DropdownMenuItem
                    key={ws.id}
                    onSelect={() => { app.setActiveWorkspaceId(ws.id); navigate("/projects"); }}
                  >
                    <span className="flex-1 truncate">{ws.name}</span>
                    {app.activeWorkspaceId === ws.id ? <Check className="ml-auto h-4 w-4 text-primary" aria-hidden /> : null}
                  </DropdownMenuItem>
                ))}
              </DropdownMenuContent>
            </DropdownMenu>
          ) : null}

          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button
                variant="ghost"
                className="h-9 gap-2 px-2"
                aria-label={active ? `Profile: ${active.name}. Switch profile` : "Switch profile"}
              >
                {active ? (
                  <ProfileAvatar name={active.name} color={active.avatarColor} photoUrl={active.avatarUrl} size="sm" />
                ) : null}
                <span className="hidden max-w-36 truncate text-sm font-medium md:block">
                  {active ? active.name : "No profile"}
                </span>
                <ChevronDown className="h-3.5 w-3.5 text-muted-foreground" aria-hidden />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="w-64">
              <DropdownMenuLabel>Local profiles</DropdownMenuLabel>
              <DropdownMenuSeparator />
              {app.profiles.map((profile) => {
                const isActive = profile.id === app.activeProfileId;
                return (
                  <DropdownMenuItem
                    key={profile.id}
                    onSelect={() => void handleSwitch(profile.id)}
                    className="gap-2"
                  >
                    <ProfileAvatar name={profile.name} color={profile.avatarColor} photoUrl={profile.avatarUrl} size="sm" />
                    <span className="flex-1 truncate">{profile.name}</span>
                    {profile.isDefault ? (
                      <span className="text-[10px] uppercase tracking-wide text-muted-foreground">
                        default
                      </span>
                    ) : null}
                    {isActive ? (
                      <Check className="h-4 w-4 text-primary" aria-label="Active" />
                    ) : null}
                  </DropdownMenuItem>
                );
              })}
              <DropdownMenuSeparator />
              <DropdownMenuItem onSelect={() => setCreateOpen(true)}>
                <UserPlus className="h-4 w-4" /> New profile
              </DropdownMenuItem>
              <DropdownMenuItem onSelect={() => void app.setDefaultProfile(app.activeProfileId ?? "")} disabled={!active}>
                <CreditCard className="h-4 w-4" /> Make active profile the default
              </DropdownMenuItem>
              <DropdownMenuItem onSelect={() => navigate("/settings")}>
                <SettingsIcon className="h-4 w-4" /> Profile settings
              </DropdownMenuItem>
              {app.profiles.length > 1 && active ? (
                <>
                  <DropdownMenuSeparator />
                  <DropdownMenuItem
                    className="text-destructive focus:text-destructive"
                    onSelect={() => setPendingDelete(active.id)}
                  >
                    <Trash2 className="h-4 w-4" /> Delete active profile
                  </DropdownMenuItem>
                </>
              ) : null}
            </DropdownMenuContent>
          </DropdownMenu>

          {active?.hasPassword ? (
            <Button
              variant="ghost"
              size="icon"
              className="h-8 w-8"
              onClick={() => void app.lockNow()}
              aria-label="Lock profile"
              title="Lock profile"
            >
              <Lock className="h-4 w-4" />
            </Button>
          ) : null}
          <Button variant="ghost" size="icon" className="h-8 w-8" onClick={() => navigate("/settings")} aria-label="Settings">
            <SettingsIcon className="h-4 w-4" />
          </Button>
          <Button
            onClick={() => setCreateOpen(true)}
            size="sm"
            className="hidden sm:inline-flex"
            aria-label="Create a new local profile"
          >
            <Plus className="h-4 w-4" /> Profile
          </Button>
        </div>
      </header>

      <CommandPalette open={paletteOpen} onOpenChange={setPaletteOpen} />
      <CreateProfileDialog
        open={createOpen}
        onOpenChange={setCreateOpen}
        onCreated={(profile) => {
          toast.success(`Profile "${profile.name}" created`);
        }}
      />
      <ConfirmDialog
        open={pendingDelete !== null}
        onOpenChange={(open) => {
          if (!open) setPendingDelete(null);
        }}
        title={`Delete profile "${pendingProfile?.name ?? ""}"?`}
        description="This permanently deletes the profile and all of its workspaces, projects, and scope rules. This cannot be undone."
        confirmLabel="Delete profile"
        busy={deleting}
        onConfirm={handleDelete}
      />
    </>
  );
}
