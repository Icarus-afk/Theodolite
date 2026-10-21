import { useRef, useState } from "react";
import { Camera, Check, CreditCard, Download, KeyRound, Loader2, Lock, Monitor, Moon, RefreshCw, Stethoscope, Sun, Trash2, Upload, UserPlus } from "lucide-react";

import { useApp } from "@/context/AppContext";
import { useToast } from "@/context/ToastContext";
import { useAsync } from "@/lib/hooks";
import * as api from "@/lib/api/client";
import { toApiError, type ThemePreference } from "@/lib/api/types";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Switch } from "@/components/ui/switch";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Separator } from "@/components/ui/separator";
import { Badge } from "@/components/ui/badge";
import { PageHeader } from "@/components/patterns/PageHeader";
import { ProfileAvatar } from "@/components/patterns/Avatar";
import { ConfirmDialog } from "@/components/patterns/ConfirmDialog";
import { CreateProfileDialog } from "@/components/dialogs/CreateProfileDialog";
import { InlineError, LoadingState } from "@/components/patterns/states";
import { formatDateTime, relativeTime } from "@/lib/utils";

const THEME_OPTIONS: { value: ThemePreference; label: string; icon: React.ReactNode }[] = [
  { value: "light", label: "Light", icon: <Sun className="h-4 w-4" aria-hidden /> },
  { value: "dark", label: "Dark", icon: <Moon className="h-4 w-4" aria-hidden /> },
  { value: "system", label: "System", icon: <Monitor className="h-4 w-4" aria-hidden /> },
];

export function SettingsPage() {
  const app = useApp();
  const toast = useToast();
  const [createOpen, setCreateOpen] = useState(false);
  const [pendingDelete, setPendingDelete] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [telemetry, setTelemetry] = useState(false);

  const infoReq = useAsync(() => api.getAppInfo(), []);
  const settingsReq = useAsync(() => api.getSettings(), []);

  const resolvedTelemetry =
    settingsReq.data?.telemetryEnabled ?? telemetry;

  const handleTelemetry = async (enabled: boolean) => {
    setTelemetry(enabled);
    try {
      await api.updateSettings({ telemetryEnabled: enabled });
      toast.success(
        enabled ? "Optional telemetry enabled" : "Telemetry disabled",
        enabled
          ? "Phase 1 sends nothing. If telemetry is ever implemented it must be opt-in and documented."
          : undefined,
      );
      await settingsReq.refetch();
    } catch (err) {
      setTelemetry(resolvedTelemetry);
      toast.error("Could not update setting", toApiError(err).message);
    }
  };

  const handleSwitch = async (profileId: string) => {
    try {
      await app.switchProfile(profileId);
      toast.success("Profile switched");
    } catch (err) {
      toast.error("Could not switch profile", toApiError(err).message);
    }
  };

  const handleSetDefault = async (profileId: string) => {
    try {
      await app.setDefaultProfile(profileId);
      toast.success("Default profile updated");
    } catch (err) {
      toast.error("Could not set default", toApiError(err).message);
    }
  };

  const handleDelete = async () => {
    if (!pendingDelete) return;
    setBusy(true);
    try {
      await app.deleteProfile(pendingDelete);
      toast.success("Profile deleted");
      setPendingDelete(null);
    } catch (err) {
      toast.error("Could not delete profile", toApiError(err).message);
    } finally {
      setBusy(false);
    }
  };

  const pendingProfile = app.profiles.find((p) => p.id === pendingDelete);

  return (
    <div className="page-shell">
      <PageHeader
        title="Settings"
        description="Preferences for this installation. Everything is stored locally; nothing leaves this machine."
      />

      <div className="space-y-5">
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Appearance</CardTitle>
            <CardDescription>
              Light and dark themes plus your operating system preference.
              Severity and status always pair color with a text label.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <div className="flex flex-wrap gap-2" role="radiogroup" aria-label="Theme">
              {THEME_OPTIONS.map((option) => {
                const selected = app.theme === option.value;
                return (
                  <Button
                    key={option.value}
                    type="button"
                    variant={selected ? "default" : "outline"}
                    size="sm"
                    role="radio"
                    aria-checked={selected}
                    onClick={() => void app.setTheme(option.value)}
                  >
                    {option.icon} {option.label}
                    {selected ? <Check className="h-3.5 w-3.5" aria-hidden /> : null}
                  </Button>
                );
              })}
            </div>
            <p className="mt-2 text-xs text-muted-foreground">
              Current preference: <span className="font-medium text-foreground">{app.theme}</span>
            </p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <div className="flex items-center justify-between gap-2">
              <div>
                <CardTitle className="text-base">Local profiles</CardTitle>
                <CardDescription>
                  Profiles separate workspaces and projects on this machine.
                  This is a visibility boundary, not protection against other
                  people who can use this computer.
                </CardDescription>
              </div>
              <Button size="sm" onClick={() => setCreateOpen(true)}>
                <UserPlus className="h-4 w-4" /> New profile
              </Button>
            </div>
          </CardHeader>
          <CardContent>
            {app.profiles.length === 0 ? (
              <p className="text-sm text-muted-foreground">
                No profiles yet. Create one to begin.
              </p>
            ) : (
              <ul className="divide-y">
                {app.profiles.map((profile) => {
                  const isActive = profile.id === app.activeProfile?.id;
                  const workspaceCount = app.workspaces.filter(
                    (w) => w.profileId === profile.id,
                  ).length;
                  const projectCount = app.projects.filter(
                    (p) => p.profileId === profile.id,
                  ).length;
                  return (
                    <li key={profile.id} className="flex flex-wrap items-center gap-3 py-3">
                      <ProfileAvatar name={profile.name} color={profile.avatarColor} photoUrl={profile.avatarUrl} />
                      <div className="min-w-0 flex-1">
                        <p className="flex flex-wrap items-center gap-2 text-sm font-medium">
                          {profile.name}
                          {profile.isDefault ? (
                            <Badge variant="outline">Default</Badge>
                          ) : null}
                          {isActive ? (
                            <Badge variant="success">Active</Badge>
                          ) : null}
                        </p>
                        <p className="text-xs text-muted-foreground">
                          {isActive
                            ? `${workspaceCount} workspace(s) · ${projectCount} project(s)`
                            : "Switch to this profile to see its counts."}{" "}
                          · Created {relativeTime(profile.createdAt)}
                        </p>
                      </div>
                      <div className="flex flex-wrap items-center gap-1">
                        {!isActive ? (
                          <Button
                            variant="outline"
                            size="sm"
                            onClick={() => void handleSwitch(profile.id)}
                          >
                            Switch
                          </Button>
                        ) : null}
                        {!profile.isDefault ? (
                          <Button
                            variant="ghost"
                            size="sm"
                            onClick={() => void handleSetDefault(profile.id)}
                          >
                            <CreditCard className="h-3.5 w-3.5" /> Make default
                          </Button>
                        ) : null}
                        {app.profiles.length > 1 ? (
                          <Button
                            variant="ghost"
                            size="sm"
                            className="text-destructive hover:text-destructive"
                            onClick={() => setPendingDelete(profile.id)}
                          >
                            <Trash2 className="h-3.5 w-3.5" /> Delete
                          </Button>
                        ) : null}
                      </div>
                    </li>
                  );
                })}
              </ul>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">Privacy</CardTitle>
            <CardDescription>
              Theodolite is local-first with no mandatory account, server, or
              telemetry. Internet access is used only for tasks that inherently
              need it (DNS, tool downloads you approve).
            </CardDescription>
          </CardHeader>
          <CardContent>
            {settingsReq.loading ? (
              <LoadingState label="Loading preferences…" />
            ) : settingsReq.error ? (
              <InlineError error={settingsReq.error} onRetry={() => void settingsReq.refetch()} />
            ) : (
              <div className="flex items-start justify-between gap-4">
                <div>
                  <Label htmlFor="telemetry-switch" className="text-sm font-medium">
                    Optional telemetry
                  </Label>
                  <p className="mt-1 max-w-md text-sm text-muted-foreground">
                    Off by default. Phase 1 collects and transmits nothing
                    either way; this preference reserves the opt-in. If
                    telemetry is ever implemented, exactly what is sent will
                    be documented here first.
                  </p>
                </div>
                <Switch
                  id="telemetry-switch"
                  checked={resolvedTelemetry}
                  onCheckedChange={(v) => void handleTelemetry(v)}
                  aria-label="Optional telemetry"
                />
              </div>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">Application</CardTitle>
            <CardDescription>Version and local data location.</CardDescription>
          </CardHeader>
          <CardContent>
            {infoReq.loading ? (
              <LoadingState label="Loading…" />
            ) : infoReq.error ? (
              <InlineError error={infoReq.error} onRetry={() => void infoReq.refetch()} />
            ) : (
              <dl className="space-y-2 text-sm">
                <div className="flex items-baseline justify-between gap-4">
                  <dt className="text-muted-foreground">Version</dt>
                  <dd className="font-mono">{infoReq.data?.version ?? "—"}</dd>
                </div>
                <div className="flex items-baseline justify-between gap-4">
                  <dt className="text-muted-foreground">Database</dt>
                  <dd className="max-w-md truncate font-mono text-xs" title={infoReq.data?.databasePath}>
                    {infoReq.data?.databasePath ?? "—"}
                  </dd>
                </div>
                <div className="flex items-baseline justify-between gap-4">
                  <dt className="text-muted-foreground">Storage</dt>
                  <dd>SQLite (operating system app-data directory)</dd>
                </div>
                <div className="flex items-baseline justify-between gap-4">
                  <dt className="text-muted-foreground">Active profile since</dt>
                  <dd>
                    {app.activeProfile
                      ? formatDateTime(app.activeProfile.createdAt)
                      : "—"}
                  </dd>
                </div>
              </dl>
            )}
            <Separator className="my-4" />
            <p className="text-xs leading-relaxed text-muted-foreground">
              Exported reports and backups may contain sensitive findings —
              protect them accordingly. The database file itself is not
              encrypted; Theodolite avoids storing secrets in it by design
              (credentials live in your OS keychain instead).
            </p>
          </CardContent>
        </Card>

        <SecurityCard />
        <DataDiagnosticsCard />
      </div>

      <CreateProfileDialog
        open={createOpen}
        onOpenChange={setCreateOpen}
        onCreated={(profile) => toast.success(`Profile "${profile.name}" created`)}
      />
      <ConfirmDialog
        open={pendingDelete !== null}
        onOpenChange={(open) => {
          if (!open) setPendingDelete(null);
        }}
        title={`Delete profile "${pendingProfile?.name ?? ""}"?`}
        description="This permanently deletes the profile and all its workspaces, projects, and scope rules. This cannot be undone."
        confirmLabel="Delete profile"
        busy={busy}
        onConfirm={handleDelete}
      />
    </div>
  );
}


function DataDiagnosticsCard() {
  const toast = useToast();
  const [busy, setBusy] = useState<"backup" | "validate" | "restore" | "diag" | null>(null);
  const [backupInfo, setBackupInfo] = useState<string | null>(null);
  const [restorePath, setRestorePath] = useState("");
  const [staged, setStaged] = useState<Record<string, unknown> | null>(null);
  const [confirmRestore, setConfirmRestore] = useState(false);

  const handleBackup = async () => {
    setBusy("backup");
    try {
      const result = await api.createBackup();
      setBackupInfo(
        `${result.path} (${Math.round(result.bytes / 1024)} KiB, ${result.tables} tables)`,
      );
      toast.success("Backup created", "Stored in the app-data backups folder.");
    } catch (e) {
      toast.error("Backup failed", toApiError(e).message);
    } finally {
      setBusy(null);
    }
  };

  const handleValidate = async () => {
    if (!restorePath.trim()) return;
    setBusy("validate");
    try {
      const verdict = await api.validateBackup(restorePath.trim());
      toast.success("Backup is valid", verdict);
    } catch (e) {
      toast.error("Backup validation failed", toApiError(e).message);
    } finally {
      setBusy(null);
    }
  };

  const handleStageRestore = async () => {
    if (!restorePath.trim()) return;
    setBusy("restore");
    try {
      const out = await api.stageRestore(restorePath.trim());
      setStaged(out);
      setConfirmRestore(false);
      toast.success(
        "Restore staged",
        "Restart Theodolite to apply it. A pre-restore safety backup was saved first.",
      );
    } catch (e) {
      toast.error("Could not stage restore", toApiError(e).message);
    } finally {
      setBusy(null);
    }
  };

  const handleDiagnostics = async () => {
    setBusy("diag");
    try {
      const bundle = await api.getDiagnostics();
      const text = JSON.stringify(bundle, null, 2);
      const blob = new Blob([text], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "theodolite-diagnostics.json";
      a.click();
      URL.revokeObjectURL(url);
      toast.success("Diagnostics downloaded", "Counts and recent audit actions only — no secrets, no findings content.");
    } catch (e) {
      toast.error("Diagnostics failed", toApiError(e).message);
    } finally {
      setBusy(null);
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">Data &amp; diagnostics</CardTitle>
        <CardDescription>
          Consistent SQLite backups (VACUUM INTO), validated restores, and a
          secrets-free diagnostics bundle. Restores apply at next launch after
          integrity validation — the current database is safety-backed first.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-5">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <Button size="sm" onClick={() => void handleBackup()} disabled={busy !== null}>
              {busy === "backup" ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> : <Download className="h-4 w-4" aria-hidden />}
              Create backup
            </Button>
            <Button
              size="sm"
              variant="outline"
              onClick={() => void handleDiagnostics()}
              disabled={busy !== null}
            >
              {busy === "diag" ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> : <Stethoscope className="h-4 w-4" aria-hidden />}
              Export diagnostics
            </Button>
          </div>
          {backupInfo ? (
            <p className="mt-2 break-all font-mono text-xs text-muted-foreground">{backupInfo}</p>
          ) : null}
        </div>

        <Separator />

        <div className="space-y-3">
          <div className="space-y-2">
            <Label htmlFor="restore-path">Restore from backup file</Label>
            <div className="flex flex-wrap gap-2">
              <Input
                id="restore-path"
                value={restorePath}
                onChange={(e) => setRestorePath(e.target.value)}
                placeholder="/path/to/theodolite-backup-….db"
                className="min-w-56 flex-1 font-mono"
                spellCheck={false}
              />
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => void handleValidate()}
                disabled={busy !== null || !restorePath.trim()}
              >
                {busy === "validate" ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> : <RefreshCw className="h-4 w-4" aria-hidden />}
                Validate
              </Button>
              <Button
                type="button"
                variant="secondary"
                size="sm"
                onClick={() => setConfirmRestore(true)}
                disabled={busy !== null || !restorePath.trim()}
              >
                <Upload className="h-4 w-4" aria-hidden /> Stage restore…
              </Button>
            </div>
            <p className="text-xs text-muted-foreground">
              Validation runs integrity checks and required-table verification on a copy.
              Staging never touches your live data until you restart Theodolite.
            </p>
          </div>
          {staged ? (
            <p className="rounded-md border px-3 py-2 text-sm" role="status">
              Restore staged. <strong>Restart Theodolite now</strong> to apply it.
              Pre-restore safety backup:{" "}
              <span className="break-all font-mono text-xs">{String(staged.preRestoreBackup ?? "")}</span>
            </p>
          ) : null}
        </div>
      </CardContent>
      <ConfirmDialog
        open={confirmRestore}
        onOpenChange={setConfirmRestore}
        title="Stage database restore?"
        description="The selected backup will be validated, your current database safety-backed, and the restore applied automatically at the next Theodolite launch. Restart required."
        confirmLabel="Stage restore"
        destructive={false}
        busy={busy === "restore"}
        onConfirm={handleStageRestore}
      />
    </Card>
  );
}


function SecurityCard() {
  const app = useApp();
  const toast = useToast();
  const profile = app.activeProfile;
  const profileId = profile?.id;
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [currentPassword, setCurrentPassword] = useState("");
  const [removePassword, setRemovePassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);

  if (!profile || !profileId) return null;
  const hasPassword = profile.hasPassword;

  const handleSet = async () => {
    setBusy(true);
    setError(null);
    try {
      if (newPassword !== confirmPassword) {
        setError("New passwords do not match.");
        return;
      }
      await api.setPassword(profileId, newPassword, hasPassword ? currentPassword || null : null);
      toast.success(hasPassword ? "Password changed" : "Password protection enabled", "This profile now locks on switch and startup until unlocked.");
      setNewPassword("");
      setConfirmPassword("");
      setCurrentPassword("");
      await app.refreshProfiles();
      await app.refreshAuthState();
    } catch (e) {
      setError(toApiError(e).message);
    } finally {
      setBusy(false);
    }
  };

  const handleRemove = async () => {
    setBusy(true);
    setError(null);
    try {
      await api.clearPassword(profileId, removePassword);
      toast.success("Password protection removed");
      setRemovePassword("");
      await app.refreshProfiles();
      await app.refreshAuthState();
    } catch (e) {
      setError(toApiError(e).message);
    } finally {
      setBusy(false);
    }
  };

  const handlePhoto = async (file: File | null) => {
    if (!file) return;
    setError(null);
    try {
      const dataUri = await downscaleImage(file, 256);
      await api.setAvatar(profileId, dataUri);
      toast.success("Profile photo updated");
      await app.refreshProfiles();
    } catch (e) {
      setError(toApiError(e).message);
    }
  };

  const handleRemovePhoto = async () => {
    try {
      await api.clearAvatar(profileId);
      toast.success("Profile photo removed");
      await app.refreshProfiles();
    } catch (e) {
      setError(toApiError(e).message);
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <KeyRound className="h-4 w-4" aria-hidden /> Security — master password &amp; photo
        </CardTitle>
        <CardDescription>
          A per-profile password (Argon2id-hashed) locks this profile on startup and
          when switching. It protects against casual access on a shared machine — it
          does not encrypt the database file. There is no recovery if forgotten.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-5">
        <div className="flex flex-wrap items-center gap-3">
          <ProfileAvatar name={profile.name} color={profile.avatarColor} photoUrl={profile.avatarUrl} size="lg" />
          <div className="min-w-0 flex-1">
            <p className="text-sm font-medium">{profile.name}</p>
            <p className="text-xs text-muted-foreground">
              {profile.avatarUrl ? "Photo set" : "No photo — initials shown"} ·{" "}
              {hasPassword ? "Password protected" : "No password"}
            </p>
          </div>
          <input
            ref={fileRef}
            type="file"
            accept="image/png,image/jpeg,image/webp,image/gif"
            className="sr-only"
            aria-label="Choose profile photo"
            onChange={(e) => void handlePhoto(e.target.files?.[0] ?? null)}
          />
          <Button type="button" variant="outline" size="sm" onClick={() => fileRef.current?.click()}>
            <Camera className="h-3.5 w-3.5" aria-hidden /> {profile.avatarUrl ? "Change photo" : "Add photo"}
          </Button>
          {profile.avatarUrl ? (
            <Button type="button" variant="ghost" size="sm" className="text-destructive hover:text-destructive" onClick={() => void handleRemovePhoto()}>
              <Trash2 className="h-3.5 w-3.5" aria-hidden /> Remove
            </Button>
          ) : null}
        </div>

        <Separator />

        {hasPassword ? (
          <div className="space-y-3">
            <Label htmlFor="sec-current">Current password</Label>
            <Input
              id="sec-current"
              type="password"
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              autoComplete="current-password"
            />
            <div className="grid gap-3 sm:grid-cols-2">
              <div className="space-y-2">
                <Label htmlFor="sec-new">New password</Label>
                <Input
                  id="sec-new"
                  type="password"
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  autoComplete="new-password"
                  placeholder="At least 8 characters"
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="sec-confirm">Confirm new password</Label>
                <Input
                  id="sec-confirm"
                  type="password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  autoComplete="new-password"
                />
              </div>
            </div>
          </div>
        ) : (
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-2">
              <Label htmlFor="sec-new">Master password</Label>
              <Input
                id="sec-new"
                type="password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                autoComplete="new-password"
                placeholder="At least 8 characters"
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="sec-confirm">Confirm password</Label>
              <Input
                id="sec-confirm"
                type="password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                autoComplete="new-password"
              />
            </div>
          </div>
        )}

        {error ? (
          <p className="flex items-center gap-1.5 text-sm text-destructive" role="alert">
            <Lock className="h-3.5 w-3.5" aria-hidden /> {error}
          </p>
        ) : null}

        <div className="flex flex-wrap gap-2">
          <Button
            size="sm"
            onClick={() => void handleSet()}
            disabled={busy || !newPassword || newPassword !== confirmPassword || (hasPassword && !currentPassword)}
          >
            {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden /> : <Lock className="h-3.5 w-3.5" aria-hidden />}
            {hasPassword ? "Change password" : "Enable password protection"}
          </Button>
          <Button size="sm" variant="outline" onClick={() => void app.lockNow()} disabled={busy || !hasPassword}>
            <Lock className="h-3.5 w-3.5" aria-hidden /> Lock now
          </Button>
        </div>

        {hasPassword ? (
          <div className="space-y-2 rounded-md border px-3 py-3">
            <Label htmlFor="sec-remove">Remove protection — confirm current password</Label>
            <div className="flex flex-wrap gap-2">
              <Input
                id="sec-remove"
                type="password"
                value={removePassword}
                onChange={(e) => setRemovePassword(e.target.value)}
                autoComplete="current-password"
                className="min-w-48 flex-1"
              />
              <Button
                type="button"
                variant="destructive"
                size="sm"
                disabled={busy || !removePassword}
                onClick={() => void handleRemove()}
              >
                Remove password
              </Button>
            </div>
          </div>
        ) : null}
      </CardContent>
    </Card>
  );
}

/** Downscale an image file to a square data URI (PNG) via canvas. */
async function downscaleImage(file: File, maxSize: number): Promise<string> {
  const bitmap = await createImageBitmap(file);
  const scale = Math.min(1, maxSize / Math.max(bitmap.width, bitmap.height));
  const w = Math.max(1, Math.round(bitmap.width * scale));
  const h = Math.max(1, Math.round(bitmap.height * scale));
  const canvas = document.createElement("canvas");
  canvas.width = w;
  canvas.height = h;
  const ctx = canvas.getContext("2d");
  if (!ctx) throw new Error("Canvas is unavailable in this webview");
  ctx.drawImage(bitmap, 0, 0, w, h);
  return canvas.toDataURL("image/png");
}
