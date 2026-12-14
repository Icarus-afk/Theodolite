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

/**
 * Compact settings (dense two-column grid). All copy is trimmed to one
 * line where possible; destructive/advanced actions stay explicit.
 */

const THEME_OPTIONS: { value: ThemePreference; label: string; icon: React.ReactNode }[] = [
  { value: "light", label: "Light", icon: <Sun className="h-3.5 w-3.5" aria-hidden /> },
  { value: "dark", label: "Dark", icon: <Moon className="h-3.5 w-3.5" aria-hidden /> },
  { value: "system", label: "System", icon: <Monitor className="h-3.5 w-3.5" aria-hidden /> },
];

function CompactCard({
  title,
  description,
  children,
  actions,
}: {
  title: string;
  description?: string;
  children: React.ReactNode;
  actions?: React.ReactNode;
}) {
  return (
    <Card>
      <CardHeader className="flex flex-row items-start justify-between gap-2 px-4 py-3">
        <div className="min-w-0">
          <CardTitle className="text-sm">{title}</CardTitle>
          {description ? <CardDescription className="mt-0.5 text-xs">{description}</CardDescription> : null}
        </div>
        {actions}
      </CardHeader>
      <CardContent className="px-4 pb-4 pt-0">{children}</CardContent>
    </Card>
  );
}

export function SettingsPage() {
  const app = useApp();
  const toast = useToast();
  const [createOpen, setCreateOpen] = useState(false);
  const [pendingDelete, setPendingDelete] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [telemetry, setTelemetry] = useState(false);

  const infoReq = useAsync(() => api.getAppInfo(), []);
  const settingsReq = useAsync(() => api.getSettings(), []);
  const resolvedTelemetry = settingsReq.data?.telemetryEnabled ?? telemetry;

  const handleTelemetry = async (enabled: boolean) => {
    setTelemetry(enabled);
    try {
      await api.updateSettings({ telemetryEnabled: enabled });
      toast.success(enabled ? "Telemetry enabled" : "Telemetry disabled");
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
      <PageHeader title="Settings" description="Local-only preferences. Nothing leaves this machine." />

      <div className="grid items-start gap-3 lg:grid-cols-2">
        <div className="space-y-3">
          <CompactCard title="Appearance" description="Severity/status always pair color with text.">
            <div className="flex flex-wrap gap-1.5" role="radiogroup" aria-label="Theme">
              {THEME_OPTIONS.map((option) => {
                const selected = app.theme === option.value;
                return (
                  <Button
                    key={option.value}
                    type="button"
                    variant={selected ? "default" : "outline"}
                    size="sm"
                    className="h-8 px-2.5 text-xs"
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
          </CompactCard>

          <CompactCard title="Privacy" description="Off by default; this build collects nothing either way.">
            {settingsReq.loading ? (
              <LoadingState label="Loading preferences…" />
            ) : settingsReq.error ? (
              <InlineError error={settingsReq.error} onRetry={() => void settingsReq.refetch()} />
            ) : (
              <div className="flex items-center justify-between gap-3">
                <Label htmlFor="telemetry-switch" className="text-sm">Optional telemetry</Label>
                <Switch
                  id="telemetry-switch"
                  checked={resolvedTelemetry}
                  onCheckedChange={(v) => void handleTelemetry(v)}
                  aria-label="Optional telemetry"
                />
              </div>
            )}
          </CompactCard>

          <CompactCard title="About" description="Local SQLite database in the OS app-data directory.">
            {infoReq.loading ? (
              <LoadingState label="Loading…" />
            ) : infoReq.error ? (
              <InlineError error={infoReq.error} onRetry={() => void infoReq.refetch()} />
            ) : (
              <dl className="space-y-1.5 text-sm">
                <Row label="Version"><span className="font-mono">{infoReq.data?.version ?? "—"}</span></Row>
                <Row label="Database">
                  <span className="max-w-64 truncate font-mono text-xs" title={infoReq.data?.databasePath}>
                    {infoReq.data?.databasePath ?? "—"}
                  </span>
                </Row>
                <Row label="Active profile since">
                  {app.activeProfile ? formatDateTime(app.activeProfile.createdAt) : "—"}
                </Row>
              </dl>
            )}
            <p className="mt-3 text-[11px] leading-relaxed text-muted-foreground">
              Reports/backups can hold sensitive findings. The DB file is not encrypted;
              credentials live in your OS keychain instead.
            </p>
          </CompactCard>

          <DataDiagnosticsCard />
        </div>

        <div className="space-y-3">
          <CompactCard
            title="Local profiles"
            description="Visibility boundary only — not protection from other users of this machine."
            actions={
              <Button size="sm" className="h-8 px-2.5 text-xs" onClick={() => setCreateOpen(true)}>
                <UserPlus className="h-3.5 w-3.5" /> New profile
              </Button>
            }
          >
            {app.profiles.length === 0 ? (
              <p className="text-sm text-muted-foreground">No profiles yet.</p>
            ) : (
              <ul className="divide-y">
                {app.profiles.map((profile) => {
                  const isActive = profile.id === app.activeProfile?.id;
                  const workspaceCount = app.workspaces.filter((w) => w.profileId === profile.id).length;
                  const projectCount = app.projects.filter((p) => p.profileId === profile.id).length;
                  return (
                    <li key={profile.id} className="flex flex-wrap items-center gap-2.5 py-2">
                      <ProfileAvatar name={profile.name} color={profile.avatarColor} photoUrl={profile.avatarUrl} size="sm" />
                      <div className="min-w-0 flex-1">
                        <p className="flex flex-wrap items-center gap-1.5 text-sm font-medium">
                          {profile.name}
                          {profile.isDefault ? <Badge variant="outline" className="text-[10px]">Default</Badge> : null}
                          {isActive ? <Badge variant="success" className="text-[10px]">Active</Badge> : null}
                        </p>
                        <p className="text-xs text-muted-foreground">
                          {isActive
                            ? `${workspaceCount} workspace(s) · ${projectCount} project(s)`
                            : "Switch to see counts."}
                          {" · "}{relativeTime(profile.createdAt)}
                        </p>
                      </div>
                      <div className="flex flex-wrap items-center gap-1">
                        {!isActive ? (
                          <Button variant="outline" size="sm" className="h-7 px-2 text-xs" onClick={() => void handleSwitch(profile.id)}>
                            Switch
                          </Button>
                        ) : null}
                        {!profile.isDefault ? (
                          <Button variant="ghost" size="sm" className="h-7 px-2 text-xs" onClick={() => void handleSetDefault(profile.id)}>
                            <CreditCard className="h-3.5 w-3.5" /> Default
                          </Button>
                        ) : null}
                        {app.profiles.length > 1 ? (
                          <Button variant="ghost" size="sm" className="h-7 px-2 text-xs text-destructive hover:text-destructive" onClick={() => setPendingDelete(profile.id)}>
                            <Trash2 className="h-3.5 w-3.5" /> Delete
                          </Button>
                        ) : null}
                      </div>
                    </li>
                  );
                })}
              </ul>
            )}
          </CompactCard>

          <SecurityCard />
        </div>
      </div>

      <CreateProfileDialog
        open={createOpen}
        onOpenChange={setCreateOpen}
        onCreated={(profile) => toast.success(`Profile "${profile.name}" created`)}
      />
      <ConfirmDialog
        open={pendingDelete !== null}
        onOpenChange={(open) => { if (!open) setPendingDelete(null); }}
        title={`Delete profile "${pendingProfile?.name ?? ""}"?`}
        description="Permanently deletes its workspaces, projects, and scope rules. Cannot be undone."
        confirmLabel="Delete profile"
        busy={busy}
        onConfirm={handleDelete}
      />
    </div>
  );
}

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-baseline justify-between gap-4">
      <dt className="text-muted-foreground">{label}</dt>
      <dd>{children}</dd>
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
      setBackupInfo(`${result.path} (${Math.round(result.bytes / 1024)} KiB, ${result.tables} tables)`);
      toast.success("Backup created");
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
      toast.success("Restore staged", "Restart Theodolite to apply it.");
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
      toast.success("Diagnostics downloaded");
    } catch (e) {
      toast.error("Diagnostics failed", toApiError(e).message);
    } finally {
      setBusy(null);
    }
  };

  return (
    <CompactCard title="Data & diagnostics" description="Backups via VACUUM INTO; restores apply next launch after validation.">
      <div className="flex flex-wrap gap-1.5">
        <Button size="sm" className="h-8 px-2.5 text-xs" onClick={() => void handleBackup()} disabled={busy !== null}>
          {busy === "backup" ? <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden /> : <Download className="h-3.5 w-3.5" aria-hidden />}
          Backup
        </Button>
        <Button size="sm" variant="outline" className="h-8 px-2.5 text-xs" onClick={() => void handleDiagnostics()} disabled={busy !== null}>
          {busy === "diag" ? <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden /> : <Stethoscope className="h-3.5 w-3.5" aria-hidden />}
          Diagnostics
        </Button>
      </div>
      {backupInfo ? (
        <p className="mt-2 break-all font-mono text-[11px] text-muted-foreground">{backupInfo}</p>
      ) : null}

      <Separator className="my-3" />

      <div className="space-y-1.5">
        <Label htmlFor="restore-path" className="text-xs">Restore from backup file</Label>
        <div className="flex flex-wrap gap-1.5">
          <Input
            id="restore-path"
            value={restorePath}
            onChange={(e) => setRestorePath(e.target.value)}
            placeholder="/path/to/backup.db"
            className="h-8 min-w-44 flex-1 font-mono text-xs"
            spellCheck={false}
          />
          <Button type="button" variant="outline" size="sm" className="h-8 px-2.5 text-xs" onClick={() => void handleValidate()} disabled={busy !== null || !restorePath.trim()}>
            {busy === "validate" ? <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden /> : <RefreshCw className="h-3.5 w-3.5" aria-hidden />}
            Validate
          </Button>
          <Button type="button" variant="secondary" size="sm" className="h-8 px-2.5 text-xs" onClick={() => setConfirmRestore(true)} disabled={busy !== null || !restorePath.trim()}>
            <Upload className="h-3.5 w-3.5" aria-hidden /> Stage…
          </Button>
        </div>
        <p className="text-[11px] text-muted-foreground">Validation is read-only; staging safety-backs the live DB first.</p>
      </div>
      {staged ? (
        <p className="mt-2 rounded-md border px-2.5 py-2 text-xs" role="status">
          Restore staged — <strong>restart Theodolite</strong> to apply. Safety backup:{" "}
          <span className="break-all font-mono">{String(staged.preRestoreBackup ?? "")}</span>
        </p>
      ) : null}
      <ConfirmDialog
        open={confirmRestore}
        onOpenChange={setConfirmRestore}
        title="Stage database restore?"
        description="Validates the backup, safety-backs your current database, and applies the restore at next launch."
        confirmLabel="Stage restore"
        destructive={false}
        busy={busy === "restore"}
        onConfirm={handleStageRestore}
      />
    </CompactCard>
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
      toast.success(hasPassword ? "Password changed" : "Password protection enabled");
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
    <CompactCard
      title="Security"
      description="Argon2id password locks this profile; no recovery if forgotten. Does not encrypt the DB file."
    >
      <div className="flex flex-wrap items-center gap-2.5">
        <ProfileAvatar name={profile.name} color={profile.avatarColor} photoUrl={profile.avatarUrl} size="lg" />
        <div className="min-w-0 flex-1">
          <p className="text-sm font-medium">{profile.name}</p>
          <p className="text-xs text-muted-foreground">
            {profile.avatarUrl ? "Photo set" : "Initials avatar"} · {hasPassword ? "Password protected" : "No password"}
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
        <Button type="button" variant="outline" size="sm" className="h-8 px-2.5 text-xs" onClick={() => fileRef.current?.click()}>
          <Camera className="h-3.5 w-3.5" aria-hidden /> {profile.avatarUrl ? "Change photo" : "Add photo"}
        </Button>
        {profile.avatarUrl ? (
          <Button type="button" variant="ghost" size="sm" className="h-8 px-2 text-xs text-destructive hover:text-destructive" onClick={() => void handleRemovePhoto()}>
            <Trash2 className="h-3.5 w-3.5" aria-hidden /> Remove
          </Button>
        ) : null}
      </div>

      <Separator className="my-3" />

      <div className="space-y-2.5">
        {hasPassword ? (
          <div className="space-y-1.5">
            <Label htmlFor="sec-current" className="text-xs">Current password</Label>
            <Input
              id="sec-current"
              type="password"
              className="h-8 text-sm"
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              autoComplete="current-password"
            />
          </div>
        ) : null}
        <div className="grid gap-2.5 sm:grid-cols-2">
          <div className="space-y-1.5">
            <Label htmlFor="sec-new" className="text-xs">{hasPassword ? "New password" : "Master password"}</Label>
            <Input
              id="sec-new"
              type="password"
              className="h-8 text-sm"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              autoComplete="new-password"
              placeholder="At least 8 characters"
            />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="sec-confirm" className="text-xs">Confirm</Label>
            <Input
              id="sec-confirm"
              type="password"
              className="h-8 text-sm"
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              autoComplete="new-password"
            />
          </div>
        </div>
      </div>

      {error ? (
        <p className="mt-2.5 flex items-center gap-1.5 text-xs text-destructive" role="alert">
          <Lock className="h-3.5 w-3.5" aria-hidden /> {error}
        </p>
      ) : null}

      <div className="mt-3 flex flex-wrap gap-1.5">
        <Button
          size="sm"
          className="h-8 px-2.5 text-xs"
          onClick={() => void handleSet()}
          disabled={busy || !newPassword || newPassword !== confirmPassword || (hasPassword && !currentPassword)}
        >
          {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden /> : <Lock className="h-3.5 w-3.5" aria-hidden />}
          {hasPassword ? "Change password" : "Enable protection"}
        </Button>
        <Button size="sm" variant="outline" className="h-8 px-2.5 text-xs" onClick={() => void app.lockNow()} disabled={busy || !hasPassword}>
          <Lock className="h-3.5 w-3.5" aria-hidden /> Lock now
        </Button>
      </div>

      {hasPassword ? (
        <div className="mt-3 space-y-1.5 rounded-md border px-2.5 py-2.5">
          <Label htmlFor="sec-remove" className="text-xs">Remove protection — confirm current password</Label>
          <div className="flex flex-wrap gap-1.5">
            <Input
              id="sec-remove"
              type="password"
              value={removePassword}
              onChange={(e) => setRemovePassword(e.target.value)}
              autoComplete="current-password"
              className="h-8 min-w-44 flex-1 text-sm"
            />
            <Button
              type="button"
              variant="destructive"
              size="sm"
              className="h-8 px-2.5 text-xs"
              disabled={busy || !removePassword}
              onClick={() => void handleRemove()}
            >
              Remove password
            </Button>
          </div>
        </div>
      ) : null}

      <p className="mt-3 flex items-center gap-1.5 text-[11px] text-muted-foreground">
        <KeyRound className="h-3 w-3" aria-hidden /> Argon2id-hashed; credential secrets stay in your OS keychain.
      </p>
    </CompactCard>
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
