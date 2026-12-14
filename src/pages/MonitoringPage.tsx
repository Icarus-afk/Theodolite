import { useMemo, useState, type FormEvent } from "react";
import { BellRing, Check, Loader2, Pause, Play, Plus, Trash2 } from "lucide-react";

import { useApp } from "@/context/AppContext";
import { useToast } from "@/context/ToastContext";
import { useAsync, useScanLiveRefresh } from "@/lib/hooks";
import * as api from "@/lib/api/client";
import { toApiError } from "@/lib/api/types";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { PageHeader } from "@/components/patterns/PageHeader";
import { ProjectPicker } from "@/components/patterns/ProjectPicker";
import { ConfirmDialog } from "@/components/patterns/ConfirmDialog";
import { EmptyState, ErrorState, InlineError, LoadingState } from "@/components/patterns/states";
import { formatDateTime, relativeTime } from "@/lib/utils";

const SCHEDULE_LABELS: Record<string, string> = {
  manual: "Manual only",
  daily: "Daily",
  weekly: "Weekly",
  custom: "Custom (cron)",
};

export function MonitoringPage() {
  const app = useApp();
  const toast = useToast();
  const profileId = app.activeProfile?.id;
  const activeProjects = useMemo(
    () => app.projects.filter((p) => p.status === "active"),
    [app.projects],
  );
  const [projectId, setProjectId] = useState("");
  const [createOpen, setCreateOpen] = useState(false);
  const [pendingDelete, setPendingDelete] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const effectiveProjectId = projectId || activeProjects[0]?.id || "";

  const rulesReq = useAsync(
    async () => {
      if (!profileId || !effectiveProjectId) return null;
      return api.listMonitoringRules(profileId, effectiveProjectId);
    },
    [profileId, effectiveProjectId],
  );
  const eventsReq = useAsync(
    async () => {
      if (!profileId || !effectiveProjectId) return null;
      return api.listMonitoringEvents(profileId, effectiveProjectId, 100);
    },
    [profileId, effectiveProjectId],
  );
  const notifReq = useAsync(
    async () => {
      if (!profileId) return null;
      return api.listNotifications(profileId, false, 30);
    },
    [profileId],
  );

  useScanLiveRefresh(async () => {
    await Promise.all([
      rulesReq.refetch(),
      eventsReq.refetch(),
      notifReq.refetch(),
    ]);
    await app.refreshNotificationCount();
  }, false);

  const rules = rulesReq.data ?? [];
  const events = eventsReq.data ?? [];
  const notifications = notifReq.data ?? [];

  const refreshAll = async () => {
    await Promise.all([rulesReq.refetch(), eventsReq.refetch(), notifReq.refetch()]);
  };

  const toggleRule = async (ruleId: string, enabled: boolean) => {
    if (!profileId) return;
    setBusy(true);
    try {
      await api.setMonitoringRuleEnabled(profileId, ruleId, enabled);
      toast.success(enabled ? "Monitoring resumed" : "Monitoring paused");
      await rulesReq.refetch();
    } catch (e) {
      toast.error("Could not update rule", toApiError(e).message);
    } finally {
      setBusy(false);
    }
  };

  const deleteRule = async () => {
    if (!profileId || !pendingDelete) return;
    setBusy(true);
    try {
      await api.deleteMonitoringRule(profileId, pendingDelete);
      toast.success("Monitoring rule deleted");
      setPendingDelete(null);
      await rulesReq.refetch();
    } catch (e) {
      toast.error("Could not delete rule", toApiError(e).message);
    } finally {
      setBusy(false);
    }
  };

  const ackEvent = async (eventId: string) => {
    if (!profileId) return;
    try {
      await api.acknowledgeMonitoringEvent(profileId, eventId);
      await eventsReq.refetch();
      await Promise.all([notifReq.refetch(), app.refreshNotificationCount()]);
    } catch (e) {
      toast.error("Could not acknowledge", toApiError(e).message);
    }
  };

  const ackNotification = async (id: string) => {
    if (!profileId) return;
    try {
      await api.acknowledgeNotification(profileId, id);
      await notifReq.refetch();
      await app.refreshNotificationCount();
    } catch (e) {
      toast.error("Could not acknowledge", toApiError(e).message);
    }
  };

  return (
    <div className="page-shell">
      <PageHeader
        title="Monitoring"
        description="Scheduled re-assessment with change detection. Every scheduled run re-snapshots the project's current scope — if scope shrinks, monitoring fails closed too."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <ProjectPicker projects={activeProjects} value={effectiveProjectId} onChange={setProjectId} />
            <Button size="sm" onClick={() => setCreateOpen(true)} disabled={!effectiveProjectId}>
              <Plus className="h-4 w-4" /> New rule
            </Button>
          </div>
        }
      />

      <SchedulerCard profileId={profileId} />

      {!profileId ? (
        <EmptyState title="No profile selected" description="Create a profile first." />
      ) : activeProjects.length === 0 ? (
        <EmptyState
          icon={<BellRing className="h-8 w-8" aria-hidden />}
          title="No active projects"
          description="Monitoring watches a project's assets over time. Create a project, define scope, run discovery once, then add a rule."
        />
      ) : rulesReq.error ? (
        <ErrorState error={rulesReq.error} onRetry={() => void refreshAll()} />
      ) : (
        <div className="grid gap-5 lg:grid-cols-[1fr_360px]">
          <div className="space-y-5">
            <section aria-label="Monitoring rules">
              <h2 className="mb-2 text-base font-semibold">Rules</h2>
              {rulesReq.loading && !rulesReq.data ? (
                <LoadingState label="Loading rules…" />
              ) : rules.length === 0 ? (
                <EmptyState
                  title="No monitoring rules"
                  description="Add a daily or weekly rule to detect new/removed assets and drift between runs."
                  action={
                    <Button onClick={() => setCreateOpen(true)}>
                      <Plus className="h-4 w-4" /> Create rule
                    </Button>
                  }
                />
              ) : (
                <div className="space-y-2.5">
                  {rules.map((rule) => (
                    <div key={rule.id} className="flex flex-wrap items-center gap-3 rounded-lg border bg-card px-4 py-3">
                      <div className="min-w-0 flex-1">
                        <p className="flex flex-wrap items-center gap-2 font-medium">
                          {rule.name}
                          <Badge variant="secondary">{SCHEDULE_LABELS[rule.schedule] ?? rule.schedule}</Badge>
                          {rule.cronExpression ? (
                            <span className="font-mono text-xs text-muted-foreground">{rule.cronExpression}</span>
                          ) : null}
                        </p>
                        <p className="mt-0.5 text-xs text-muted-foreground">
                          {rule.enabled ? (
                            rule.nextRunAt
                              ? <>Next run {formatDateTime(rule.nextRunAt)} (while app is open)</>
                              : "Manual schedule — run from Discovery"
                          ) : (
                            "Paused"
                          )}
                          {rule.lastRunAt ? <> · Last run {relativeTime(rule.lastRunAt)}</> : null}
                        </p>
                      </div>
                      <div className="flex items-center gap-2">
                        <Switch
                          checked={rule.enabled}
                          onCheckedChange={(v) => void toggleRule(rule.id, v)}
                          aria-label={rule.enabled ? `Pause ${rule.name}` : `Resume ${rule.name}`}
                          disabled={busy}
                        />
                        {rule.enabled ? (
                          <Pause className="h-4 w-4 text-muted-foreground" aria-hidden />
                        ) : (
                          <Play className="h-4 w-4 text-muted-foreground" aria-hidden />
                        )}
                        <Button
                          variant="ghost"
                          size="sm"
                          className="text-destructive hover:text-destructive"
                          onClick={() => setPendingDelete(rule.id)}
                          aria-label={`Delete ${rule.name}`}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </Button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </section>

            <section aria-label="Change history">
              <h2 className="mb-2 text-base font-semibold">Change history</h2>
              {eventsReq.loading && !eventsReq.data ? (
                <LoadingState label="Loading events…" />
              ) : eventsReq.error ? (
                <InlineError error={eventsReq.error} onRetry={() => void eventsReq.refetch()} />
              ) : events.length === 0 ? (
                <p className="rounded-md border border-dashed px-4 py-6 text-center text-sm text-muted-foreground">
                  No changes detected yet. After a monitoring scan runs, added/removed
                  assets and drift appear here.
                </p>
              ) : (
                <ol className="space-y-2">
                  {events.map((ev) => (
                    <li key={ev.id} className="flex flex-wrap items-start gap-2 rounded-md border bg-card px-3 py-2.5 text-sm">
                      <Badge variant={ev.acknowledged ? "secondary" : "warning"}>
                        {ev.eventType.replace(/_/g, " ")}
                      </Badge>
                      <span className="min-w-0 flex-1 break-all font-mono text-xs">
                        {String(ev.details.value ?? "")}
                        {ev.details.asset_type ? <span className="text-muted-foreground"> ({String(ev.details.asset_type)})</span> : null}
                      </span>
                      <span className="text-xs text-muted-foreground">{relativeTime(ev.createdAt)}</span>
                      {!ev.acknowledged ? (
                        <Button variant="ghost" size="sm" onClick={() => void ackEvent(ev.id)}>
                          <Check className="h-3.5 w-3.5" /> Acknowledge
                        </Button>
                      ) : null}
                    </li>
                  ))}
                </ol>
              )}
            </section>
          </div>

          <aside aria-label="Notifications">
            <h2 className="mb-2 flex items-center gap-2 text-base font-semibold">
              <BellRing className="h-4 w-4" aria-hidden /> Notifications
            </h2>
            {notifReq.loading && !notifReq.data ? (
              <LoadingState label="Loading…" />
            ) : notifReq.error ? (
              <InlineError error={notifReq.error} onRetry={() => void notifReq.refetch()} />
            ) : notifications.length === 0 ? (
              <p className="rounded-md border border-dashed px-4 py-6 text-center text-sm text-muted-foreground">
                No notifications. Monitoring events and scan outcomes appear here.
              </p>
            ) : (
              <ul className="space-y-2">
                {notifications.map((n) => (
                  <li key={n.id} className="rounded-md border bg-card px-3 py-2.5 text-sm">
                    <p className="font-medium leading-tight">{n.title}</p>
                    {n.body ? <p className="mt-0.5 text-xs text-muted-foreground">{n.body}</p> : null}
                    <div className="mt-1.5 flex items-center justify-between">
                      <span className="text-[11px] text-muted-foreground">{relativeTime(n.createdAt)}</span>
                      {!n.acknowledged ? (
                        <Button variant="ghost" size="sm" onClick={() => void ackNotification(n.id)}>
                          <Check className="h-3.5 w-3.5" /> Dismiss
                        </Button>
                      ) : (
                        <Badge variant="secondary">Dismissed</Badge>
                      )}
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </aside>
        </div>
      )}

      {profileId && effectiveProjectId ? (
        <CreateMonitoringRuleDialog
          open={createOpen}
          onOpenChange={setCreateOpen}
          profileId={profileId}
          projectId={effectiveProjectId}
          onCreated={async () => {
            await rulesReq.refetch();
          }}
        />
      ) : null}

      <ConfirmDialog
        open={pendingDelete !== null}
        onOpenChange={(o) => {
          if (!o) setPendingDelete(null);
        }}
        title="Delete monitoring rule?"
        description="The rule stops firing immediately. Past events remain in history."
        confirmLabel="Delete rule"
        busy={busy}
        onConfirm={deleteRule}
      />
    </div>
  );
}

function CreateMonitoringRuleDialog({
  open,
  onOpenChange,
  profileId,
  projectId,
  onCreated,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  profileId: string;
  projectId: string;
  onCreated: () => Promise<void>;
}) {
  const toast = useToast();
  const [name, setName] = useState("");
  const [schedule, setSchedule] = useState("daily");
  const [cron, setCron] = useState("0 9 * * 1-5");
  const [profileKey, setProfileKey] = useState("standard_domain");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.createMonitoringRule({
        profileId,
        projectId,
        name,
        schedule,
        cronExpression: schedule === "custom" ? cron : null,
        scanProfileKey: profileKey,
      });
      toast.success("Monitoring rule created");
      setName("");
      onOpenChange(false);
      await onCreated();
    } catch (err) {
      setError(toApiError(err).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <form onSubmit={(e) => void handleSubmit(e)}>
          <DialogHeader>
            <DialogTitle>New monitoring rule</DialogTitle>
            <DialogDescription>
              Runs only while Theodolite is open. Each run re-checks the project's
              current scope and fails closed if no allow rules remain.
            </DialogDescription>
          </DialogHeader>
          <div className="mt-4 space-y-4">
            <div className="space-y-2">
              <Label htmlFor="mon-name">Name</Label>
              <Input
                id="mon-name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="e.g. Daily production check"
                autoFocus
                maxLength={120}
              />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-2">
                <Label htmlFor="mon-schedule">Schedule</Label>
                <Select value={schedule} onValueChange={setSchedule}>
                  <SelectTrigger id="mon-schedule" aria-label="Schedule">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="manual">Manual only</SelectItem>
                    <SelectItem value="daily">Daily</SelectItem>
                    <SelectItem value="weekly">Weekly</SelectItem>
                    <SelectItem value="custom">Custom (cron)</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-2">
                <Label htmlFor="mon-profile">Scan profile</Label>
                <Select value={profileKey} onValueChange={setProfileKey}>
                  <SelectTrigger id="mon-profile" aria-label="Scan profile">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="passive_discovery">Passive Discovery</SelectItem>
                    <SelectItem value="quick_web">Quick Web Assessment</SelectItem>
                    <SelectItem value="standard_domain">Standard Domain Assessment</SelectItem>
                    <SelectItem value="full_authorized">Full Authorized Assessment</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
            {schedule === "custom" ? (
              <div className="space-y-2">
                <Label htmlFor="mon-cron">Cron expression</Label>
                <Input
                  id="mon-cron"
                  value={cron}
                  onChange={(e) => setCron(e.target.value)}
                  placeholder="0 9 * * 1-5"
                  className="font-mono"
                  spellCheck={false}
                />
                <p className="text-xs text-muted-foreground">
                  Five fields: minute hour day-of-month month day-of-week. E.g. <code className="font-mono">0 9 * * 1-5</code> weekdays at 09:00.
                </p>
              </div>
            ) : null}
            {error ? (
              <p className="text-sm text-destructive" role="alert">{error}</p>
            ) : null}
          </div>
          <DialogFooter className="mt-6">
            <Button type="button" variant="outline" onClick={() => onOpenChange(false)} disabled={busy}>
              Cancel
            </Button>
            <Button type="submit" disabled={busy || !name.trim()}>
              {busy ? "Creating…" : "Create rule"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}


function SchedulerCard({ profileId }: { profileId?: string }) {
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const statusReq = useAsync(() => api.getSchedulerStatus(), []);

  const status = statusReq.data;

  const handleInstall = async () => {
    if (!profileId) return;
    setBusy(true);
    try {
      const out = await api.installScheduler(profileId);
      toast.success("Background scheduling installed", `${out.mechanism}: fires every minute, including while Theodolite is closed.`);
      await statusReq.refetch();
    } catch (e) {
      toast.error("Install failed", toApiError(e).message);
    } finally {
      setBusy(false);
    }
  };

  const handleRemove = async () => {
    if (!profileId) return;
    setBusy(true);
    try {
      await api.removeScheduler(profileId);
      toast.success("Background scheduling removed", "The in-app ticker still fires due rules while Theodolite is open.");
      await statusReq.refetch();
    } catch (e) {
      toast.error("Remove failed", toApiError(e).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="mb-5 rounded-md border bg-card px-4 py-3.5" role="note">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="text-sm font-semibold">Background scheduling</p>
          <p className="mt-0.5 max-w-2xl text-xs leading-relaxed text-muted-foreground">
            {statusReq.loading ? (
              "Checking OS timer status…"
            ) : status?.installed ? (
              <>
                <strong className="text-foreground">{status.mechanism} timer active</strong> — due scans run
                headlessly every minute, even with Theodolite closed (Persistent catch-up after sleep/reboot).
                {" "}{status.detail}
              </>
            ) : (
              <>
                Without the OS timer, due rules only fire while Theodolite is open (60s in-app ticker).
                Install it so scheduled scans are robust: they run unattended, re-check current scope, and
                record any missed runs in history instead of silently skipping.
              </>
            )}
          </p>
          {status?.heartbeatAt ? (
            <p className="mt-1 text-[11px] text-muted-foreground">
              Last scheduler heartbeat: {formatDateTime(status.heartbeatAt)} via {status.heartbeatSource ?? "unknown"}
            </p>
          ) : null}
          {status?.binaryPath ? (
            <p className="mt-0.5 max-w-full truncate font-mono text-[11px] text-muted-foreground" title={status.binaryPath}>
              {status.binaryPath} schedule-once
            </p>
          ) : null}
        </div>
        <div className="flex shrink-0 gap-2">
          {status?.installed ? (
            <Button size="sm" variant="outline" onClick={() => void handleRemove()} disabled={busy || !profileId}>
              {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden /> : <Trash2 className="h-3.5 w-3.5" aria-hidden />}
              Remove timer
            </Button>
          ) : (
            <Button size="sm" onClick={() => void handleInstall()} disabled={busy || !profileId || statusReq.loading}>
              {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden /> : <Play className="h-3.5 w-3.5" aria-hidden />}
              Install background scheduling
            </Button>
          )}
          <Button size="sm" variant="ghost" onClick={() => void statusReq.refetch()} disabled={busy}>
            Refresh
          </Button>
        </div>
      </div>
      {statusReq.error ? (
        <p className="mt-2 text-xs text-destructive" role="alert">{toApiError(statusReq.error).message}</p>
      ) : null}
    </div>
  );
}
