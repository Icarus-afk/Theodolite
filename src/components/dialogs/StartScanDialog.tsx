import { useEffect, useRef, useState } from "react";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { AlertTriangle, Loader2, Play, ShieldCheck, Square } from "lucide-react";

import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Checkbox } from "@/components/ui/checkbox";
import { useToast } from "@/context/ToastContext";
import { ScanLogTail } from "@/components/patterns/ScanLogTail";
import * as api from "@/lib/api/client";
import type {
  CredentialEntry,
  EffectiveScope,
  ScanProfile,
  ScanProgressEvent,
} from "@/lib/api/types";
import { toApiError } from "@/lib/api/types";

const ALL_STAGES_UI = [
  { id: "subdomain_passive", label: "Passive subdomains", hint: "subfinder/amass enumeration" },
  { id: "dns_resolve", label: "DNS resolution", hint: "Records + IP mapping" },
  { id: "http_probe", label: "HTTP probing", hint: "Reachability + fingerprinting" },
  { id: "web_checks", label: "Web checks", hint: "Headers, cookies, CORS, CSP" },
  { id: "tls_inspect", label: "TLS inspection", hint: "Certificates + TLS findings" },
  { id: "port_scan", label: "Port scan", hint: "naabu discovery + nmap versions" },
  { id: "crawl", label: "Crawl", hint: "Bounded GET endpoint discovery" },
  { id: "template_checks", label: "Template checks", hint: "Nuclei safe templates" },
  { id: "content_discovery", label: "Content discovery (Deep)", hint: "Bounded sensitive-path probes (gobuster)" },
  { id: "waf_check", label: "WAF check", hint: "wafw00f firewall identification" },
  { id: "dast_passive", label: "Passive DAST (Deep)", hint: "ZAP daemon passive alerts" },
] as const;

function numOr(v: unknown, fallback: number): number {
  return typeof v === "number" && Number.isFinite(v) ? v : fallback;
}

interface RunningScan {
  scanId: string;
  correlationId: string;
  events: ScanProgressEvent[];
  done: boolean;
}

export function StartScanDialog({
  open,
  onOpenChange,
  profileId,
  projectId,
  projectName,
  initialStages,
  onStarted,
  title = "Start assessment",
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  profileId: string;
  projectId: string;
  projectName?: string;
  initialStages?: string[];
  onStarted?: (scanId: string) => void;
  title?: string;
}) {
  const toast = useToast();
  const [profiles, setProfiles] = useState<ScanProfile[]>([]);
  const [profileKey, setProfileKey] = useState<string>("standard_domain");
  const [scope, setScope] = useState<EffectiveScope | null>(null);
  const [credentials, setCredentials] = useState<CredentialEntry[]>([]);
  const [credentialId, setCredentialId] = useState<string>("__none__");
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [running, setRunning] = useState<RunningScan | null>(null);
  const unlistenRef = useRef<UnlistenFn | null>(null);

  useEffect(() => {
    if (!open) return;
    let cancelled = false;
    (async () => {
      try {
        const [profs, eff, creds] = await Promise.all([
          api.listScanProfiles(profileId, projectId),
          api.getEffectiveScope(profileId, projectId),
          api.listCredentials(profileId, projectId).catch(() => [] as CredentialEntry[]),
        ]);
        if (cancelled) return;
        setProfiles(profs);
        setScope(eff);
        setCredentials(creds);
        setError(null);
      } catch (e) {
        if (!cancelled) setError(toApiError(e).message);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [open, profileId, projectId]);

  useEffect(() => {
    return () => {
      unlistenRef.current?.();
      unlistenRef.current = null;
    };
  }, []);

  const bufferRef = useRef<ScanProgressEvent[]>([]);

  // Reset transient run state when the dialog closes so reopening never
  // shows a stale "Scan running" panel for a finished scan.
  useEffect(() => {
    if (!open) {
      setRunning(null);
      setCancelling(false);
      bufferRef.current = [];
    }
  }, [open]);

  const [customStages, setCustomStages] = useState<string[] | null>(null);
  // Per-scan tuning overrides (empty = profile defaults).
  const [conc, setConc] = useState("");
  const [timeoutSecs, setTimeoutSecs] = useState("");
  const [rateLimit, setRateLimit] = useState("");
  const [crawlPages, setCrawlPages] = useState("");
  const [portTop, setPortTop] = useState("");
  const [saveName, setSaveName] = useState("");
  const [savingProfile, setSavingProfile] = useState(false);

  const selectedProfile = profiles.find((p) => p.name === profileKey || p.id === profileKey);
  // Preview must equal what will execute: explicit initialStages win over
  // the profile list (Web Security / retests pass focused stages).
  const stagesPreview: string[] =
    initialStages ??
    (selectedProfile?.config?.stages as string[] | undefined) ??
    [];
  const profileCfg = (selectedProfile?.config ?? {}) as Record<string, unknown>;

  const effectiveConfig = (): Record<string, unknown> | null => {
    const out: Record<string, unknown> = {};
    const put = (key: string, raw: string) => {
      const n = Number(raw);
      if (raw.trim() !== "" && Number.isFinite(n) && n > 0) out[key] = Math.floor(n);
    };
    put("concurrency", conc);
    put("timeout_secs", timeoutSecs);
    put("rate_limit_per_sec", rateLimit);
    put("crawl_max_pages", crawlPages);
    put("port_top", portTop);
    return Object.keys(out).length > 0 ? out : null;
  };

  const toggleStage = (stageId: string, on: boolean) => {
    setCustomStages((prev) => {
      const base = prev ?? [...stagesPreview];
      const next = on ? [...new Set([...base, stageId])] : base.filter((x) => x !== stageId);
      // Keep canonical stage order regardless of click order.
      return ALL_STAGES_UI.map((x) => x.id).filter((id) => next.includes(id));
    });
  };

  const handleSaveProfile = async () => {
    if (!customStages || customStages.length === 0 || !saveName.trim()) return;
    setSavingProfile(true);
    try {
      const created = await api.createScanProfile(profileId, projectId, saveName.trim(), {
        label: saveName.trim(),
        stages: customStages,
        concurrency: numOr(profileCfg.concurrency, 10),
        rate_limit_per_sec: numOr(profileCfg.rate_limit_per_sec, 8),
        timeout_secs: numOr(profileCfg.timeout_secs, 20),
        request_budget: numOr(profileCfg.request_budget, 5000),
        ...(typeof profileCfg.port_top === "number" ? { port_top: profileCfg.port_top } : {}),
        ...(typeof profileCfg.crawl_max_pages === "number" ? { crawl_max_pages: profileCfg.crawl_max_pages } : {}),
        ...(effectiveConfig() ?? {}),
      });
      toast.success(`Custom profile "${saveName.trim()}" saved`);
      setSaveName("");
      setProfiles((prev) => [...prev, created]);
      setProfileKey(created.name);
      setCustomStages(null);
    } catch (e) {
      toast.error("Could not save profile", toApiError(e).message);
    } finally {
      setSavingProfile(false);
    }
  };

  const handleStart = async () => {
    setBusy(true);
    setError(null);
    bufferRef.current = [];
    try {
      // Subscribe to progress before launching so no early event is missed.
      // Events arriving before the scanId is known are buffered, not dropped.
      if (unlistenRef.current) {
        unlistenRef.current();
        unlistenRef.current = null;
      }
      const unlisten = await listen<ScanProgressEvent>("scan-progress", (event) => {
        const payload = event.payload;
        setRunning((prev) => {
          if (!prev) {
            bufferRef.current = [...bufferRef.current.slice(-199), payload];
            return prev;
          }
          if (prev.scanId !== payload.scanId) return prev;
          const done =
            payload.stageKey === "scan" &&
            ["completed", "completed_with_errors", "failed", "cancelled"].includes(payload.status);
          if (done) setCancelling(false);
          return {
            ...prev,
            events: [...prev.events, payload],
            done: done ? true : prev.done,
          };
        });
      });
      unlistenRef.current = unlisten;

      const result = await api.startScan({
        profileId,
        projectId,
        scanProfile: profileKey,
        stages: customStages ?? initialStages ?? null,
        confirmed,
        credentialId: credentialId === "__none__" ? null : credentialId,
        config: effectiveConfig(),
      });
      const scanId = String(result.scanId ?? result.scan_id ?? "");
      const correlationId = String(result.correlationId ?? result.correlation_id ?? "");
      if (!scanId) {
        throw new Error("Scan started but the server did not return a scan id; refresh the scan list.");
      }
      const buffered = bufferRef.current.filter((e) => e.scanId === scanId);
      bufferRef.current = [];
      setRunning({ scanId, correlationId, events: buffered, done: false });
      onStarted?.(scanId);
      toast.success("Scan started", "Progress streams live below; you can close this dialog and keep working.");
    } catch (e) {
      setError(toApiError(e).message);
      unlistenRef.current?.();
      unlistenRef.current = null;
      bufferRef.current = [];
    } finally {
      setBusy(false);
    }
  };

  const [cancelling, setCancelling] = useState(false);
  const handleCancel = async () => {
    if (!running || !running.scanId || cancelling) return;
    setCancelling(true);
    try {
      await api.cancelScan(profileId, running.scanId);
      toast.success("Cancellation requested", "Queued work stops and child processes are terminated.");
      // Reset when the terminal scan event arrives (see handleStart);
      // safety timeout in case the event is missed.
      window.setTimeout(() => setCancelling(false), 15000);
    } catch (e) {
      setCancelling(false);
      toast.error("Could not cancel scan", toApiError(e).message);
    }
  };

  const hasAllow = (scope?.allowCount ?? 0) > 0;

  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        onOpenChange(o);
        if (!o) {
          // Keep running scan going; just detach listener in this dialog.
          unlistenRef.current?.();
          unlistenRef.current = null;
        }
      }}
    >
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>
            Review exactly what will be tested
            {projectName ? <> for <strong>{projectName}</strong></> : null}. The scan
            pins this scope revision — later rule edits never widen a running scan.
          </DialogDescription>
        </DialogHeader>

        {error ? (
          <p className="rounded-md border border-destructive/40 bg-destructive/5 px-3 py-2 text-sm text-destructive" role="alert">
            {error}
          </p>
        ) : null}

        <div className="space-y-4">
          <section aria-label="Effective scope" className="rounded-md border p-3">
            <h3 className="mb-2 flex items-center gap-2 text-sm font-semibold">
              <ShieldCheck className="h-4 w-4 text-primary" aria-hidden /> Effective scope
            </h3>
            {!scope ? (
              <p className="flex items-center gap-2 text-sm text-muted-foreground">
                <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> Loading scope…
              </p>
            ) : scope.entries.length === 0 ? (
              <p className="text-sm text-destructive">
                This project has no scope rules. Active scanning is disabled (fail closed) until you add an allow rule.
              </p>
            ) : (
              <>
                <ul className="space-y-1.5 text-sm">
                  {scope.entries.map((e) => (
                    <li key={e.ruleId} className="flex flex-wrap items-center gap-2">
                      <Badge variant={e.effect === "allow" ? "success" : "destructive"}>{e.effect}</Badge>
                      <span className="font-mono text-xs">{e.value}</span>
                      <span className="text-xs text-muted-foreground">{e.description}</span>
                    </li>
                  ))}
                </ul>
                <p className="mt-2 text-xs text-muted-foreground">
                  {scope.allowCount} allow · {scope.denyCount} deny — deny always wins, including on redirects.
                </p>
              </>
            )}
          </section>

          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-2">
              <Label htmlFor="scan-profile">Scan profile</Label>
              <Select value={profileKey} onValueChange={(v) => { setProfileKey(v); setCustomStages(null); }}>
                <SelectTrigger id="scan-profile" aria-label="Scan profile">
                  <SelectValue placeholder="Select profile" />
                </SelectTrigger>
                <SelectContent>
                  {profiles.map((p) => (
                    <SelectItem key={p.id} value={p.name}>
                      {String(p.config.label ?? p.name)}
                      {p.isBuiltin ? " (built-in)" : ""}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              {/* Custom assessment: toggle stages to override the profile */}
              <div className="space-y-1.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-xs font-medium text-muted-foreground">
                    Stages {customStages !== null ? <Badge variant="warning" className="ml-1">custom</Badge> : "(profile defaults)"}
                  </span>
                  {customStages !== null ? (
                    <button
                      type="button"
                      className="text-xs text-primary hover:underline"
                      onClick={() => setCustomStages(null)}
                    >
                      Reset to profile
                    </button>
                  ) : null}
                </div>
                <div className="grid grid-cols-1 gap-1 sm:grid-cols-2" role="group" aria-label="Assessment stages">
                  {ALL_STAGES_UI.map((st) => {
                    const activeSource = customStages ?? stagesPreview;
                    const checked = activeSource.includes(st.id);
                    return (
                      <label
                        key={st.id}
                        className="flex cursor-pointer items-start gap-2 rounded-md border px-2.5 py-1.5 text-xs hover:bg-accent"
                        title={st.hint}
                      >
                        <Checkbox
                          checked={checked}
                          onCheckedChange={(v) => toggleStage(st.id, v === true)}
                          aria-label={`${st.label} stage`}
                          className="mt-0.5"
                        />
                        <span>
                          <span className="font-medium">{st.label}</span>
                          <span className="block text-[11px] text-muted-foreground">{st.hint}</span>
                        </span>
                      </label>
                    );
                  })}
                </div>
                {customStages !== null ? (
                  <div className="flex flex-wrap items-center gap-2 pt-1">
                    <Input
                      value={saveName}
                      onChange={(e) => setSaveName(e.target.value)}
                      placeholder="Save as custom profile…"
                      aria-label="Custom profile name"
                      className="h-8 max-w-52 text-xs"
                      maxLength={120}
                    />
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      disabled={savingProfile || !saveName.trim() || customStages.length === 0}
                      onClick={() => void handleSaveProfile()}
                    >
                      {savingProfile ? <Loader2 className="h-3 w-3 animate-spin" aria-hidden /> : null}
                      Save profile
                    </Button>
                    <span className="text-[11px] text-muted-foreground">
                      {customStages.length} stage(s) selected
                    </span>
                  </div>
                ) : null}
              </div>
            </div>

            <div className="space-y-2">
              <Label htmlFor="scan-credential">Authenticated testing (optional)</Label>
              <Select value={credentialId} onValueChange={setCredentialId}>
                <SelectTrigger id="scan-credential" aria-label="Credential">
                  <SelectValue placeholder="No credential" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="__none__">No credential (unauthenticated)</SelectItem>
                  {credentials.map((c) => (
                    <SelectItem key={c.id} value={c.id}>
                      {c.label} ({c.kind})
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <p className="text-xs text-muted-foreground">
                Credentials live in your OS keychain and are never stored in the database or logs. State-changing
                requests are never sent by Theodolite checks.
              </p>
            </div>
          </div>

          <section aria-label="Scan tuning" className="rounded-md border p-3">
            <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-muted-foreground">
              Tuning (optional — blank uses profile defaults)
            </h3>
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-5">
              <div className="space-y-1">
                <Label htmlFor="scan-conc" className="text-xs">Concurrency</Label>
                <Input id="scan-conc" type="number" min={1} max={64} placeholder={String(numOr(profileCfg.concurrency, 10))} value={conc} onChange={(e) => setConc(e.target.value)} className="h-8 text-xs" />
              </div>
              <div className="space-y-1">
                <Label htmlFor="scan-timeout" className="text-xs">Timeout (s)</Label>
                <Input id="scan-timeout" type="number" min={3} max={120} placeholder={String(numOr(profileCfg.timeout_secs, 20))} value={timeoutSecs} onChange={(e) => setTimeoutSecs(e.target.value)} className="h-8 text-xs" />
              </div>
              <div className="space-y-1">
                <Label htmlFor="scan-rate" className="text-xs">Rate /s (0=off)</Label>
                <Input id="scan-rate" type="number" min={0} placeholder={String(numOr(profileCfg.rate_limit_per_sec, 0))} value={rateLimit} onChange={(e) => setRateLimit(e.target.value)} className="h-8 text-xs" />
              </div>
              <div className="space-y-1">
                <Label htmlFor="scan-crawl" className="text-xs">Crawl pages</Label>
                <Input id="scan-crawl" type="number" min={10} max={2000} placeholder={String(numOr(profileCfg.crawl_max_pages, 300))} value={crawlPages} onChange={(e) => setCrawlPages(e.target.value)} className="h-8 text-xs" />
              </div>
              <div className="space-y-1">
                <Label htmlFor="scan-ports" className="text-xs">Top ports</Label>
                <Input id="scan-ports" type="number" min={10} max={1000} placeholder={String(numOr(profileCfg.port_top, 100))} value={portTop} onChange={(e) => setPortTop(e.target.value)} className="h-8 text-xs" />
              </div>
            </div>
          </section>

          <label className="flex items-start gap-2.5 rounded-md border border-severity-medium/40 bg-severity-medium/10 px-3 py-2.5 text-sm">
            <Checkbox
              checked={confirmed}
              onCheckedChange={(v) => setConfirmed(v === true)}
              aria-label="I confirm I am authorized to assess these targets"
              className="mt-0.5"
            />
            <span>
              I confirm I am authorized to assess the targets above, within the limits shown. I understand active
              checks run locally and respect this scope.
            </span>
          </label>

          {running ? (
            <section aria-label="Scan progress" className="rounded-md border p-3">
              <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-sm font-semibold">
                  {running.done ? "Scan finished" : "Scan running"}
                  <span className="ml-2 font-mono text-xs font-normal text-muted-foreground">
                    {running.correlationId.slice(0, 8)}…
                  </span>
                </h3>
                {cancelling && !running.done ? (
                  <span className="flex items-center gap-1.5 text-xs text-muted-foreground" role="status">
                    <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden /> Cancelling…
                  </span>
                ) : !running.done ? (
                  <Button type="button" variant="destructive" size="sm" onClick={() => void handleCancel()}>
                    <Square className="h-3.5 w-3.5" /> Cancel scan
                  </Button>
                ) : (
                  <Badge variant="secondary">Done</Badge>
                )}
              </div>
              <ScanLogTail
                profileId={profileId}
                scanId={running.scanId}
                maxHeight={260}
                liveEvents={running.events}
              />
              <p className="mt-2 flex items-start gap-1.5 text-xs text-muted-foreground">
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden />
                Partial results are preserved if a stage fails — check the Project Overview tab.
              </p>
            </section>
          ) : null}
        </div>

        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
            {running && !running.done ? "Close (scan continues)" : "Close"}
          </Button>
          {!running?.done ? (
            <Button
              type="button"
              onClick={() => void handleStart()}
              disabled={busy || !confirmed || !hasAllow || !!running}
            >
              {busy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> : <Play className="h-4 w-4" aria-hidden />}
              {running ? "Scan running…" : "Start scan"}
            </Button>
          ) : null}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
