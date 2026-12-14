import { useEffect, useMemo, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { Pause, Play, Terminal } from "lucide-react";

import { Button } from "@/components/ui/button";
import * as api from "@/lib/api/client";
import type { ScanLog, ScanProgressEvent } from "@/lib/api/types";
import { cn } from "@/lib/utils";

const LEVEL_STYLES: Record<ScanLog["level"], string> = {
  debug: "text-muted-foreground",
  info: "text-foreground",
  success: "text-emerald-600 dark:text-emerald-400",
  warn: "text-amber-600 dark:text-amber-400",
  error: "text-destructive",
};

const LEVEL_GLYPHS: Record<ScanLog["level"], string> = {
  debug: "·",
  info: "›",
  success: "✓",
  warn: "!",
  error: "×",
};

const MAX_LOGS = 2000;

function timeOf(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  const base = d.toLocaleTimeString([], {
    hour12: false,
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
  const ms = d.getMilliseconds();
  return ms > 0 ? `${base}.${String(ms).padStart(3, "0")}` : base;
}

function eventToLog(e: ScanProgressEvent, seq: number): ScanLog {
  const rawLevel = (e.counts as { level?: string } | undefined)?.level ?? "info";
  const level = (["debug", "info", "success", "warn", "error"].includes(rawLevel)
    ? rawLevel
    : "info") as ScanLog["level"];
  return {
    id: `live-${seq}-${e.scanId}`,
    scanId: e.scanId,
    projectId: "",
    stageKey: e.stageKey,
    level,
    message: e.message,
    createdAt: new Date().toISOString(),
  };
}

function dedupKey(log: ScanLog): string {
  return `${log.stageKey}|${log.level}|${log.message}`;
}

/**
 * Merge persisted history with live-streamed lines. The backend persists
 * every line it streams, so after a history fetch the streamed copy would
 * duplicate the stored one — consume live copies against a multiset of
 * history keys instead of blindly appending.
 */
function mergeLogs(history: ScanLog[], live: ScanLog[]): { logs: ScanLog[]; trimmed: boolean } {
  const histKeys = new Map<string, number>();
  for (const h of history) {
    const k = dedupKey(h);
    histKeys.set(k, (histKeys.get(k) ?? 0) + 1);
  }
  const extras: ScanLog[] = [];
  for (const l of live) {
    const k = dedupKey(l);
    const remaining = histKeys.get(k) ?? 0;
    if (remaining > 0) {
      histKeys.set(k, remaining - 1);
    } else {
      extras.push(l);
    }
  }
  const merged = [...history, ...extras];
  merged.sort((a, b) => {
    const dt = new Date(a.createdAt).getTime() - new Date(b.createdAt).getTime();
    return Number.isNaN(dt) || dt === 0 ? 0 : dt;
  });
  if (merged.length > MAX_LOGS) {
    return { logs: merged.slice(merged.length - MAX_LOGS), trimmed: true };
  }
  return { logs: merged, trimmed: extras.length > 0 && history.length >= MAX_LOGS };
}

/**
 * Live scan log tail: persisted history (get_scan_logs_cmd) + streaming
 * scan-progress events for the selected scan. Autoscrolls unless paused.
 *
 * `liveEvents` (controlled mode): the parent owns the subscription (used by
 * StartScanDialog, which subscribes before launching the scan so no early
 * line is missed) and forwards buffered events here instead of letting this
 * component subscribe itself.
 */
export function ScanLogTail({
  profileId,
  scanId,
  live = true,
  liveEvents,
  maxHeight = 320,
}: {
  profileId: string;
  scanId: string;
  live?: boolean;
  liveEvents?: ScanProgressEvent[];
  maxHeight?: number;
}) {
  const [history, setHistory] = useState<ScanLog[]>([]);
  const [liveLogs, setLiveLogs] = useState<ScanLog[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [paused, setPaused] = useState(false);
  const scrollRef = useRef<HTMLDivElement>(null);
  const stickRef = useRef(true);
  const seqRef = useRef(0);
  const controlled = liveEvents !== undefined;
  const consumedRef = useRef(0);

  useEffect(() => {
    if (!scanId) {
      setHistory([]);
      setLiveLogs([]);
      setLoading(false);
      setError(null);
      consumedRef.current = 0;
      return;
    }
    let cancelled = false;
    (async () => {
      setLoading(true);
      try {
        const rows = await api.getScanLogs(profileId, scanId, 2000);
        if (!cancelled) {
          setHistory(rows);
          setError(null);
        }
      } catch (e) {
        if (!cancelled) setError(e instanceof Error ? e.message : String(e));
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [profileId, scanId]);

  // Uncontrolled live subscription (DiscoveryPage path).
  useEffect(() => {
    if (!live || controlled || !scanId) return;
    let unlisten: (() => void) | undefined;
    let mounted = true;
    (async () => {
      try {
        const fn = await listen<ScanProgressEvent>("scan-progress", (event) => {
          if (!mounted || event.payload.scanId !== scanId) return;
          if (event.payload.status !== "log") return;
          seqRef.current += 1;
          const next = eventToLog(event.payload, seqRef.current);
          setLiveLogs((prev) => [...prev.slice(-(MAX_LOGS - 1)), next]);
        });
        unlisten = fn;
      } catch {
        /* non-Tauri preview: history-only mode */
      }
    })();
    return () => {
      mounted = false;
      unlisten?.();
    };
  }, [live, controlled, scanId]);

  // Controlled live events (StartScanDialog buffered pre-launch events).
  useEffect(() => {
    if (!controlled) return;
    const events = (liveEvents ?? []).filter(
      (e) => e.scanId === scanId && e.status === "log",
    );
    if (events.length <= consumedRef.current) return;
    const fresh = events.slice(consumedRef.current);
    consumedRef.current = events.length;
    const converted: ScanLog[] = fresh.map((e) => {
      seqRef.current += 1;
      return eventToLog(e, seqRef.current);
    });
    setLiveLogs((prev) => [...prev.slice(-(MAX_LOGS - 1)), ...converted]);
  }, [controlled, liveEvents, scanId]);

  const { logs, trimmed } = useMemo(
    () => mergeLogs(history, liveLogs),
    [history, liveLogs],
  );

  useEffect(() => {
    if (!paused && stickRef.current && scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [logs, paused]);

  const onScroll = () => {
    const el = scrollRef.current;
    if (!el) return;
    stickRef.current = el.scrollHeight - el.scrollTop - el.clientHeight < 40;
  };

  return (
    <div className="overflow-hidden rounded-md border bg-[#0D1117] text-[#E6EDF3]">
      <div className="flex items-center justify-between border-b border-white/10 px-3 py-1.5">
        <span className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wide text-[#8B949E]">
          <Terminal className="h-3.5 w-3.5" aria-hidden /> Live scan log
          <span className="font-mono normal-case tracking-normal">({logs.length})</span>
          {trimmed ? (
            <span className="font-mono normal-case tracking-normal text-amber-400">
              · showing last {MAX_LOGS}
            </span>
          ) : null}
        </span>
        <Button
          type="button"
          variant="ghost"
          size="sm"
          className="h-6 px-2 text-[11px] text-[#8B949E] hover:bg-white/10 hover:text-white"
          onClick={() => setPaused((p) => !p)}
          aria-pressed={paused}
        >
          {paused ? <Play className="h-3 w-3" aria-hidden /> : <Pause className="h-3 w-3" aria-hidden />}
          {paused ? "Resume" : "Pause"}
        </Button>
      </div>
      <div
        ref={scrollRef}
        onScroll={onScroll}
        className="overflow-y-auto px-3 py-2 font-mono text-[11.5px] leading-relaxed"
        style={{ maxHeight }}
        role="log"
        aria-live="polite"
        aria-label="Scan log output"
      >
        {loading && logs.length === 0 ? (
          <p className="text-[#8B949E]">Loading log…</p>
        ) : error && logs.length === 0 ? (
          <p className="text-red-400" role="alert">{error}</p>
        ) : logs.length === 0 ? (
          <p className="text-[#8B949E]">No log lines for this scan. Scans that ran before live logging was added have no persisted log — start a new scan to see streaming output here.</p>
        ) : (
          <ul className="space-y-0.5">
            {logs.map((log, i) => (
              <li key={`${log.id}-${i}`} className="flex gap-2">
                <span className="shrink-0 text-[#6E7681]">{timeOf(log.createdAt)}</span>
                <span className={cn("w-40 shrink-0 truncate text-[#8B949E]")}>[{log.stageKey}]</span>
                <span className={cn("shrink-0 font-bold", LEVEL_STYLES[log.level])}>
                  {LEVEL_GLYPHS[log.level]}
                </span>
                <span className={cn("min-w-0 break-words", LEVEL_STYLES[log.level])}>{log.message}</span>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}
