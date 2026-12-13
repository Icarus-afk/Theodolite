import { useEffect, useRef, useState } from "react";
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

function timeOf(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime())
    ? ""
    : d.toLocaleTimeString([], { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

/**
 * Live scan log tail: persisted history (get_scan_logs_cmd) + streaming
 * scan-progress events for the selected scan. Autoscrolls unless paused.
 */
export function ScanLogTail({
  profileId,
  scanId,
  live = true,
  maxHeight = 320,
}: {
  profileId: string;
  scanId: string;
  live?: boolean;
  maxHeight?: number;
}) {
  const [logs, setLogs] = useState<ScanLog[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [paused, setPaused] = useState(false);
  const scrollRef = useRef<HTMLDivElement>(null);
  const stickRef = useRef(true);

  useEffect(() => {
    if (!scanId) {
      setLogs([]);
      setLoading(false);
      setError(null);
      return;
    }
    let cancelled = false;
    (async () => {
      setLoading(true);
      try {
        const rows = await api.getScanLogs(profileId, scanId, 2000);
        if (!cancelled) {
          setLogs(rows);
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

  useEffect(() => {
    if (!live || !scanId) return;
    let unlisten: (() => void) | undefined;
    let mounted = true;
    (async () => {
      try {
        const fn = await listen<ScanProgressEvent>("scan-progress", (event) => {
          if (!mounted || event.payload.scanId !== scanId) return;
          if (event.payload.status !== "log") return;
          const level = ((event.payload.counts as { level?: string })?.level ?? "info") as ScanLog["level"];
          setLogs((prev) => {
            const next: ScanLog = {
              id: `live-${prev.length}-${event.payload.stageKey}`,
              scanId,
              projectId: "",
              stageKey: event.payload.stageKey,
              level: ["debug", "info", "success", "warn", "error"].includes(level) ? level : "info",
              message: event.payload.message,
              createdAt: new Date().toISOString(),
            };
            const trimmed = prev.length > 2000 ? prev.slice(prev.length - 2000) : prev;
            return [...trimmed, next];
          });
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
  }, [live, scanId]);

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
        {loading ? (
          <p className="text-[#8B949E]">Loading log…</p>
        ) : error ? (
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
