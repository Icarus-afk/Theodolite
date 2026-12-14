import { useCallback, useEffect, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";

import { toApiError, type ApiError, type ScanProgressEvent } from "./api/types";

/**
 * Minimal async-resource hook: tracks data/loading/error and supports
 * refetch. Errors are normalized to the structured ApiError shape so pages
 * can render consistent error states.
 */
export function useAsync<T>(
  loader: () => Promise<T>,
  deps: unknown[] = [],
): {
  data: T | null;
  error: ApiError | null;
  loading: boolean;
  refetch: () => Promise<void>;
} {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [loading, setLoading] = useState(true);
  const loaderRef = useRef(loader);
  loaderRef.current = loader;

  const refetch = useCallback(async () => {
    setLoading(true);
    try {
      const result = await loaderRef.current();
      setData(result);
      setError(null);
    } catch (err) {
      setError(toApiError(err));
    } finally {
      setLoading(false);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      setLoading(true);
      try {
        const result = await loaderRef.current();
        if (!cancelled) {
          setData(result);
          setError(null);
        }
      } catch (err) {
        if (!cancelled) setError(toApiError(err));
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);

  return { data, error, loading, refetch };
}

const TERMINAL_STATUSES = new Set([
  "completed",
  "completed_with_errors",
  "failed",
  "cancelled",
]);

/**
 * Keep a page's data fresh while any scan is running anywhere: refetch on
 * scan-progress events (log lines + terminal events) and poll every 4s
 * while a scan is active. Pages that display scan-derived data (assets,
 * findings, overview counts, monitoring history) call this so a scan
 * started from Discovery or the scheduler shows up without a manual reload.
 *
 * `isActive` is derived from the caller's own data when possible; when the
 * caller cannot tell, the event listener alone still refreshes on every
 * relevant event and a slow 30s poll guards against missed events.
 */
export function useScanLiveRefresh(
  refetch: () => Promise<void> | void,
  isActive: boolean,
  opts?: { pollMs?: number; idlePollMs?: number },
) {
  const refetchRef = useRef(refetch);
  refetchRef.current = refetch;
  const pollMs = opts?.pollMs ?? 4000;
  const idlePollMs = opts?.idlePollMs ?? 30000;

  useEffect(() => {
    let unlisten: (() => void) | undefined;
    let mounted = true;
    let timer: number | undefined;
    const kick = () => {
      if (timer !== undefined) window.clearTimeout(timer);
      timer = window.setTimeout(() => void refetchRef.current(), 250);
    };
    (async () => {
      try {
        const fn = await listen<ScanProgressEvent>("scan-progress", (event) => {
          if (!mounted) return;
          const p = event.payload;
          if (
            p.status === "log" ||
            TERMINAL_STATUSES.has(p.status) ||
            p.stageKey === "scan"
          ) {
            kick();
          }
        });
        unlisten = fn;
      } catch {
        /* non-Tauri preview: polling below still applies */
      }
    })();
    const id = window.setInterval(
      () => void refetchRef.current(),
      isActive ? pollMs : idlePollMs,
    );
    return () => {
      mounted = false;
      unlisten?.();
      if (timer !== undefined) window.clearTimeout(timer);
      window.clearInterval(id);
    };
  }, [isActive, pollMs, idlePollMs]);
}

/** Ticks every second unconditionally (keeps relativeTime labels fresh). */
export function useNowTick(intervalMs = 1000): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const id = window.setInterval(() => setNow(Date.now()), intervalMs);
    return () => window.clearInterval(id);
  }, [intervalMs]);
  return now;
}

/** Debounce a value (used by the command palette search). */
export function useDebouncedValue<T>(value: T, delayMs = 200): T {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const id = window.setTimeout(() => setDebounced(value), delayMs);
    return () => window.clearTimeout(id);
  }, [value, delayMs]);
  return debounced;
}
