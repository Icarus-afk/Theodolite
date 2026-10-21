import { useEffect, useMemo, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { FolderKanban, Globe, Loader2, Search, ShieldCheck, Users } from "lucide-react";

import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { useApp } from "@/context/AppContext";
import { useDebouncedValue } from "@/lib/hooks";
import * as api from "@/lib/api/client";
import { toApiError, type SearchResultItem } from "@/lib/api/types";
import { cn } from "@/lib/utils";

const KIND_ICON = {
  workspace: <Users className="h-4 w-4" aria-hidden />,
  project: <FolderKanban className="h-4 w-4" aria-hidden />,
  scope_rule: <ShieldCheck className="h-4 w-4" aria-hidden />,
} as const;

const KIND_LABEL: Record<SearchResultItem["kind"], string> = {
  workspace: "Workspace",
  project: "Project",
  scope_rule: "Scope rule",
};

/** Global search palette (Ctrl/Cmd+K). Queries the Rust core; results are
 * scoped to the active profile. */
export function CommandPalette({
  open,
  onOpenChange,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const navigate = useNavigate();
  const app = useApp();
  const [query, setQuery] = useState("");
  const [results, setResults] = useState<SearchResultItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [highlight, setHighlight] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const debounced = useDebouncedValue(query, 200);
  const profileId = app.activeProfile?.id;

  useEffect(() => {
    if (open) {
      setQuery("");
      setResults([]);
      setError(null);
      setHighlight(0);
      // Focus after the dialog animation settles.
      window.setTimeout(() => inputRef.current?.focus(), 50);
    }
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onOpenChange(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onOpenChange]);

  useEffect(() => {
    if (!open || !profileId) return;
    let cancelled = false;
    (async () => {
      if (!debounced.trim()) {
        setResults([]);
        setLoading(false);
        return;
      }
      setLoading(true);
      try {
        const found = await api.globalSearch(profileId, debounced.trim());
        if (cancelled) return;
        setResults(found);
        setHighlight(0);
        setError(null);
      } catch (err) {
        if (!cancelled) setError(toApiError(err).message);
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [open, debounced, profileId]);

  const grouped = useMemo(() => {
    const order: SearchResultItem["kind"][] = ["project", "workspace", "scope_rule"];
    return order
      .map((kind) => ({
        kind,
        items: results.filter((r) => r.kind === kind),
      }))
      .filter((g) => g.items.length > 0);
  }, [results]);

  const flat = useMemo(() => results, [results]);

  const activate = (item: SearchResultItem) => {
    onOpenChange(false);
    if (item.kind === "workspace") {
      navigate(`/projects`);
    } else if (item.projectId) {
      navigate(`/projects/${item.projectId}`);
    } else {
      navigate("/projects");
    }
  };

  const onKeyDown = (e: React.KeyboardEvent) => {
    if (flat.length === 0) return;
    if (e.key === "ArrowDown") {
      e.preventDefault();
      setHighlight((h) => Math.min(h + 1, flat.length - 1));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setHighlight((h) => Math.max(h - 1, 0));
    } else if (e.key === "Enter") {
      e.preventDefault();
      const item = flat[highlight];
      if (item) activate(item);
    }
  };

  if (!open) return null;

  const flatIndexOf = (item: SearchResultItem) => flat.indexOf(item);

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        className="top-[12%] max-w-xl translate-y-0 p-0"
        aria-describedby={undefined}
      >
        <DialogTitle className="sr-only">Search Theodolite</DialogTitle>
        <DialogDescription className="sr-only">
          Search workspaces, projects, and scope rules in the active profile.
        </DialogDescription>
        <div className="flex items-center gap-2 border-b px-3">
          <Search className="h-4 w-4 shrink-0 text-muted-foreground" aria-hidden />
          <Input
            ref={inputRef}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={onKeyDown}
            placeholder="Search projects, workspaces, scope rules…"
            aria-label="Search"
            className="h-11 border-0 shadow-none focus-visible:ring-0 focus-visible:ring-offset-0"
          />
          {loading ? (
            <Loader2 className="h-4 w-4 animate-spin text-muted-foreground" aria-hidden />
          ) : (
            <kbd className="rounded border bg-muted px-1.5 font-mono text-[10px] text-muted-foreground">
              ESC
            </kbd>
          )}
        </div>

        <div className="max-h-80 overflow-y-auto p-1.5" role="listbox" aria-label="Search results">
          {!profileId ? (
            <p className="px-3 py-6 text-center text-sm text-muted-foreground">
              Create a profile first — search only covers the active profile.
            </p>
          ) : !query.trim() ? (
            <div className="px-3 py-6 text-center">
              <Globe className="mx-auto mb-2 h-6 w-6 text-muted-foreground" aria-hidden />
              <p className="text-sm font-medium">Search this profile</p>
              <p className="mt-1 text-xs text-muted-foreground">
                Finds workspaces, projects, and scope rules by name or value.
                Use arrow keys and Enter to open a result.
              </p>
            </div>
          ) : error ? (
            <p className="px-3 py-6 text-center text-sm text-destructive" role="alert">
              {error}
            </p>
          ) : loading && results.length === 0 ? (
            <p className="flex items-center justify-center gap-2 px-3 py-6 text-sm text-muted-foreground">
              <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> Searching…
            </p>
          ) : results.length === 0 ? (
            <p className="px-3 py-6 text-center text-sm text-muted-foreground">
              No matches for “{query}” in this profile.
            </p>
          ) : (
            grouped.map((group) => (
              <div key={group.kind} className="mb-1 last:mb-0">
                <p className="px-2 py-1 text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
                  {KIND_LABEL[group.kind]}
                </p>
                {group.items.map((item) => {
                  const idx = flatIndexOf(item);
                  const active = idx === highlight;
                  return (
                    <button
                      key={`${item.kind}-${item.id}`}
                      type="button"
                      role="option"
                      aria-selected={active}
                      onClick={() => activate(item)}
                      onMouseEnter={() => setHighlight(idx)}
                      className={cn(
                        "flex w-full items-center gap-2.5 rounded-md px-2 py-1.5 text-left text-sm",
                        active && "bg-accent",
                      )}
                    >
                      <span className="text-muted-foreground">{KIND_ICON[item.kind]}</span>
                      <span className="min-w-0 flex-1">
                        <span className="block truncate font-medium">{item.title}</span>
                        <span className="block truncate text-xs text-muted-foreground">
                          {item.subtitle}
                        </span>
                      </span>
                    </button>
                  );
                })}
              </div>
            ))
          )}
        </div>

        <div className="flex items-center gap-3 border-t px-3 py-2 text-[11px] text-muted-foreground">
          <span>
            <kbd className="rounded border bg-muted px-1 font-mono">↑↓</kbd> navigate
          </span>
          <span>
            <kbd className="rounded border bg-muted px-1 font-mono">↵</kbd> open
          </span>
          <span>
            <kbd className="rounded border bg-muted px-1 font-mono">esc</kbd> close
          </span>
        </div>
      </DialogContent>
    </Dialog>
  );
}

/** Global Ctrl/Cmd+K listener hook used by App. */
export function useCommandPaletteShortcut(setOpen: (open: boolean) => void) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setOpen(true);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [setOpen]);
}
