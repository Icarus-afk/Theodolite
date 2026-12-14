import { useEffect, useMemo, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  Bug,
  Eye,
  FolderKanban,
  Globe,
  Loader2,
  Radar,
  Search,
  ShieldCheck,
  Users,
} from "lucide-react";

import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { useApp } from "@/context/AppContext";
import { useDebouncedValue } from "@/lib/hooks";
import * as api from "@/lib/api/client";
import { toApiError, type SearchResultItem } from "@/lib/api/types";
import { cn } from "@/lib/utils";

type SearchKind = SearchResultItem["kind"];

const KIND_ICON: Record<SearchKind, React.ReactNode> = {
  workspace: <Users className="h-4 w-4" aria-hidden />,
  project: <FolderKanban className="h-4 w-4" aria-hidden />,
  scope_rule: <ShieldCheck className="h-4 w-4" aria-hidden />,
  finding: <Bug className="h-4 w-4" aria-hidden />,
  asset: <Eye className="h-4 w-4" aria-hidden />,
  scan: <Radar className="h-4 w-4" aria-hidden />,
};

const KIND_LABEL: Record<SearchKind, string> = {
  workspace: "Workspaces",
  project: "Projects",
  scope_rule: "Scope rules",
  finding: "Findings",
  asset: "Assets",
  scan: "Scans",
};

const NAV_ITEMS: { label: string; to: string; keywords: string }[] = [
  { label: "Go to Discovery", to: "/discovery", keywords: "discovery scan run assess" },
  { label: "Go to Overview", to: "/", keywords: "overview home posture" },
  { label: "Go to Projects", to: "/projects", keywords: "projects workspaces scope" },
  { label: "Go to Assets", to: "/assets", keywords: "assets inventory hosts" },
  { label: "Go to Web Security", to: "/web-security", keywords: "web security headers tls checks" },
  { label: "Go to Vulnerabilities", to: "/vulnerabilities", keywords: "vulnerabilities findings triage" },
  { label: "Go to CVE Intelligence", to: "/cve-intelligence", keywords: "cve intelligence osv nvd" },
  { label: "Go to Code Security", to: "/code-security", keywords: "code security semgrep gitleaks trivy" },
  { label: "Go to Monitoring", to: "/monitoring", keywords: "monitoring schedule notifications" },
  { label: "Go to Reports", to: "/reports", keywords: "reports export pdf markdown" },
  { label: "Go to Tool Manager", to: "/tools", keywords: "tools install engines" },
  { label: "Go to Settings", to: "/settings", keywords: "settings profile password theme backup" },
];

const KIND_ORDER: SearchKind[] = [
  "project",
  "finding",
  "asset",
  "scan",
  "workspace",
  "scope_rule",
];

const FILTERS: { id: SearchKind | "all"; label: string }[] = [
  { id: "all", label: "All" },
  { id: "project", label: "Projects" },
  { id: "finding", label: "Findings" },
  { id: "asset", label: "Assets" },
  { id: "scan", label: "Scans" },
  { id: "workspace", label: "Workspaces" },
  { id: "scope_rule", label: "Scope" },
];

/** Global search palette (Ctrl/Cmd+K). Full-text (FTS5) across projects,
 * findings, assets, scans, workspaces, and scope rules, scoped to the
 * active profile. Results are grouped; kind chips filter the view. */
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
  const [kindFilter, setKindFilter] = useState<SearchKind | "all">("all");
  const inputRef = useRef<HTMLInputElement>(null);
  const debounced = useDebouncedValue(query, 200);
  const profileId = app.activeProfile?.id;

  useEffect(() => {
    if (open) {
      setQuery("");
      setResults([]);
      setError(null);
      setHighlight(0);
      setKindFilter("all");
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
        const found = await api.globalSearch(
          profileId,
          debounced.trim(),
          app.activeWorkspaceId === "__all__" ? null : app.activeWorkspaceId,
        );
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
  }, [open, debounced, profileId, app.activeWorkspaceId]);

  const visible = useMemo(
    () =>
      kindFilter === "all"
        ? results
        : results.filter((r) => r.kind === kindFilter),
    [results, kindFilter],
  );

  // Navigation commands: shown with an empty query, or when the query
  // starts with "go " (or merely matches a page label/keyword when idle).
  const navMatches = useMemo(() => {
    const q = debounced.trim().toLowerCase();
    if (!q) return NAV_ITEMS;
    const needle = q.replace(/^go\s+/, "").trim();
    if (!needle) return NAV_ITEMS;
    return NAV_ITEMS.filter(
      (n) =>
        n.label.toLowerCase().includes(needle) ||
        n.keywords.includes(needle),
    );
  }, [debounced]);

  const grouped = useMemo(
    () =>
      KIND_ORDER.map((kind) => ({
        kind,
        items: visible.filter((r) => r.kind === kind),
      })).filter((g) => g.items.length > 0),
    [visible],
  );

  const counts = useMemo(() => {
    const m = new Map<SearchKind, number>();
    for (const r of results) m.set(r.kind, (m.get(r.kind) ?? 0) + 1);
    return m;
  }, [results]);

  const activate = (item: SearchResultItem) => {
    onOpenChange(false);
    switch (item.kind) {
      case "workspace":
        app.setActiveWorkspaceId(item.workspaceId ?? item.id);
        navigate("/projects");
        break;
      case "project":
        navigate(item.projectId ? `/projects/${item.projectId}` : "/projects");
        break;
      case "scope_rule":
        navigate(item.projectId ? `/projects/${item.projectId}` : "/projects");
        break;
      case "finding":
        navigate(`/vulnerabilities/${item.id}`);
        break;
      case "asset":
        navigate(
          item.projectId
            ? `/assets?project=${encodeURIComponent(item.projectId)}&asset=${encodeURIComponent(item.id)}`
            : "/assets",
        );
        break;
      case "scan":
        navigate(
          item.projectId
            ? `/discovery?project=${encodeURIComponent(item.projectId)}&scan=${encodeURIComponent(item.id)}`
            : "/discovery",
        );
        break;
    }
  };

  const onKeyDown = (e: React.KeyboardEvent) => {
    // Empty-query Enter opens the first nav item.
    if (!query.trim() && e.key === "Enter" && navMatches[highlight]) {
      e.preventDefault();
      onOpenChange(false);
      navigate(navMatches[highlight].to);
      return;
    }
    if (visible.length === 0) return;
    if (e.key === "ArrowDown") {
      e.preventDefault();
      setHighlight((h) => Math.min(h + 1, visible.length - 1));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setHighlight((h) => Math.max(h - 1, 0));
    } else if (e.key === "Enter") {
      e.preventDefault();
      const item = visible[highlight];
      if (item) activate(item);
    }
  };

  if (!open) return null;

  const flatIndexOf = (item: SearchResultItem) => visible.indexOf(item);

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        className="top-[10%] max-w-2xl translate-y-0 p-0"
        aria-describedby={undefined}
      >
        <DialogTitle className="sr-only">Search Theodolite</DialogTitle>
        <DialogDescription className="sr-only">
          Full-text search across projects, findings, assets, scans,
          workspaces, and scope rules in the active profile.
        </DialogDescription>
        <div className="flex items-center gap-2 border-b px-3">
          <Search className="h-4 w-4 shrink-0 text-muted-foreground" aria-hidden />
          <Input
            ref={inputRef}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={onKeyDown}
            placeholder="Search everything — titles, hosts, severities, ids…"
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

        {results.length > 0 ? (
          <div className="flex flex-wrap items-center gap-1.5 border-b px-3 py-2" role="group" aria-label="Filter results by type">
            {FILTERS.map((f) => {
              const count = f.id === "all" ? results.length : (counts.get(f.id as SearchKind) ?? 0);
              const active = kindFilter === f.id;
              return (
                <Button
                  key={f.id}
                  type="button"
                  size="sm"
                  variant={active ? "default" : "outline"}
                  className="h-6 px-2 text-[11px]"
                  aria-pressed={active}
                  disabled={count === 0}
                  onClick={() => { setKindFilter(f.id); setHighlight(0); }}
                >
                  {f.label}
                  <span className="ml-1 opacity-70">{count}</span>
                </Button>
              );
            })}
          </div>
        ) : null}

        <div className="max-h-96 overflow-y-auto p-1.5" role="listbox" aria-label="Search results">
          {!profileId ? (
            <p className="px-3 py-6 text-center text-sm text-muted-foreground">
              Create a profile first — search only covers the active profile.
            </p>
          ) : !query.trim() ? (
            <div className="px-1 py-1">
              <p className="px-2 py-1 text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
                Go to
              </p>
              {navMatches.map((n, i) => (
                <button
                  key={n.to}
                  type="button"
                  role="option"
                  aria-selected={i === highlight}
                  onClick={() => { onOpenChange(false); navigate(n.to); }}
                  onMouseEnter={() => setHighlight(i)}
                  className={cn(
                    "flex w-full items-center gap-2.5 rounded-md px-2 py-1.5 text-left text-sm",
                    i === highlight && "bg-accent",
                  )}
                >
                  <Globe className="h-4 w-4 shrink-0 text-muted-foreground" aria-hidden />
                  <span className="flex-1 truncate">{n.label.replace(/^Go to /, "")}</span>
                </button>
              ))}
              <p className="px-2 pt-2 text-center text-xs text-muted-foreground">
                Type to full-text search findings, assets, scans, and more.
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
          ) : visible.length === 0 ? (
            <p className="px-3 py-6 text-center text-sm text-muted-foreground">
              No matches for “{query}”{kindFilter !== "all" ? ` in ${KIND_LABEL[kindFilter]}` : ""} in this profile.
            </p>
          ) : (
            grouped.map((group) => (
              <div key={group.kind} className="mb-1 last:mb-0">
                <p className="px-2 py-1 text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
                  {KIND_LABEL[group.kind]} ({group.items.length})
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
                      <span className="shrink-0 text-[10px] uppercase tracking-wide text-muted-foreground">
                        {KIND_LABEL[item.kind].replace(/s$/, "")}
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
          <span className="ml-auto">FTS5 · ranked</span>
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
