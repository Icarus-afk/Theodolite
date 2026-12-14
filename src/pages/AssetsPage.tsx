import { useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Globe, Search } from "lucide-react";

import { useApp } from "@/context/AppContext";
import { useAsync, useDebouncedValue, useScanLiveRefresh } from "@/lib/hooks";
import * as api from "@/lib/api/client";
import type { Asset, AssetDetail } from "@/lib/api/types";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { PageHeader } from "@/components/patterns/PageHeader";
import { ProjectPicker } from "@/components/patterns/ProjectPicker";
import { EmptyState, ErrorState, InlineError, LoadingState } from "@/components/patterns/states";
import { relativeTime } from "@/lib/utils";
import { CvePanel } from "@/components/patterns/CvePanel";
import { CopyButton } from "@/components/patterns/CopyButton";
import type { Technology } from "@/lib/api/types";
import { cn } from "@/lib/utils";

const ASSET_TYPES = [
  "domain",
  "hostname",
  "ip_address",
  "web_application",
  "url",
  "api_endpoint",
  "service",
  "certificate",
  "repository",
  "container_image",
] as const;

const PAGE_SIZES = [25, 50, 100, 200] as const;

const ASSET_TYPE_LABELS: Record<string, string> = {
  domain: "Domain",
  hostname: "Hostname",
  ip_address: "IP address",
  web_application: "Web application",
  url: "URL",
  api_endpoint: "API endpoint",
  service: "Service",
  certificate: "Certificate",
  repository: "Repository",
  container_image: "Container image",
};

function assetTypeLabel(t: string): string {
  return ASSET_TYPE_LABELS[t] ?? t.replace(/_/g, " ");
}

export function AssetsPage() {
  const app = useApp();
  const profileId = app.activeProfile?.id;
  const activeProjects = useMemo(
    () => app.projects.filter((p) => p.status === "active"),
    [app.projects],
  );
  const [searchParams] = useSearchParams();
  const [projectId, setProjectId] = useState(() => searchParams.get("project") ?? "");
  useEffect(() => { const dp = searchParams.get("project"); if (dp) app.setActiveProjectId(dp); // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  const [typeFilter, setTypeFilter] = useState<string>("__all__");
  const [statusFilter, setStatusFilter] = useState<string>("__all__");
  const [query, setQuery] = useState("");
  const debouncedQuery = useDebouncedValue(query, 250);
  const [page, setPage] = useState(0);
  const [pageSize, setPageSize] = useState<number>(50);
  const [sort, setSort] = useState<string>("last_seen");
  const [withFindingsOnly, setWithFindingsOnly] = useState(false);
  const [selected, setSelected] = useState<AssetDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);

  const effectiveProjectId = projectId || app.activeProject?.id || "";

  const { data, error, loading, refetch } = useAsync(
    async () => {
      if (!profileId || !effectiveProjectId) return null;
      return api.listAssets(profileId, effectiveProjectId, {
        assetType: typeFilter === "__all__" ? null : typeFilter,
        status: statusFilter === "__all__" ? null : statusFilter,
        query: debouncedQuery,
        limit: pageSize,
        offset: page * pageSize,
        sort,
        withFindings: withFindingsOnly || null,
      });
    },
    [profileId, effectiveProjectId, typeFilter, statusFilter, debouncedQuery, page, pageSize, sort, withFindingsOnly],
  );

  const facetsReq = useAsync(
    async () => {
      if (!profileId || !effectiveProjectId) return null;
      return api.getAssetFacets(profileId, effectiveProjectId);
    },
    [profileId, effectiveProjectId],
  );

  useScanLiveRefresh(async () => {
    await Promise.all([refetch(), facetsReq.refetch()]);
  }, false);

  const assets = data?.[0] ?? [];
  const total = data?.[1] ?? 0;
  const pageCount = Math.max(1, Math.ceil(total / pageSize));
  const facets = facetsReq.data;

  // Deep link: ?asset=<id> opens the detail dialog once assets load.
  const deepLinkAsset = searchParams.get("asset");
  useEffect(() => {
    if (!deepLinkAsset || selected || detailLoading) return;
    const target = assets.find((a) => a.id === deepLinkAsset);
    if (target) void openDetail(target);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [deepLinkAsset, assets.map((a) => a.id).join(",")]);

  const openDetail = async (asset: Asset) => {
    if (!profileId) return;
    setDetailLoading(true);
    setDetailError(null);
    try {
      const detail = await api.getAssetDetail(profileId, asset.id);
      setSelected(detail);
    } catch (e) {
      setDetailError(e instanceof Error ? e.message : String(e));
    } finally {
      setDetailLoading(false);
    }
  };

  return (
    <div className="page-shell">
      <PageHeader
        title="Assets"
        description="Unified inventory of domains, hosts, IPs, web applications, services, and certificates — deduplicated, with full observation history preserved."
        actions={
          <ProjectPicker
            projects={activeProjects}
            value={effectiveProjectId}
            onChange={(id) => {
              setProjectId(id);
              app.setActiveProjectId(id);
              setPage(0);
            }}
          />
        }
      />

      {!profileId ? (
        <EmptyState title="No profile selected" description="Create a profile first." />
      ) : activeProjects.length === 0 ? (
        <EmptyState
          icon={<Globe className="h-8 w-8" aria-hidden />}
          title="No active projects"
          description="Assets belong to a project. Create a project, define its scope, then run discovery."
        />
      ) : (
        <>
          <div className="mb-4 flex flex-wrap items-center gap-2">
            <div className="relative min-w-52 flex-1 sm:max-w-xs">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" aria-hidden />
              <Input
                value={query}
                onChange={(e) => {
                  setQuery(e.target.value);
                  setPage(0);
                }}
                placeholder="Full-text: host, IP, URL…"
                aria-label="Search assets"
                className="pl-8"
              />
            </div>
            <Select
              value={typeFilter}
              onValueChange={(v) => {
                setTypeFilter(v);
                setPage(0);
              }}
            >
              <SelectTrigger className="w-44" aria-label="Filter by type">
                <SelectValue placeholder="All types" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="__all__">All types</SelectItem>
                {ASSET_TYPES.map((t) => (
                  <SelectItem key={t} value={t}>
                    {t.replace(/_/g, " ")}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Select
              value={statusFilter}
              onValueChange={(v) => {
                setStatusFilter(v);
                setPage(0);
              }}
            >
              <SelectTrigger className="w-40" aria-label="Filter by status">
                <SelectValue placeholder="All statuses" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="__all__">All statuses</SelectItem>
                <SelectItem value="active">Active</SelectItem>
                <SelectItem value="inactive">Inactive</SelectItem>
                <SelectItem value="unknown">Unknown</SelectItem>
                <SelectItem value="archived">Archived</SelectItem>
              </SelectContent>
            </Select>
            <Select value={sort} onValueChange={(v) => { setSort(v); setPage(0); }}>
              <SelectTrigger className="w-44" aria-label="Sort assets">
                <SelectValue placeholder="Sort" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="last_seen">Recently seen</SelectItem>
                <SelectItem value="first_seen">Oldest first</SelectItem>
                <SelectItem value="name">Name A–Z</SelectItem>
                <SelectItem value="findings">Most findings</SelectItem>
              </SelectContent>
            </Select>
            <Button
              type="button"
              size="sm"
              variant={withFindingsOnly ? "default" : "outline"}
              className="h-9 px-2.5 text-xs"
              aria-pressed={withFindingsOnly}
              onClick={() => { setWithFindingsOnly((v) => !v); setPage(0); }}
            >
              With findings{facets ? ` (${facets.withFindings})` : ""}
            </Button>
            <span className="text-sm text-muted-foreground">
              {total} asset(s){facets ? ` of ${facets.total}` : ""}
            </span>
          </div>

          {facets && facets.byType.length > 0 ? (
            <div className="mb-3 flex flex-wrap gap-1.5" role="group" aria-label="Filter by type">
              <Button
                type="button" size="sm" variant={typeFilter === "__all__" ? "default" : "outline"}
                className="h-6 px-2 text-[11px]" aria-pressed={typeFilter === "__all__"}
                onClick={() => { setTypeFilter("__all__"); setPage(0); }}
              >
                All types · {facets.total}
              </Button>
              {facets.byType.map((tc) => (
                <Button
                  key={tc.key}
                  type="button" size="sm" variant={typeFilter === tc.key ? "default" : "outline"}
                  className="h-6 px-2 text-[11px]" aria-pressed={typeFilter === tc.key}
                  onClick={() => { setTypeFilter(tc.key); setPage(0); }}
                >
                  {assetTypeLabel(tc.key)} · {tc.count}
                </Button>
              ))}
            </div>
          ) : null}

          {error ? (
            <ErrorState error={error} onRetry={() => void refetch()} />
          ) : loading && !data ? (
            <LoadingState label="Loading assets…" />
          ) : total === 0 ? (
            <EmptyState
              icon={<Globe className="h-8 w-8" aria-hidden />}
              title="No assets discovered yet"
              description="Run a discovery workflow for this project (Discovery page). Discovered hosts are scope-filtered before any active probing, and every observation keeps its source."
            />
          ) : (
            <>
              <div className="panel">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Asset</TableHead>
                      <TableHead>Type</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead>Source</TableHead>
                      <TableHead className="text-right">Findings</TableHead>
                      <TableHead>Last seen</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {assets.map((asset) => (
                      <TableRow
                        key={asset.id}
                        className="cursor-pointer"
                        onClick={() => void openDetail(asset)}
                      >
                        <TableCell>
                          <span className="font-medium text-primary">{asset.canonicalValue}</span>
                          {asset.displayName ? (
                            <span className="block text-xs text-muted-foreground">{asset.displayName}</span>
                          ) : null}
                        </TableCell>
                        <TableCell>
                          <Badge variant="secondary">{assetTypeLabel(asset.assetType)}</Badge>
                        </TableCell>
                        <TableCell>
                          <Badge
                            variant={
                              asset.status === "active"
                                ? "success"
                                : asset.status === "inactive"
                                  ? "secondary"
                                  : "outline"
                            }
                          >
                            {asset.status}
                          </Badge>
                        </TableCell>
                        <TableCell className="font-mono text-xs text-muted-foreground">
                          {asset.discoverySource ?? "—"}
                        </TableCell>
                        <TableCell className="text-right">
                          {asset.findingCount > 0 ? (
                            <Badge variant="destructive">{asset.findingCount}</Badge>
                          ) : (
                            <span className="text-xs text-muted-foreground">—</span>
                          )}
                        </TableCell>
                        <TableCell className="text-muted-foreground">
                          {relativeTime(asset.lastSeenAt)}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
              <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
                <span className="flex items-center gap-2 text-sm text-muted-foreground">
                  Page {page + 1} of {pageCount}
                  <Select value={String(pageSize)} onValueChange={(v) => { setPageSize(Number(v)); setPage(0); }}>
                    <SelectTrigger className="h-7 w-24 text-xs" aria-label="Assets per page">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {PAGE_SIZES.map((n) => (
                        <SelectItem key={n} value={String(n)}>{n} / page</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </span>
                <div className="flex gap-2">
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={page <= 0}
                    onClick={() => setPage((p) => Math.max(0, p - 1))}
                  >
                    Previous
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={page + 1 >= pageCount}
                    onClick={() => setPage((p) => p + 1)}
                  >
                    Next
                  </Button>
                </div>
              </div>
            </>
          )}
        </>
      )}

      <Dialog open={selected !== null || detailLoading} onOpenChange={(o) => { if (!o) setSelected(null); }}>
        <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-2xl">
          <DialogHeader>
            <DialogTitle>
              {selected ? selected.asset.canonicalValue : "Asset detail"}
            </DialogTitle>
            <DialogDescription>
              {selected
                ? `${assetTypeLabel(selected.asset.assetType)} · first seen ${relativeTime(selected.asset.firstSeenAt)} · last seen ${relativeTime(selected.asset.lastSeenAt)}`
                : "Loading…"}
            </DialogDescription>
          </DialogHeader>
          {detailLoading ? (
            <LoadingState label="Loading asset…" />
          ) : detailError ? (
            <InlineError error={detailError} />
          ) : selected ? (
            <AssetDetailView detail={selected} onSelectRelated={(a) => void openDetail(a)} profileId={profileId} />
          ) : null}
        </DialogContent>
      </Dialog>
    </div>
  );
}

function extractTechnologies(asset: Asset): Technology[] {
  const raw = (asset.metadata as { technologies?: unknown })?.technologies;
  if (!Array.isArray(raw)) return [];
  return raw.filter(
    (t): t is Technology =>
      typeof t === "object" && t !== null && "slug" in t && "name" in t,
  ) as Technology[];
}

function AssetDetailView({
  detail,
  onSelectRelated,
  profileId,
}: {
  detail: AssetDetail;
  onSelectRelated: (asset: Asset) => void;
  profileId?: string;
}) {
  const { asset, observations, relationships, relatedAssets } = detail;
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap gap-2">
        <Badge variant="secondary">{assetTypeLabel(asset.assetType)}</Badge>
        <Badge variant={asset.status === "active" ? "success" : "outline"}>{asset.status}</Badge>
        {asset.findingCount > 0 ? <Badge variant="destructive">{asset.findingCount} finding(s)</Badge> : null}
        {asset.discoverySource ? <Badge variant="outline">{asset.discoverySource}</Badge> : null}
      </div>

      {(() => {
        const techs = extractTechnologies(asset);
        return techs.length > 0 ? (
          <section aria-label="Detected technologies">
            <h3 className="mb-1.5 text-sm font-semibold">
              Detected technologies ({techs.length})
            </h3>
            <ul className="divide-y rounded-md border">
              {techs.map((t) => (
                <li key={t.slug} className="flex flex-wrap items-center gap-2 px-3 py-2 text-sm">
                  <span className="font-medium">
                    {t.name}
                    {t.version ? <span className="font-mono text-xs text-muted-foreground"> {t.version}</span> : null}
                  </span>
                  <Badge variant="outline" className="text-[10px]">{t.category}</Badge>
                  <span className="text-[11px] text-muted-foreground">{t.confidence}% confidence</span>
                  {t.ecosystem ? (
                    <span className="font-mono text-[11px] text-muted-foreground">
                      {t.ecosystem}{t.package ? ` · ${t.package}` : ""}
                    </span>
                  ) : null}
                  <span className="basis-full text-[11px] text-muted-foreground">{t.evidence[0] ?? ""}</span>
                </li>
              ))}
            </ul>
          </section>
        ) : null;
      })()}

      <section aria-label="Metadata">
        <h3 className="mb-1.5 text-sm font-semibold">Latest metadata</h3>
        <div className="mb-1 flex justify-end">
          <CopyButton text={JSON.stringify(asset.metadata, null, 2)} label="Copy JSON" />
        </div>
        <pre className="max-h-48 overflow-auto whitespace-pre-wrap break-words rounded bg-muted/60 p-3 font-mono text-xs">
          {JSON.stringify(asset.metadata, null, 2)}
        </pre>
      </section>

      <section aria-label="Relationships">
        <h3 className="mb-1.5 text-sm font-semibold">Relationships ({relationships.length})</h3>
        {relatedAssets.length === 0 ? (
          <p className="text-sm text-muted-foreground">No relationships recorded yet.</p>
        ) : (
          <ul className="space-y-1.5">
            {relatedAssets.map((rel) => {
              const edge = relationships.find(
                (r) => r.fromAssetId === rel.id || r.toAssetId === rel.id,
              );
              return (
                <li key={rel.id}>
                  <button
                    type="button"
                    className="flex w-full flex-wrap items-center gap-2 rounded-md border px-3 py-2 text-left text-sm hover:bg-accent"
                    onClick={() => onSelectRelated(rel)}
                  >
                    <Badge variant="outline">{edge?.relation ?? "related"}</Badge>
                    <span className="font-medium">{rel.canonicalValue}</span>
                    <span className="text-xs text-muted-foreground">{assetTypeLabel(rel.assetType)}</span>
                  </button>
                </li>
              );
            })}
          </ul>
        )}
      </section>

      {profileId ? (
        <CvePanel
          profileId={profileId}
          projectId={asset.projectId}
          technologies={extractTechnologies(asset)}
          compact
        />
      ) : null}

      <section aria-label="Observations">
        <h3 className="mb-1.5 text-sm font-semibold">Observation history ({observations.length})</h3>
        {observations.length === 0 ? (
          <p className="text-sm text-muted-foreground">No observations recorded.</p>
        ) : (
          <ol className="max-h-64 space-y-2 overflow-y-auto pr-1">
            {observations.map((ob) => (
              <li key={ob.id} className={cn("rounded-md border px-3 py-2 text-sm")}>
                <div className="flex flex-wrap items-center gap-2">
                  <Badge variant="secondary">{ob.source}</Badge>
                  <span className="text-xs text-muted-foreground">{relativeTime(ob.observedAt)}</span>
                </div>
                <div className="mt-1 flex justify-end">
                  <CopyButton text={JSON.stringify(ob.payload, null, 2)} label="Copy JSON" />
                </div>
                <pre className="mt-1 max-h-32 overflow-auto whitespace-pre-wrap break-words font-mono text-[11px] text-muted-foreground">
                  {JSON.stringify(ob.payload, null, 2)}
                </pre>
              </li>
            ))}
          </ol>
        )}
      </section>
    </div>
  );
}
