import { useMemo, useState } from "react";
import { Play, Shield } from "lucide-react";

import { useApp } from "@/context/AppContext";
import { useAsync, useScanLiveRefresh } from "@/lib/hooks";
import * as api from "@/lib/api/client";
import type { Finding } from "@/lib/api/types";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { PageHeader } from "@/components/patterns/PageHeader";
import { ProjectPicker } from "@/components/patterns/ProjectPicker";
import { EmptyState, ErrorState, LoadingState } from "@/components/patterns/states";
import { SeverityBadge } from "@/components/patterns/SeverityBadge";
import { VerdictBadge } from "@/components/patterns/VerdictBadge";
import { StartScanDialog } from "@/components/dialogs/StartScanDialog";
import { FindingPreviewModal } from "@/components/patterns/FindingPreviewModal";
import { relativeTime } from "@/lib/utils";

const WEB_CATEGORIES = new Set([
  "web_security",
  "transport",
  "cookie_security",
  "cors",
  "csp",
  "tls",
  "information_disclosure",
  "template_check",
  "zap_alert",
  "cve_intelligence",
]);

export function WebSecurityPage() {
  const app = useApp();
  const profileId = app.activeProfile?.id;
  const activeProjects = useMemo(
    () => app.projects.filter((p) => p.status === "active"),
    [app.projects],
  );
  const [projectId, setProjectId] = useState("");
  const [startOpen, setStartOpen] = useState(false);
  const [previewId, setPreviewId] = useState<string | null>(null);

  const effectiveProjectId = projectId || activeProjects[0]?.id || "";
  const project = app.projects.find((p) => p.id === effectiveProjectId);

  const { data, error, loading, refetch } = useAsync(
    async () => {
      if (!profileId || !effectiveProjectId) return null;
      return api.listFindings(profileId, { projectId: effectiveProjectId, limit: 100 });
    },
    [profileId, effectiveProjectId],
  );

  useScanLiveRefresh(() => refetch(), false);

  const webFindings: Finding[] = useMemo(() => {
    const all = data?.[0] ?? [];
    return all.filter((f) => !f.category || WEB_CATEGORIES.has(f.category) || f.category === "api_security");
  }, [data]);

  return (
    <div className="page-shell">
      <PageHeader
        title="Web Security"
        description="Non-destructive GET-only checks: security headers, cookie flags, CORS/CSP, TLS, and bounded exposed-path probes. Redirects are re-evaluated against scope before following. Scanner output starts unverified — you confirm it in Vulnerabilities."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <ProjectPicker projects={activeProjects} value={effectiveProjectId} onChange={setProjectId} />
            <Button size="sm" onClick={() => setStartOpen(true)} disabled={!effectiveProjectId}>
              <Play className="h-4 w-4" /> Run web assessment
            </Button>
          </div>
        }
      />

      <div className="mb-4 flex flex-wrap gap-2 text-xs text-muted-foreground">
        <span className="flex items-center gap-1.5 rounded-md border px-2.5 py-1.5">
          <VerdictBadge verdict="allow" /> In-scope targets only
        </span>
        <span className="flex items-center gap-1.5 rounded-md border px-2.5 py-1.5">
          <VerdictBadge verdict="deny" /> Deny wins — incl. redirects
        </span>
        <span className="rounded-md border px-2.5 py-1.5">No state-changing requests · rate-limited GETs</span>
        <span className="rounded-md border px-2.5 py-1.5">Evidence redacted (cookies/tokens)</span>
      </div>

      {!profileId ? (
        <EmptyState title="No profile selected" description="Create a profile first." />
      ) : activeProjects.length === 0 ? (
        <EmptyState
          icon={<Shield className="h-8 w-8" aria-hidden />}
          title="No active projects"
          description="Create a project with web scope rules (domains or URLs), then run a Quick Web Assessment."
        />
      ) : error ? (
        <ErrorState error={error} onRetry={() => void refetch()} />
      ) : loading && !data ? (
        <LoadingState label="Loading web findings…" />
      ) : webFindings.length === 0 ? (
        <EmptyState
          icon={<Shield className="h-8 w-8" aria-hidden />}
          title="No web findings yet"
          description="Run a Quick Web Assessment or Standard Domain Assessment. Header/cookie/CORS/CSP/TLS results land here with request/response evidence; template (Nuclei) and ZAP findings appear once those tools run."
          action={
            <Button onClick={() => setStartOpen(true)}>
              <Play className="h-4 w-4" /> Run web assessment
            </Button>
          }
        />
      ) : (
        <div className="rounded-lg border bg-card">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Finding</TableHead>
                <TableHead>Severity</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Source</TableHead>
                <TableHead>Last detected</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {webFindings.map((f) => (
                <TableRow key={f.id} className="cursor-pointer" onClick={() => setPreviewId(f.id)}>
                  <TableCell>
                    <button
                      type="button"
                      className="text-left font-medium text-primary hover:underline"
                      onClick={(e) => { e.stopPropagation(); setPreviewId(f.id); }}
                    >
                      {f.title}
                    </button>
                    {f.location ? (
                      <span className="block max-w-lg truncate font-mono text-xs text-muted-foreground">{f.location}</span>
                    ) : null}
                  </TableCell>
                  <TableCell>
                    <SeverityBadge severity={f.severity} />
                  </TableCell>
                  <TableCell>
                    <Badge variant="outline">{f.status.replace(/_/g, " ")}</Badge>
                  </TableCell>
                  <TableCell className="text-xs text-muted-foreground">{f.category ?? "—"}</TableCell>
                  <TableCell className="text-muted-foreground">{relativeTime(f.lastDetectedAt)}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}

      <FindingPreviewModal
        findingId={previewId}
        open={previewId !== null}
        onOpenChange={(o) => { if (!o) setPreviewId(null); }}
        onChanged={() => void refetch()}
      />

      {profileId && effectiveProjectId ? (
        <StartScanDialog
          open={startOpen}
          onOpenChange={setStartOpen}
          profileId={profileId}
          projectId={effectiveProjectId}
          projectName={project?.name}
          initialStages={["dns_resolve", "http_probe", "web_checks", "tls_inspect"]}
          title="Run web assessment"
          onStarted={() => void refetch()}
        />
      ) : null}
    </div>
  );
}
