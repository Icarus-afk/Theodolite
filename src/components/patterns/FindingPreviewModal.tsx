import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { ExternalLink, History, Loader2, Play } from "lucide-react";

import { useApp } from "@/context/AppContext";
import { useToast } from "@/context/ToastContext";
import * as api from "@/lib/api/client";
import type { Finding, FindingDetail, FindingStatus } from "@/lib/api/types";
import { toApiError } from "@/lib/api/types";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { EvidenceViewer } from "@/components/patterns/EvidenceViewer";
import {
  FindingStatusBadge,
  SeverityBadge,
  findingStatusLabel,
} from "@/components/patterns/SeverityBadge";
import { StartScanDialog } from "@/components/dialogs/StartScanDialog";
import { formatDateTime, relativeTime } from "@/lib/utils";

/**
 * Finding details modal: full detail (fields, remediation, refs, asset,
 * sources, evidence, history) plus triage actions, without leaving the
 * list page. "Open full page" goes to the dedicated finding route.
 */
function retestStagesFor(category: string | null | undefined): string[] {
  switch (category) {
    case "tls":
      return ["tls_inspect"];
    case "template_check":
      return ["http_probe", "template_checks"];
    case "cve_intelligence":
      return ["http_probe", "web_checks"];
    case "cookie_security":
    case "cors":
    case "csp":
    case "web_security":
    case "transport":
    case "information_disclosure":
      return ["http_probe", "web_checks"];
    default:
      return ["dns_resolve", "http_probe", "web_checks", "tls_inspect"];
  }
}

export function FindingPreviewModal({
  findingId,
  open,
  onOpenChange,
  onChanged,
}: {
  findingId: string | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onChanged?: () => void;
}) {
  const app = useApp();
  const toast = useToast();
  const profileId = app.activeProfile?.id;
  const [detail, setDetail] = useState<FindingDetail | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState("");
  const [retestOpen, setRetestOpen] = useState(false);

  useEffect(() => {
    if (!open || !findingId || !profileId) return;
    let cancelled = false;
    (async () => {
      setLoading(true);
      setError(null);
      try {
        const d = await api.getFindingDetail(profileId, findingId);
        if (!cancelled) setDetail(d);
      } catch (e) {
        if (!cancelled) setError(toApiError(e).message);
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [open, findingId, profileId]);

  useEffect(() => {
    if (!open) {
      setDetail(null);
      setNote("");
      setRetestOpen(false);
    }
  }, [open]);

  const finding: Finding | null = detail?.finding ?? null;

  const reload = async () => {
    if (!profileId || !findingId) return;
    try {
      setDetail(await api.getFindingDetail(profileId, findingId));
    } catch {
      /* keep stale detail visible */
    }
  };

  const mutate = async (fn: () => Promise<unknown>, success: string) => {
    setBusy(true);
    try {
      await fn();
      toast.success(success);
      await reload();
      onChanged?.();
    } catch (e) {
      toast.error("Action failed", toApiError(e).message);
    } finally {
      setBusy(false);
    }
  };

  const project = finding
    ? app.projects.find((p) => p.id === finding.projectId)
    : undefined;
  const sources = detail
    ? [...new Set(detail.observations.map((o) => o.source))]
    : [];

  return (
    <>
      <Dialog open={open} onOpenChange={(o) => { if (!o) onOpenChange(false); }}>
        <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-3xl">
          <DialogHeader>
            <DialogTitle className="flex flex-wrap items-center gap-2 pr-6">
              {finding ? (
                <>
                  <SeverityBadge severity={finding.severity} />
                  <FindingStatusBadge status={finding.status} />
                  <span className="min-w-0">{finding.title}</span>
                </>
              ) : (
                "Finding details"
              )}
            </DialogTitle>
            <DialogDescription>
              {finding
                ? `${finding.description ?? "No description."} First seen ${relativeTime(finding.firstDetectedAt)}.`
                : "Loading finding details…"}
            </DialogDescription>
          </DialogHeader>

          {loading && !detail ? (
            <p className="flex items-center gap-2 py-8 text-sm text-muted-foreground" role="status">
              <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> Loading finding…
            </p>
          ) : error ? (
            <p className="py-6 text-sm text-destructive" role="alert">{error}</p>
          ) : detail && finding ? (
            <div className="space-y-5">
              <dl className="grid gap-3 text-sm sm:grid-cols-2">
                <div>
                  <dt className="text-muted-foreground">Severity</dt>
                  <dd className="mt-0.5 flex items-center gap-2">
                    <SeverityBadge severity={finding.severity} />
                    {finding.scannerSeverity ? (
                      <span className="text-xs text-muted-foreground">scanner said: {finding.scannerSeverity}</span>
                    ) : null}
                  </dd>
                </div>
                <div>
                  <dt className="text-muted-foreground">Confidence</dt>
                  <dd className="mt-0.5 capitalize">{finding.confidence}</dd>
                </div>
                <div>
                  <dt className="text-muted-foreground">Location</dt>
                  <dd className="mt-0.5 break-all font-mono text-xs">{finding.location ?? "—"}</dd>
                </div>
                <div>
                  <dt className="text-muted-foreground">Category</dt>
                  <dd className="mt-0.5">{finding.category ?? "—"}</dd>
                </div>
                <div>
                  <dt className="text-muted-foreground">Detection sources</dt>
                  <dd className="mt-0.5 flex flex-wrap gap-1">
                    {sources.map((s) => (
                      <Badge key={s} variant="secondary">{s}</Badge>
                    ))}
                    {sources.length === 0 ? <span>—</span> : null}
                  </dd>
                </div>
                <div>
                  <dt className="text-muted-foreground">Project</dt>
                  <dd className="mt-0.5">{project?.name ?? finding.projectId.slice(0, 8) + "…"}</dd>
                </div>
                <div>
                  <dt className="text-muted-foreground">First detected</dt>
                  <dd className="mt-0.5">{formatDateTime(finding.firstDetectedAt)}</dd>
                </div>
                <div>
                  <dt className="text-muted-foreground">Last detected</dt>
                  <dd className="mt-0.5">{formatDateTime(finding.lastDetectedAt)}</dd>
                </div>
                {finding.fixedAt ? (
                  <div>
                    <dt className="text-muted-foreground">Fixed at</dt>
                    <dd className="mt-0.5">{formatDateTime(finding.fixedAt)}</dd>
                  </div>
                ) : null}
                {finding.reopenedAt ? (
                  <div>
                    <dt className="text-muted-foreground">Reopened at</dt>
                    <dd className="mt-0.5">{formatDateTime(finding.reopenedAt)}</dd>
                  </div>
                ) : null}
              </dl>

              {finding.remediation ? (
                <div className="rounded-md bg-muted/60 px-4 py-3">
                  <h3 className="text-sm font-semibold">Remediation</h3>
                  <p className="mt-1 text-sm">{finding.remediation}</p>
                </div>
              ) : null}

              {finding.externalRefs.length > 0 ? (
                <div>
                  <h3 className="mb-1 text-sm font-semibold">References</h3>
                  <ul className="space-y-1">
                    {finding.externalRefs.map((ref) => (
                      <li key={ref}>
                        <a
                          href={ref}
                          target="_blank"
                          rel="noreferrer"
                          className="flex items-center gap-1 break-all text-sm text-primary hover:underline"
                        >
                          <ExternalLink className="h-3.5 w-3.5 shrink-0" aria-hidden />
                          {ref}
                        </a>
                      </li>
                    ))}
                  </ul>
                </div>
              ) : null}

              {detail.asset ? (
                <p className="text-sm text-muted-foreground">
                  Affected asset:{" "}
                  <Link to="/assets" className="font-mono text-primary hover:underline" onClick={() => onOpenChange(false)}>
                    {detail.asset.canonicalValue}
                  </Link>{" "}
                  ({detail.asset.assetType})
                </p>
              ) : null}

              <section aria-label="Evidence">
                <h3 className="mb-2 text-sm font-semibold">Evidence</h3>
                <EvidenceViewer evidence={detail.evidence} />
              </section>

              <section aria-label="Detection observations">
                <h3 className="mb-2 text-sm font-semibold">
                  Detection observations ({detail.observations.length})
                </h3>
                {detail.observations.length === 0 ? (
                  <p className="text-sm text-muted-foreground">No correlated observations yet.</p>
                ) : (
                  <ul className="divide-y rounded-md border">
                    {detail.observations.slice(0, 10).map((ob) => (
                      <li key={ob.id} className="flex flex-wrap items-center gap-2 px-3 py-2 text-sm">
                        <Badge variant="secondary">{ob.source}</Badge>
                        <span className="text-xs text-muted-foreground">{ob.scannerSeverity ?? "—"}</span>
                        <span className="ml-auto text-xs text-muted-foreground">{relativeTime(ob.observedAt)}</span>
                      </li>
                    ))}
                  </ul>
                )}
                {detail.observations.length > 10 ? (
                  <p className="mt-1 text-xs text-muted-foreground">
                    +{detail.observations.length - 10} more on the full page.
                  </p>
                ) : null}
              </section>

              <section aria-label="Status history">
                <h3 className="mb-2 flex items-center gap-2 text-sm font-semibold">
                  <History className="h-4 w-4" aria-hidden /> Status history
                </h3>
                {detail.statusHistory.length === 0 ? (
                  <p className="text-sm text-muted-foreground">No transitions recorded.</p>
                ) : (
                  <ol className="space-y-2">
                    {detail.statusHistory.slice(0, 8).map((h) => (
                      <li key={h.id} className="text-sm">
                        <span className="flex flex-wrap items-center gap-1.5">
                          {h.fromStatus ? <span className="text-muted-foreground">{findingStatusLabel(h.fromStatus)}</span> : null}
                          <span aria-hidden>→</span>
                          <FindingStatusBadge status={h.toStatus as FindingStatus} />
                          <span className="text-xs text-muted-foreground">{formatDateTime(h.createdAt)}</span>
                        </span>
                        {h.note ? <span className="mt-0.5 block text-xs text-muted-foreground">{h.note}</span> : null}
                      </li>
                    ))}
                  </ol>
                )}
              </section>

              <p className="font-mono text-[11px] text-muted-foreground">
                fingerprint {finding.fingerprint.slice(0, 16)}…
              </p>
            </div>
          ) : null}

          {finding && profileId ? (
            <div className="space-y-3 border-t pt-4" aria-label="Triage">
              <div className="flex flex-wrap gap-2">
                <Button
                  size="sm"
                  disabled={busy || finding.status === "confirmed"}
                  onClick={() => void mutate(() => api.setFindingStatus(profileId, finding.id, "confirmed", "Confirmed by reviewer"), "Finding confirmed")}
                >
                  Confirm
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={busy}
                  onClick={() => void mutate(() => api.setFindingStatus(profileId, finding.id, "false_positive", "Marked false positive"), "Marked false positive")}
                >
                  False positive
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={busy}
                  onClick={() => void mutate(() => api.setFindingStatus(profileId, finding.id, "accepted_risk", "Risk accepted"), "Risk accepted")}
                >
                  Accept risk
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={busy}
                  onClick={() => void mutate(() => api.setFindingStatus(profileId, finding.id, "fixed", "Marked fixed (verify via retest)"), "Marked fixed")}
                >
                  Mark fixed
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={busy || finding.status !== "fixed"}
                  onClick={() => void mutate(() => api.setFindingStatus(profileId, finding.id, "reopened", "Manually reopened"), "Reopened")}
                >
                  Reopen
                </Button>
                <Button size="sm" variant="secondary" disabled={busy} onClick={() => setRetestOpen(true)}>
                  <Play className="h-3.5 w-3.5" aria-hidden /> Retest
                </Button>
              </div>
              <form
                className="flex flex-wrap items-end gap-2"
                onSubmit={(e) => {
                  e.preventDefault();
                  if (!note.trim()) return;
                  void mutate(async () => {
                    await api.addFindingNote(profileId, finding.id, note.trim());
                    setNote("");
                  }, "Note added");
                }}
              >
                <div className="min-w-56 flex-1 space-y-1.5">
                  <Label htmlFor="finding-modal-note">Add note</Label>
                  <Input
                    id="finding-modal-note"
                    value={note}
                    onChange={(e) => setNote(e.target.value)}
                    placeholder="What did you verify, and how?"
                    maxLength={4000}
                  />
                </div>
                <Button type="submit" size="sm" variant="secondary" disabled={busy || !note.trim()}>
                  Add note
                </Button>
              </form>
            </div>
          ) : null}

          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
              Close
            </Button>
            {finding ? (
              <Link to={`/vulnerabilities/${finding.id}`} onClick={() => onOpenChange(false)}>
                <Button size="sm">Open full page</Button>
              </Link>
            ) : null}
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {project && finding ? (
        <StartScanDialog
          open={retestOpen}
          onOpenChange={setRetestOpen}
          profileId={profileId ?? ""}
          projectId={project.id}
          projectName={project.name}
          title="Retest this finding"
          initialStages={retestStagesFor(finding.category)}
          onStarted={() => {
            toast.success("Retest started", "Watch Discovery for stage progress; this finding reopens automatically if re-observed.");
          }}
        />
      ) : null}
    </>
  );
}
