import { useMemo, useState } from "react";
import { FileText, Loader2 } from "lucide-react";

import { useApp } from "@/context/AppContext";
import { useToast } from "@/context/ToastContext";
import { useAsync } from "@/lib/hooks";
import * as api from "@/lib/api/client";
import type { Report } from "@/lib/api/types";
import { toApiError } from "@/lib/api/types";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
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
import { EmptyState, ErrorState, LoadingState } from "@/components/patterns/states";
import { formatDateTime } from "@/lib/utils";
import { CopyButton } from "@/components/patterns/CopyButton";

export function ReportsPage() {
  const app = useApp();
  const toast = useToast();
  const profileId = app.activeProfile?.id;
  const activeProjects = useMemo(
    () => app.projects.filter((p) => p.status === "active"),
    [app.projects],
  );
  const [projectId, setProjectId] = useState("");
  const effectiveProjectId = projectId || activeProjects[0]?.id || "";

  const [generateOpen, setGenerateOpen] = useState(false);
  const [previewReport, setPreviewReport] = useState<Report | null>(null);
  const [exportingId, setExportingId] = useState<string | null>(null);

  const { data, error, loading, refetch } = useAsync(
    async () => {
      if (!profileId || !effectiveProjectId) return null;
      return api.listReports(profileId, effectiveProjectId);
    },
    [profileId, effectiveProjectId],
  );

  const reports = data ?? [];

  const handleExport = async (report: Report) => {
    if (!profileId) return;
    setExportingId(report.id);
    try {
      const { save } = await import("@tauri-apps/plugin-dialog");
      const ext = report.format === "html" ? "html" : report.format === "pdf" ? "pdf" : "md";
      const dest = await save({
        defaultPath: `${report.title.replace(/[^a-zA-Z0-9-_]+/g, "-")}.${ext}`,
        filters: [{ name: report.format.toUpperCase(), extensions: [ext] }],
      });
      if (!dest) return;
      await api.exportReport(profileId, report.id, dest);
      toast.success("Report exported", dest);
    } catch (e) {
      toast.error("Export failed", toApiError(e).message);
    } finally {
      setExportingId(null);
    }
  };

  return (
    <div className="page-shell">
      <PageHeader
        title="Reports"
        description="Immutable Markdown/HTML snapshots with scope, tool versions, limitations, findings, and evidence. Later changes never rewrite a generated report. Secrets are redacted by default."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <ProjectPicker projects={activeProjects} value={effectiveProjectId} onChange={setProjectId} />
            <Button size="sm" onClick={() => setGenerateOpen(true)} disabled={!effectiveProjectId}>
              <FileText className="h-4 w-4" /> Generate report
            </Button>
          </div>
        }
      />

      {!profileId ? (
        <EmptyState title="No profile selected" description="Create a profile first." />
      ) : activeProjects.length === 0 ? (
        <EmptyState
          icon={<FileText className="h-8 w-8" aria-hidden />}
          title="No active projects"
          description="Reports are generated per project from its findings, scope, and scan history."
        />
      ) : error ? (
        <ErrorState error={error} onRetry={() => void refetch()} />
      ) : loading && !data ? (
        <LoadingState label="Loading reports…" />
      ) : reports.length === 0 ? (
        <EmptyState
          icon={<FileText className="h-8 w-8" aria-hidden />}
          title="No reports generated yet"
          description="Generate a technical Markdown report for sharing, or HTML for review in a browser. Both pin the scope snapshot and tool versions at generation time."
          action={
            <Button onClick={() => setGenerateOpen(true)}>
              <FileText className="h-4 w-4" /> Generate report
            </Button>
          }
        />
      ) : (
        <div className="space-y-2.5">
          {reports.map((report) => (
            <div key={report.id} className="flex flex-wrap items-center gap-3 rounded-lg border bg-card px-4 py-3">
              <div className="min-w-0 flex-1">
                <p className="flex flex-wrap items-center gap-2 font-medium">
                  <span className="truncate">{report.title}</span>
                  <Badge variant="secondary" className="uppercase">{report.format}</Badge>
                </p>
                <p className="mt-0.5 text-xs text-muted-foreground">
                  Generated {formatDateTime(report.createdAt)}
                  {report.scanId ? <> · scan {report.scanId.slice(0, 8)}…</> : null}
                  {report.artifactPath ? (
                    <> · artifact <span className="font-mono">{report.artifactPath}</span></>
                  ) : (
                    <> · no exported file yet (use Export)</>
                  )}
                </p>
              </div>
              <div className="flex gap-2">
                <Button variant="outline" size="sm" onClick={() => setPreviewReport(report)}>
                  Preview
                </Button>
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={exportingId === report.id}
                  onClick={() => void handleExport(report)}
                >
                  {exportingId === report.id ? <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden /> : null}
                  Export…
                </Button>
              </div>
            </div>
          ))}
        </div>
      )}

      {profileId && effectiveProjectId ? (
        <GenerateReportDialog
          open={generateOpen}
          onOpenChange={setGenerateOpen}
          profileId={profileId}
          projectId={effectiveProjectId}
          onGenerated={async (report) => {
            await refetch();
            setPreviewReport(report);
          }}
        />
      ) : null}

      <Dialog open={previewReport !== null} onOpenChange={(o) => { if (!o) setPreviewReport(null); }}>
        <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-3xl">
          <DialogHeader>
            <DialogTitle>{previewReport?.title ?? "Report"}</DialogTitle>
            <DialogDescription>
              Immutable snapshot generated {previewReport ? formatDateTime(previewReport.createdAt) : ""}. Markdown renders as text; HTML is shown as source-safe preview text.
            </DialogDescription>
          </DialogHeader>
          {previewReport ? (
            <div>
              <div className="mb-1 flex justify-end">
                <CopyButton text={previewReport.contentSnapshot ?? ""} label="Copy report text" />
              </div>
              <pre className="max-h-[60vh] overflow-auto whitespace-pre-wrap break-words rounded bg-muted/60 p-4 font-mono text-xs leading-relaxed">
                {previewReport.contentSnapshot ?? "(no inline content — export the file to view)"}
              </pre>
            </div>
          ) : null}
          <DialogFooter>
            <Button variant="outline" onClick={() => setPreviewReport(null)}>Close</Button>
            {previewReport && profileId ? (
              <Button onClick={() => void handleExport(previewReport)} disabled={exportingId === previewReport.id}>
                {exportingId === previewReport.id ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> : null}
                Export file…
              </Button>
            ) : null}
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

function GenerateReportDialog({
  open,
  onOpenChange,
  profileId,
  projectId,
  onGenerated,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  profileId: string;
  projectId: string;
  onGenerated: (report: Report) => Promise<void>;
}) {
  const toast = useToast();
  const [format, setFormat] = useState("markdown");
  const [title, setTitle] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async () => {
    setBusy(true);
    setError(null);
    try {
      const report = await api.generateReport({
        profileId,
        projectId,
        format,
        title: title.trim() || null,
      });
      toast.success(`Report generated (${format})`);
      onOpenChange(false);
      setTitle("");
      await onGenerated(report);
    } catch (e) {
      setError(toApiError(e).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Generate report</DialogTitle>
          <DialogDescription>
            Technical format: full evidence and remediation. Executive summaries build on the same snapshot in later revisions.
          </DialogDescription>
        </DialogHeader>
        <div className="mt-4 space-y-4">
          <div className="space-y-2">
            <Label htmlFor="report-format">Format</Label>
            <Select value={format} onValueChange={setFormat}>
              <SelectTrigger id="report-format" aria-label="Format">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="markdown">Markdown (.md) — technical</SelectItem>
                <SelectItem value="html">HTML (.html) — browser review</SelectItem>
                <SelectItem value="pdf">PDF (.pdf) — print/share</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <div className="space-y-2">
            <Label htmlFor="report-title">Title (optional)</Label>
            <Input
              id="report-title"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="Auto-generated from project name"
              maxLength={200}
            />
          </div>
          <p className="text-xs text-muted-foreground">
            Includes scope snapshot, findings with evidence, tool versions, and limitations. PDF is generated locally and stored as the report artifact; Markdown/HTML export as text.
          </p>
          {error ? (
            <p className="text-sm text-destructive" role="alert">{error}</p>
          ) : null}
        </div>
        <DialogFooter className="mt-6">
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)} disabled={busy}>
            Cancel
          </Button>
          <Button onClick={() => void handleSubmit()} disabled={busy}>
            {busy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> : null}
            {busy ? "Generating…" : "Generate report"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
