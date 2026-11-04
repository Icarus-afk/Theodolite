import { useState } from "react";
import { Download, Loader2, RefreshCw, Trash2, Wrench } from "lucide-react";

import { useApp } from "@/context/AppContext";
import { useToast } from "@/context/ToastContext";
import { useAsync } from "@/lib/hooks";
import * as api from "@/lib/api/client";
import type { ToolExecution, ToolInstallation } from "@/lib/api/types";
import { toApiError } from "@/lib/api/types";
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
import { ConfirmDialog } from "@/components/patterns/ConfirmDialog";
import { EmptyState, ErrorState, LoadingState } from "@/components/patterns/states";
import { relativeTime } from "@/lib/utils";

// Adapters with pinned, checksum-verified managed installs (Rust registry).
const VERIFIED_INSTALL_ADAPTERS = new Set([
  "subfinder",
  "httpx",
  "nuclei",
  "katana",
  "naabu",
  "dnsx",
  "gitleaks",
]);

const MANUAL_INSTALL_HINTS: Record<string, string> = {
  amass: "sudo apt install amass  ·  or see github.com/owasp-amass/amass releases",
  nmap: "sudo apt install nmap  ·  or nmap.org/download",
  zap: "Install OWASP ZAP desktop, then run: zap.sh -daemon -host 127.0.0.1 -port 8090",
  semgrep: "pipx install semgrep  ·  or pip install semgrep",
  trivy: "Install via aquasecurity/trivy releases or your OS package manager.",
  whatweb: "sudo apt install whatweb",
  wafw00f: "pipx install wafw00f  ·  or pip install wafw00f",
  gobuster: "sudo apt install gobuster  ·  or github.com/OJ/gobuster releases",
  testssl: "git clone https://github.com/drwetter/testssl.sh  ·  put testssl.sh on PATH",
};

function statusVariant(status: string): "success" | "destructive" | "warning" | "secondary" {
  if (status === "installed") return "success";
  if (status === "incompatible") return "destructive";
  if (status === "missing") return "warning";
  return "secondary";
}

export function ToolsPage() {
  const app = useApp();
  const toast = useToast();
  const profileId = app.activeProfile?.id;
  const [busyAdapter, setBusyAdapter] = useState<string | null>(null);
  const [pendingRemove, setPendingRemove] = useState<ToolInstallation | null>(null);
  const [showExecutions, setShowExecutions] = useState(false);

  const toolsReq = useAsync(() => api.listTools(), []);
  const execReq = useAsync(
    async () => (showExecutions ? api.listToolExecutions(null, 50) : null),
    [showExecutions],
  );

  const tools = toolsReq.data ?? [];
  const executions: ToolExecution[] = execReq.data ?? [];

  const handleDetect = async () => {
    setBusyAdapter("__detect__");
    try {
      await api.detectTools();
      toast.success("Tool detection refreshed");
      await toolsReq.refetch();
    } catch (e) {
      toast.error("Detection failed", toApiError(e).message);
    } finally {
      setBusyAdapter(null);
    }
  };

  const handleInstall = async (tool: ToolInstallation) => {
    if (!profileId) return;
    setBusyAdapter(tool.adapterId);
    try {
      const installed = await api.installTool(profileId, tool.adapterId);
      toast.success(`${tool.displayName} installed`, installed.version ?? undefined);
      await toolsReq.refetch();
    } catch (e) {
      toast.error(`Install failed for ${tool.displayName}`, toApiError(e).message);
    } finally {
      setBusyAdapter(null);
    }
  };

  const handleRemove = async () => {
    if (!profileId || !pendingRemove) return;
    setBusyAdapter(pendingRemove.adapterId);
    try {
      await api.removeTool(profileId, pendingRemove.adapterId);
      toast.success("Managed tool removed");
      setPendingRemove(null);
      await toolsReq.refetch();
    } catch (e) {
      toast.error("Could not remove tool", toApiError(e).message);
    } finally {
      setBusyAdapter(null);
    }
  };

  return (
    <div className="page-shell">
      <PageHeader
        title="Tool Manager"
        description="External engines behind stable adapters. Theodolite detects what's installed, verifies downloads by checksum before executing anything, and records every run (sanitized argv, exit code, duration). Missing tools degrade stages gracefully — never fabricated results."
        actions={
          <>
            <Button variant="outline" size="sm" onClick={() => setShowExecutions((v) => !v)}>
              {showExecutions ? "Hide executions" : "Show executions"}
            </Button>
            <Button size="sm" onClick={() => void handleDetect()} disabled={busyAdapter === "__detect__"}>
              {busyAdapter === "__detect__" ? (
                <Loader2 className="h-4 w-4 animate-spin" aria-hidden />
              ) : (
                <RefreshCw className="h-4 w-4" aria-hidden />
              )}
              Re-detect
            </Button>
          </>
        }
      />

      {toolsReq.error ? (
        <ErrorState error={toolsReq.error} onRetry={() => void toolsReq.refetch()} />
      ) : toolsReq.loading && !toolsReq.data ? (
        <LoadingState label="Detecting tools…" />
      ) : tools.length === 0 ? (
        <EmptyState
          icon={<Wrench className="h-8 w-8" aria-hidden />}
          title="No tools detected yet"
          description="Detection runs at startup. Click Re-detect to probe PATH and Theodolite's managed tools directory now."
          action={
            <Button onClick={() => void handleDetect()}>
              <RefreshCw className="h-4 w-4" /> Detect tools
            </Button>
          }
        />
      ) : (
        <div className="space-y-5">
          <div className="rounded-lg border bg-card">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Tool</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead>Version</TableHead>
                  <TableHead>Binary</TableHead>
                  <TableHead>Source</TableHead>
                  <TableHead className="text-right">Actions</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {tools.map((tool) => {
                  const canVerifiedInstall =
                    tool.status !== "installed" && VERIFIED_INSTALL_ADAPTERS.has(tool.adapterId);
                  const isManaged = tool.source === "managed";
                  return (
                    <TableRow key={tool.id}>
                      <TableCell>
                        <span className="font-medium">{tool.displayName}</span>
                        <span className="block font-mono text-[11px] text-muted-foreground">{tool.adapterId}</span>
                        {tool.status !== "installed" && MANUAL_INSTALL_HINTS[tool.adapterId] ? (
                          <span className="mt-0.5 block max-w-md text-xs text-muted-foreground">
                            {MANUAL_INSTALL_HINTS[tool.adapterId]}
                          </span>
                        ) : null}
                      </TableCell>
                      <TableCell>
                        <Badge variant={statusVariant(tool.status)}>{tool.status}</Badge>
                      </TableCell>
                      <TableCell className="font-mono text-xs">{tool.version ?? "—"}</TableCell>
                      <TableCell className="max-w-56 truncate font-mono text-xs text-muted-foreground" title={tool.binaryPath ?? undefined}>
                        {tool.binaryPath ?? "—"}
                      </TableCell>
                      <TableCell className="text-xs text-muted-foreground">
                        {tool.source?.replace(/_/g, " ") ?? "—"}
                        {tool.lastCheckedAt ? (
                          <span className="block">checked {relativeTime(tool.lastCheckedAt)}</span>
                        ) : null}
                      </TableCell>
                      <TableCell>
                        <div className="flex items-center justify-end gap-1">
                          {canVerifiedInstall ? (
                            <Button
                              size="sm"
                              variant="secondary"
                              disabled={busyAdapter === tool.adapterId}
                              onClick={() => void handleInstall(tool)}
                            >
                              {busyAdapter === tool.adapterId ? (
                                <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden />
                              ) : (
                                <Download className="h-3.5 w-3.5" aria-hidden />
                              )}
                              Install (verified)
                            </Button>
                          ) : tool.status !== "installed" && MANUAL_INSTALL_HINTS[tool.adapterId] ? (
                            <Button
                              size="sm"
                              variant="outline"
                              onClick={() => {
                                void navigator.clipboard
                                  .writeText(MANUAL_INSTALL_HINTS[tool.adapterId])
                                  .then(() => toast.success("Install command copied", MANUAL_INSTALL_HINTS[tool.adapterId]));
                              }}
                            >
                              <Download className="h-3.5 w-3.5" aria-hidden />
                              Copy install command
                            </Button>
                          ) : null}
                          {isManaged && tool.status === "installed" ? (
                            <Button
                              size="sm"
                              variant="ghost"
                              className="text-destructive hover:text-destructive"
                              disabled={busyAdapter === tool.adapterId}
                              onClick={() => setPendingRemove(tool)}
                            >
                              <Trash2 className="h-3.5 w-3.5" /> Remove
                            </Button>
                          ) : null}
                          {tool.status === "installed" ? (
                            <Badge variant="outline">ready</Badge>
                          ) : null}
                        </div>
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </div>

          <p className="text-xs leading-relaxed text-muted-foreground">
            Verified installs download only pinned vendor releases, check SHA-256 before
            extraction, and never execute an unverified binary. System-installed tools are
            detected on PATH and managed by your OS. ZAP is driven via its local API (Theodolite
            never auto-launches the JVM daemon).
          </p>

          {showExecutions ? (
            <section aria-label="Tool executions">
              <h2 className="mb-2 text-base font-semibold">Recent executions</h2>
              {execReq.loading && !execReq.data ? (
                <LoadingState label="Loading executions…" />
              ) : execReq.error ? (
                <ErrorState error={execReq.error} onRetry={() => void execReq.refetch()} />
              ) : executions.length === 0 ? (
                <p className="rounded-md border border-dashed px-4 py-6 text-center text-sm text-muted-foreground">
                  No tool executions recorded yet. Runs appear here with sanitized argv and exit codes.
                </p>
              ) : (
                <div className="rounded-lg border bg-card">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Tool</TableHead>
                        <TableHead>Exit</TableHead>
                        <TableHead>Duration</TableHead>
                        <TableHead>Command (sanitized)</TableHead>
                        <TableHead>When</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {executions.map((ex) => (
                        <TableRow key={ex.id}>
                          <TableCell className="font-mono text-xs">{ex.adapterId}</TableCell>
                          <TableCell>
                            {ex.exitCode == null ? (
                              <Badge variant="secondary">—</Badge>
                            ) : ex.exitCode === 0 ? (
                              <Badge variant="success">0</Badge>
                            ) : (
                              <Badge variant="destructive">{ex.exitCode}</Badge>
                            )}
                          </TableCell>
                          <TableCell className="text-muted-foreground">
                            {ex.durationMs != null ? `${ex.durationMs} ms` : "—"}
                          </TableCell>
                          <TableCell className="max-w-md truncate font-mono text-[11px] text-muted-foreground" title={ex.commandArgv.join(" ")}>
                            {ex.commandArgv.join(" ")}
                          </TableCell>
                          <TableCell className="text-muted-foreground">{relativeTime(ex.startedAt)}</TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
              )}
            </section>
          ) : null}
        </div>
      )}

      <ConfirmDialog
        open={pendingRemove !== null}
        onOpenChange={(o) => {
          if (!o) setPendingRemove(null);
        }}
        title={`Remove ${pendingRemove?.displayName ?? "tool"}?`}
        description="Deletes the Theodolite-managed binary. System-installed tools cannot be removed from here."
        confirmLabel="Remove tool"
        busy={busyAdapter === pendingRemove?.adapterId}
        onConfirm={handleRemove}
      />
    </div>
  );
}
