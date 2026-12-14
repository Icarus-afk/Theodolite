import { useState } from "react";
import { ChevronDown, ChevronRight, ShieldCheck } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import type { Evidence } from "@/lib/api/types";
import { cn, formatDateTime } from "@/lib/utils";
import { CopyButton } from "./CopyButton";

/**
 * Evidence viewer (PRD §9.3/§11.3). Evidence renders as inert text — never
 * as HTML — because scanner output is untrusted. Secrets were redacted
 * server-side; the badge says so explicitly.
 */
export function EvidenceViewer({ evidence }: { evidence: Evidence[] }) {
  const [openId, setOpenId] = useState<string | null>(null);

  if (evidence.length === 0) {
    return (
      <p className="text-sm text-muted-foreground">
        No evidence attached. Findings from built-in or adapter checks carry
        request/response or scanner evidence here.
      </p>
    );
  }

  return (
    <div className="space-y-2">
      <p className="flex items-center gap-1.5 text-xs text-muted-foreground">
        <ShieldCheck className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" aria-hidden />
        Rendered as plain text. Secrets redacted at collection time.
      </p>
      {evidence.map((ev) => {
        const open = openId === ev.id;
        return (
          <div key={ev.id} className="rounded-md border">
            <button
              type="button"
              className="flex w-full items-center gap-2 px-3 py-2 text-left text-sm hover:bg-accent"
              onClick={() => setOpenId(open ? null : ev.id)}
              aria-expanded={open}
            >
              {open ? (
                <ChevronDown className="h-4 w-4 shrink-0" aria-hidden />
              ) : (
                <ChevronRight className="h-4 w-4 shrink-0" aria-hidden />
              )}
              <span className="font-medium">{ev.evidenceType}</span>
              {ev.sourceAdapter ? <Badge variant="outline">{ev.sourceAdapter}</Badge> : null}
              {ev.contentHash ? (
                <span className="font-mono text-[11px] text-muted-foreground">
                  sha256 {ev.contentHash.slice(0, 12)}…
                </span>
              ) : null}
              <span className="ml-auto text-xs text-muted-foreground">
                {formatDateTime(ev.collectedAt)}
              </span>
            </button>
            {open ? (
              <div className="border-t px-3 py-2">
                <div className="mb-1 flex justify-end">
                  <CopyButton text={ev.content ?? ""} label="Copy evidence" />
                </div>
                <pre
                  className={cn(
                    "max-h-96 overflow-auto whitespace-pre-wrap break-words rounded bg-muted/60 p-3 font-mono text-xs leading-relaxed",
                  )}
                >
                  {ev.content ?? "(binary or stored artifact)"}
                </pre>
                {ev.artifactPath ? (
                  <p className="mt-1 font-mono text-[11px] text-muted-foreground">{ev.artifactPath}</p>
                ) : null}
              </div>
            ) : null}
          </div>
        );
      })}
      <Button
        type="button"
        variant="ghost"
        size="sm"
        onClick={() => setOpenId(evidence[0]?.id ?? null)}
      >
        Expand first evidence
      </Button>
    </div>
  );
}
