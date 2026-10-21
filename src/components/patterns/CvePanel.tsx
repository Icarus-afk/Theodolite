import { useState } from "react";
import { Loader2, Radar, ShieldAlert } from "lucide-react";

import { useToast } from "@/context/ToastContext";
import * as api from "@/lib/api/client";
import type { CveLookupResult, Technology } from "@/lib/api/types";
import { toApiError } from "@/lib/api/types";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { relativeTime } from "@/lib/utils";

/**
 * CVE intelligence panel: detected technologies + online OSV/NVD lookup.
 * Results become unverified findings (see Vulnerabilities). Offline-safe:
 * failures explain themselves and keep last-known tech list visible.
 */
export function CvePanel({
  profileId,
  projectId,
  technologies,
  lastChecked,
  compact = false,
}: {
  profileId: string;
  projectId: string;
  technologies: Technology[] | null;
  lastChecked?: string | null;
  compact?: boolean;
}) {
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<CveLookupResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const techs = result?.technologies ?? technologies ?? [];

  const handleLookup = async () => {
    setBusy(true);
    setError(null);
    try {
      const out = await api.lookupCves(profileId, projectId);
      setResult(out);
      if (out.findingsCreated > 0 || out.findingsRefreshed > 0) {
        toast.success(
          "CVE lookup complete",
          `${out.findingsCreated} new, ${out.findingsRefreshed} refreshed finding(s) — review them under Vulnerabilities (unverified).`,
        );
      } else {
        toast.success("CVE lookup complete", "No matching advisories for detected versions.");
      }
    } catch (e) {
      setError(toApiError(e).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <section aria-label="CVE intelligence" className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="flex items-center gap-2 text-sm font-semibold">
          <Radar className="h-4 w-4 text-primary" aria-hidden />
          CVE intelligence
          {lastChecked ? (
            <span className="text-xs font-normal text-muted-foreground">
              last checked {relativeTime(lastChecked)}
            </span>
          ) : null}
        </h3>
        <Button size="sm" variant="secondary" onClick={() => void handleLookup()} disabled={busy}>
          {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden /> : <ShieldAlert className="h-3.5 w-3.5" aria-hidden />}
          {busy ? "Checking OSV/NVD…" : "Check for CVEs online"}
        </Button>
      </div>

      <p className="text-xs leading-relaxed text-muted-foreground">
        Matches detected technologies (with versions) against OSV.dev and the NVD CPE
        database. Matches become <strong>unverified</strong> findings linked to assets —
        confirm them after review. Requires internet; offline you keep your last results.
      </p>

      {error ? (
        <p className="rounded-md border border-destructive/40 bg-destructive/5 px-3 py-2 text-sm text-destructive" role="alert">
          {error}
        </p>
      ) : null}

      {result ? (
        <div className="flex flex-wrap gap-2 text-xs" role="status">
          <Badge variant={result.osvAvailable ? "success" : "warning"}>
            OSV {result.osvAvailable ? "reachable" : "unavailable"}
          </Badge>
          <Badge variant={result.nvdAvailable ? "success" : "secondary"}>
            NVD {result.nvdAvailable ? "reachable" : "not queried"}
          </Badge>
          <Badge variant="outline">{result.technologiesChecked} tech(s) checked</Badge>
          <Badge variant="outline">
            {result.findingsCreated} new · {result.findingsRefreshed} refreshed
          </Badge>
          <span className="text-muted-foreground">checked {relativeTime(result.checkedAt)}</span>
        </div>
      ) : null}

      {result?.notes.map((note, i) => (
        <p key={i} className="text-xs text-muted-foreground" role="note">
          {note}
        </p>
      ))}

      {techs.length === 0 ? (
        <p className="rounded-md border border-dashed px-3 py-4 text-center text-sm text-muted-foreground">
          No technologies detected yet. Run Discovery or Web checks — fingerprinting
          (server, PHP, WordPress, jQuery, Next.js, …) populates this list.
        </p>
      ) : (
        <ul className="divide-y rounded-md border">
          {techs.slice(0, compact ? 8 : 30).map((t) => (
            <li key={t.slug} className="flex flex-wrap items-center gap-2 px-3 py-2 text-sm">
              <span className="font-medium">
                {t.name}
                {t.version ? <span className="font-mono text-xs text-muted-foreground"> {t.version}</span> : null}
              </span>
              <Badge variant="outline" className="text-[10px]">{t.category}</Badge>
              <Badge variant="secondary" className="text-[10px]">{t.confidence}%</Badge>
              {t.ecosystem ? (
                <span className="font-mono text-[11px] text-muted-foreground">
                  {t.ecosystem}
                  {t.package ? ` · ${t.package}` : ""}
                </span>
              ) : null}
              {t.cpe ? <span className="max-w-full truncate font-mono text-[10px] text-muted-foreground" title={t.cpe}>{t.cpe}</span> : null}
              <span className="basis-full text-[11px] text-muted-foreground">{t.evidence[0] ?? ""}</span>
            </li>
          ))}
          {techs.length > (compact ? 8 : 30) ? (
            <li className="px-3 py-2 text-xs text-muted-foreground">
              +{techs.length - (compact ? 8 : 30)} more detected technologies
            </li>
          ) : null}
        </ul>
      )}
    </section>
  );
}
