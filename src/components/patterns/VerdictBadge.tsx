import { Badge } from "@/components/ui/badge";
import type { ScopeVerdict } from "@/lib/api/types";
import { cn } from "@/lib/utils";

/**
 * Scope verdict display. Each verdict pairs an icon-ish glyph + text label
 * with color so meaning never depends on color alone (PRD 9.5).
 */
const VERDICT_META: Record<
  ScopeVerdict,
  { label: string; glyph: string; variant: "success" | "destructive" | "secondary" | "warning" }
> = {
  allow: { label: "Allowed", glyph: "✓", variant: "success" },
  deny: { label: "Denied", glyph: "✕", variant: "destructive" },
  no_match: { label: "Not in scope", glyph: "—", variant: "secondary" },
  invalid_target: { label: "Invalid target", glyph: "?", variant: "warning" },
};

export function verdictLabel(verdict: ScopeVerdict): string {
  return VERDICT_META[verdict].label;
}

export function VerdictBadge({
  verdict,
  className,
}: {
  verdict: ScopeVerdict;
  className?: string;
}) {
  const meta = VERDICT_META[verdict];
  return (
    <Badge variant={meta.variant} className={cn("gap-1.5", className)}>
      <span aria-hidden="true" className="font-bold">
        {meta.glyph}
      </span>
      {meta.label}
    </Badge>
  );
}
