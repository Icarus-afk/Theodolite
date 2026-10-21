import { Badge } from "@/components/ui/badge";
import type { FindingStatus, Severity } from "@/lib/api/types";

const SEVERITY_LABELS: Record<Severity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  informational: "Info",
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  const variant =
    severity === "informational" ? "info" : severity;
  return (
    <Badge variant={variant} className="capitalize">
      {SEVERITY_LABELS[severity]}
    </Badge>
  );
}

const STATUS_LABELS: Record<FindingStatus, string> = {
  new: "New",
  confirmed: "Confirmed",
  false_positive: "False positive",
  accepted_risk: "Accepted risk",
  fixed: "Fixed",
  reopened: "Reopened",
};

export const FINDING_STATUSES: FindingStatus[] = [
  "new",
  "confirmed",
  "false_positive",
  "accepted_risk",
  "fixed",
  "reopened",
];

export function findingStatusLabel(status: string): string {
  return STATUS_LABELS[status as FindingStatus] ?? status;
}

export function FindingStatusBadge({ status }: { status: FindingStatus }) {
  const variant =
    status === "confirmed"
      ? "destructive"
      : status === "fixed"
        ? "success"
        : status === "reopened"
          ? "warning"
          : status === "false_positive" || status === "accepted_risk"
            ? "secondary"
            : "outline";
  return <Badge variant={variant}>{STATUS_LABELS[status]}</Badge>;
}
