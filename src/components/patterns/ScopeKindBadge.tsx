import { Badge } from "@/components/ui/badge";
import type { RuleEffect, ScopeKind } from "@/lib/api/types";

export const SCOPE_KIND_LABELS: Record<ScopeKind, string> = {
  domain: "Domain",
  hostname: "Hostname",
  ip_address: "IP address",
  cidr: "CIDR range",
  url: "URL",
  repository: "Repository",
};

export const SCOPE_KIND_HINTS: Record<ScopeKind, string> = {
  domain: "Covers the domain and all subdomains, e.g. example.com",
  hostname: "Matches one exact host only, e.g. api.example.com",
  ip_address: "A single IPv4 or IPv6 address",
  cidr: "An IP range, e.g. 10.0.0.0/24 (broad ranges are rejected)",
  url: "An http(s) URL; a path restricts matching to that prefix",
  repository: "A local path or git URL you are authorized to scan",
};

export function ScopeKindBadge({ kind }: { kind: ScopeKind }) {
  return <Badge variant="secondary">{SCOPE_KIND_LABELS[kind]}</Badge>;
}

export function EffectBadge({ effect }: { effect: RuleEffect }) {
  return effect === "allow" ? (
    <Badge variant="success">Allow</Badge>
  ) : (
    <Badge variant="destructive">Deny</Badge>
  );
}
