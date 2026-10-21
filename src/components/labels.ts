import type { ProjectStatus, ScopeKind } from "@/lib/api/types";

export const PROJECT_STATUS_LABELS: Record<ProjectStatus, string> = {
  active: "Active",
  archived: "Archived",
};

export const SCOPE_KIND_EXAMPLES: Record<ScopeKind, string> = {
  domain: "example.com",
  hostname: "api.example.com",
  ip_address: "203.0.113.10",
  cidr: "203.0.113.0/24",
  url: "https://app.example.com/api",
  repository: "/home/you/projects/my-app",
};

export const SCAN_STATUS_LABELS: Record<string, string> = {
  draft: "Draft",
  awaiting_confirmation: "Awaiting confirmation",
  queued: "Queued",
  running: "Running",
  cancelling: "Cancelling",
  completed: "Completed",
  completed_with_errors: "Completed with errors",
  failed: "Failed",
  cancelled: "Cancelled",
};
