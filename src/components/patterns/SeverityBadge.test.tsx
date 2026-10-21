import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { FindingStatusBadge, SeverityBadge, findingStatusLabel } from "./SeverityBadge";

describe("SeverityBadge", () => {
  it("renders text labels for every severity (never color alone)", () => {
    const cases = [
      ["critical", "Critical"],
      ["high", "High"],
      ["medium", "Medium"],
      ["low", "Low"],
      ["informational", "Info"],
    ] as const;
    for (const [severity, label] of cases) {
      const { unmount } = render(<SeverityBadge severity={severity} />);
      expect(screen.getByText(label)).toBeInTheDocument();
      unmount();
    }
  });
});

describe("FindingStatusBadge", () => {
  it("renders triage labels", () => {
    const { unmount } = render(<FindingStatusBadge status="confirmed" />);
    expect(screen.getByText("Confirmed")).toBeInTheDocument();
    unmount();
    expect(findingStatusLabel("false_positive")).toBe("False positive");
    expect(findingStatusLabel("accepted_risk")).toBe("Accepted risk");
  });
});
