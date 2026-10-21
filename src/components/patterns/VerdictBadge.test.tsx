import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { VerdictBadge, verdictLabel } from "./VerdictBadge";

describe("VerdictBadge", () => {
  it("renders a text label for every verdict (never color alone)", () => {
    const cases = [
      ["allow", "Allowed"],
      ["deny", "Denied"],
      ["no_match", "Not in scope"],
      ["invalid_target", "Invalid target"],
    ] as const;
    for (const [verdict, label] of cases) {
      const { unmount } = render(<VerdictBadge verdict={verdict} />);
      expect(screen.getByText(label)).toBeInTheDocument();
      expect(verdictLabel(verdict)).toBe(label);
      unmount();
    }
  });
});
