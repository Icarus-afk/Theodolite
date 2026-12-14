import { describe, expect, it } from "vitest";

import { formatDateTime, initials, relativeTime } from "./utils";

describe("initials", () => {
  it("takes first and last name initials", () => {
    expect(initials("Ana Analyst")).toBe("AA");
    expect(initials("Mary Jane Watson")).toBe("MW");
  });

  it("handles single names and empty strings", () => {
    expect(initials("Ana")).toBe("AN");
    expect(initials("")).toBe("?");
    expect(initials("   ")).toBe("?");
  });
});

describe("formatDateTime", () => {
  it("returns an em dash for nullish values", () => {
    expect(formatDateTime(null)).toBe("—");
    expect(formatDateTime(undefined)).toBe("—");
  });

  it("echoes unparseable strings", () => {
    expect(formatDateTime("not-a-date")).toBe("not-a-date");
  });
});

describe("relativeTime", () => {
  it("returns an em dash for nullish values", () => {
    expect(relativeTime(null)).toBe("—");
  });

  it("describes recent timestamps", () => {
    expect(relativeTime(new Date().toISOString())).toBe("just now");
    const twoHoursAgo = new Date(Date.now() - 2 * 3600_000).toISOString();
    expect(relativeTime(twoHoursAgo)).toBe("2h ago");
  });
});
