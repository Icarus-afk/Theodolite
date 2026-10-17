import { describe, expect, it } from "vitest";

import { ApiClientError, toApiError } from "./types";

describe("toApiError", () => {
  it("passes through structured Rust errors", () => {
    const err = { code: "not_found", message: "project not found: x" };
    expect(toApiError(err)).toEqual(err);
  });

  it("preserves details when present", () => {
    const err = { code: "validation_error", message: "bad", details: "field: name" };
    expect(toApiError(err).details).toBe("field: name");
  });

  it("wraps ApiClientError instances", () => {
    const err = new ApiClientError({ code: "conflict", message: "duplicate" });
    expect(toApiError(err)).toEqual({ code: "conflict", message: "duplicate" });
  });

  it("wraps plain Errors as internal_error", () => {
    expect(toApiError(new Error("boom"))).toEqual({
      code: "internal_error",
      message: "boom",
    });
  });

  it("wraps unknown values as internal_error", () => {
    expect(toApiError("string failure").code).toBe("internal_error");
    expect(toApiError(null).code).toBe("internal_error");
  });

  it("rejects objects missing code/message strings", () => {
    expect(toApiError({ code: 42 } as unknown).code).toBe("internal_error");
  });
});
