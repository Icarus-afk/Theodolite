import { describe, expect, it, vi } from "vitest";

import { applyTheme, readCachedTheme, resolveTheme } from "./theme";

function mockSystemDark(dark: boolean) {
  vi.stubGlobal("matchMedia", (query: string) => ({
    matches: dark,
    media: query,
    onchange: null,
    addEventListener: () => {},
    removeEventListener: () => {},
    addListener: () => {},
    removeListener: () => {},
    dispatchEvent: () => false,
  }));
}

describe("resolveTheme", () => {
  it("respects explicit light/dark regardless of system", () => {
    mockSystemDark(true);
    expect(resolveTheme("light")).toBe("light");
    expect(resolveTheme("dark")).toBe("dark");
  });

  it("follows the system preference for 'system'", () => {
    mockSystemDark(true);
    expect(resolveTheme("system")).toBe("dark");
    mockSystemDark(false);
    expect(resolveTheme("system")).toBe("light");
  });
});

describe("applyTheme", () => {
  it("toggles the dark class and caches the resolved value", () => {
    mockSystemDark(false);
    applyTheme("dark");
    expect(document.documentElement.classList.contains("dark")).toBe(true);
    expect(localStorage.getItem("theodolite-theme")).toBe("dark");
    applyTheme("light");
    expect(document.documentElement.classList.contains("dark")).toBe(false);
    expect(localStorage.getItem("theodolite-theme")).toBe("light");
  });
});

describe("readCachedTheme", () => {
  it("defaults to system when nothing is cached", () => {
    localStorage.clear();
    expect(readCachedTheme()).toBe("system");
  });

  it("returns a cached explicit preference", () => {
    localStorage.setItem("theodolite-theme", "dark");
    expect(readCachedTheme()).toBe("dark");
  });
});
