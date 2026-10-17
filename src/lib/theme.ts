/**
 * Theme handling (PRD 9.4): light, dark, system. The *persisted preference*
 * lives in the Rust settings store; the *applied* theme is a `dark` class on
 * <html>. index.html applies the cached preference before first paint to
 * avoid a flash; this module keeps everything consistent afterwards.
 */
import type { ThemePreference } from "./api/types";

const STORAGE_KEY = "theodolite-theme";

export function systemPrefersDark(): boolean {
  return window.matchMedia("(prefers-color-scheme: dark)").matches;
}

export function resolveTheme(pref: ThemePreference): "light" | "dark" {
  if (pref === "system") return systemPrefersDark() ? "dark" : "light";
  return pref;
}

export function applyTheme(pref: ThemePreference) {
  const resolved = resolveTheme(pref);
  document.documentElement.classList.toggle("dark", resolved === "dark");
  try {
    localStorage.setItem(STORAGE_KEY, resolved);
  } catch {
    /* storage unavailable (e.g. sandboxed preview) - theme still applies */
  }
}

export function readCachedTheme(): ThemePreference {
  try {
    const v = localStorage.getItem(STORAGE_KEY);
    if (v === "light" || v === "dark") return v;
  } catch {
    /* ignore */
  }
  return "system";
}

/** Subscribe to OS theme changes; returns an unsubscribe function. */
export function onSystemThemeChange(cb: () => void): () => void {
  const mq = window.matchMedia("(prefers-color-scheme: dark)");
  mq.addEventListener("change", cb);
  return () => mq.removeEventListener("change", cb);
}
