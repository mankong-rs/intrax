import { beforeEach, describe, expect, it } from "vitest";
import { applyTheme, initTheme, useThemeStore } from "./theme";

beforeEach(() => {
  localStorage.clear();
  document.documentElement.classList.remove("dark");
  document.documentElement.style.colorScheme = "";
  useThemeStore.setState({ theme: "light" });
});

describe("theme store", () => {
  it("toggles light/dark, persists and updates <html>", () => {
    const store = useThemeStore.getState();
    expect(store.theme).toBe("light");

    store.setTheme("dark");
    expect(useThemeStore.getState().theme).toBe("dark");
    expect(localStorage.getItem("intrax_theme")).toBe("dark");
    expect(document.documentElement.classList.contains("dark")).toBe(true);
    expect(document.documentElement.style.colorScheme).toBe("dark");

    useThemeStore.getState().toggleTheme();
    expect(useThemeStore.getState().theme).toBe("light");
    expect(localStorage.getItem("intrax_theme")).toBe("light");
    expect(document.documentElement.classList.contains("dark")).toBe(false);
  });

  it("applies current theme on init", () => {
    useThemeStore.setState({ theme: "dark" });
    initTheme();
    expect(document.documentElement.classList.contains("dark")).toBe(true);
    applyTheme("light");
    expect(document.documentElement.classList.contains("dark")).toBe(false);
  });
});
