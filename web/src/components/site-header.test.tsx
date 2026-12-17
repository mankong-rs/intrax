import { fireEvent, render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it } from "vitest";
import { SidebarProvider } from "@/components/ui/sidebar";
import { useThemeStore } from "@/store/theme";
import { SiteHeader } from "./site-header";

beforeEach(() => {
  localStorage.clear();
  document.cookie = "sidebar_state=; max-age=0; path=/";
  document.documentElement.classList.remove("dark");
  document.documentElement.style.colorScheme = "";
  useThemeStore.setState({ theme: "light" });
});

describe("SiteHeader theme switch", () => {
  it("toggles theme from the header button", () => {
    const { unmount } = render(
      <SidebarProvider>
        <SiteHeader title="Overview" />
      </SidebarProvider>,
    );
    const btn = screen.getByRole("button", { name: "切换到暗色主题" });
    fireEvent.click(btn);
    expect(useThemeStore.getState().theme).toBe("dark");
    expect(localStorage.getItem("intrax_theme")).toBe("dark");
    expect(document.documentElement.classList.contains("dark")).toBe(true);
    const btn2 = screen.getByRole("button", { name: "切换到亮色主题" });
    fireEvent.click(btn2);
    expect(useThemeStore.getState().theme).toBe("light");
    expect(document.documentElement.classList.contains("dark")).toBe(false);
    unmount();
  });
});
