import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { SidebarProvider } from "@/components/ui/sidebar";
import { useI18nStore } from "@/i18n";
import { useAppStore } from "@/store/app";
import { useConnectionStore } from "@/store/connection";
import { SiteHeader } from "./site-header";

afterEach(() => {
  useI18nStore.getState().setLocale("zh-CN");
  useAppStore.setState({ role: null, meta: null, principal: null });
  useConnectionStore.setState({ connected: false, retryIn: 0, lastError: null });
});

describe("SiteHeader language switch", () => {
  it("switches between Simplified Chinese and English and persists locale", async () => {
    useAppStore.setState({ role: "server", meta: null, principal: null });
    useConnectionStore.setState({ connected: true, retryIn: 0, lastError: null });
    const { unmount } = render(
      <SidebarProvider>
        <SiteHeader title="总览" />
      </SidebarProvider>,
    );
    expect(screen.getByText("实时")).toBeInTheDocument();

    const trigger = screen.getByRole("button", { name: "切换语言" });
    fireEvent.pointerDown(trigger, { button: 0, ctrlKey: false, pointerType: "mouse" });
    fireEvent.click(await screen.findByRole("menuitemradio", { name: "English" }));
    await waitFor(() => expect(screen.getByText("Live")).toBeInTheDocument());
    expect(screen.getByRole("button", { name: "Switch language" })).toBeInTheDocument();
    expect(document.documentElement.lang).toBe("en");
    expect(localStorage.getItem("intrax_locale")).toBe("en");

    const triggerEn = screen.getByRole("button", { name: "Switch language" });
    fireEvent.pointerDown(triggerEn, { button: 0, ctrlKey: false, pointerType: "mouse" });
    fireEvent.click(await screen.findByRole("menuitemradio", { name: "简体中文" }));
    await waitFor(() => expect(screen.getByText("实时")).toBeInTheDocument());
    expect(screen.getByRole("button", { name: "切换语言" })).toBeInTheDocument();
    expect(document.documentElement.lang).toBe("zh-CN");
    expect(localStorage.getItem("intrax_locale")).toBe("zh-CN");
    unmount();
  });
});
