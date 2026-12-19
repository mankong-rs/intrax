import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";
import { useAppStore } from "@/store/app";

beforeEach(() => {
  localStorage.clear();
  useAppStore.setState({ role: "unknown", meta: null, principal: null });
});

afterEach(() => {
  vi.restoreAllMocks();
  useAppStore.setState({ role: null, meta: null, principal: null });
});

describe("App token bootstrap", () => {
  it("lets the user save a token and retries meta when unauthorized", async () => {
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValue(new Response("", { status: 401 }));
    render(<App />);

    expect(screen.getByText("无法连接面板 API")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Token"), { target: { value: " secret-token " } });
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "保存并重试" }));
    });

    await waitFor(() => {
      expect(localStorage.getItem("intrax_token")).toBe("secret-token");
      expect(fetchMock).toHaveBeenCalledWith("/api/v1/meta", {
        headers: { Authorization: "Bearer secret-token" },
      });
    });
    expect(screen.getByLabelText("Token")).toBeInTheDocument();
    await waitFor(() => expect(screen.getByRole("button", { name: "保存并重试" })).toBeEnabled());
  });
});
