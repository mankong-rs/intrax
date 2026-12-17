import { render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { ConnBar } from "./ConnBar";
import { useAppStore } from "@/store/app";
import { useConnectionStore } from "@/store/connection";

beforeEach(() => {
  useAppStore.setState({ role: null });
  useConnectionStore.setState({ connected: false, retryIn: 0, lastError: null });
});

afterEach(() => {
  useAppStore.setState({ role: null });
  useConnectionStore.setState({ connected: false, retryIn: 0, lastError: null });
});

describe("ConnBar", () => {
  it("does not show disconnected bar for client role (REST polling)", () => {
    useAppStore.setState({ role: "client" });
    const { unmount } = render(<ConnBar />);
    expect(screen.queryByRole("status")).toBeNull();
    unmount();
  });

  it("shows server WS disconnect bar with retry countdown", () => {
    useAppStore.setState({ role: "server" });
    useConnectionStore.setState({ connected: false, retryIn: 5 });
    const { unmount } = render(<ConnBar />);
    expect(screen.getByRole("status")).toHaveTextContent("已断开，5s 后重连…");
    unmount();

    useConnectionStore.setState({ connected: true });
    const r2 = render(<ConnBar />);
    expect(screen.queryByRole("status")).toBeNull();
    r2.unmount();
  });
});
