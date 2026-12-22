import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { Metrics } from "./Metrics";

afterEach(() => {
  vi.restoreAllMocks();
  localStorage.clear();
});

describe("Metrics page", () => {
  it("fetches protected metrics with the stored bearer token and refreshes", async () => {
    localStorage.setItem("intrax_token", "panel-token");
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        new Response("intrax_mux_ping_timeout_total 0\n", {
          status: 200,
          headers: { "content-type": "text/plain" },
        }),
      )
      .mockResolvedValueOnce(
        new Response("intrax_mux_ping_timeout_total 1\n", {
          status: 200,
          headers: { "content-type": "text/plain" },
        }),
      );

    const { unmount } = render(<Metrics />);
    expect(await screen.findByTestId("metrics-text")).toHaveTextContent(
      "intrax_mux_ping_timeout_total 0",
    );
    expect(fetchMock).toHaveBeenNthCalledWith(1, "/metrics", {
      headers: { Authorization: "Bearer panel-token" },
    });

    fireEvent.click(screen.getByRole("button", { name: "刷新" }));
    await waitFor(() =>
      expect(screen.getByTestId("metrics-text")).toHaveTextContent(
        "intrax_mux_ping_timeout_total 1",
      ),
    );
    expect(fetchMock).toHaveBeenCalledTimes(2);
    unmount();
  });

  it("shows an error instead of a blank panel when metrics cannot be loaded", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("unauthorized", { status: 401 }));
    render(<Metrics />);
    expect(await screen.findByText("无法读取指标")).toBeInTheDocument();
    expect(screen.getByText("GET /metrics -> 401")).toBeInTheDocument();
  });
});
