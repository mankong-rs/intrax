import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ClientOverview } from "./ClientOverview";
import type { ClientStatus } from "@/lib/api";
import { useAppStore } from "@/store/app";

function jsonResponse(body: unknown) {
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: { "content-type": "application/json" },
  });
}

const NOW = Math.floor(Date.now() / 1000);
const LONG = "relay failed: io: peer closed connection without sending TLS close_notify";

const STATUS: ClientStatus = {
  client_id: "pve-gw",
  connection: { state: "connected", session_id: 7, since: NOW },
  heartbeat_rtt_ms: 12,
  reconnect_count: 0,
  server_addr: "112.74.38.191",
  server_port: 7000,
  transport: "tcp",
  server_version: "0.16.2",
  server_platform: "linux",
  protocol_version: "1.4",
  session_id: 7,
  connected_since: NOW,
  uptime_secs: 3600,
  mux: { enabled: false, connections: 0, streams_opened: 0, fallback_total: 0 },
  servers: [],
  failover: { total: 0, last: null },
  failover_history: [],
  tunnels: [],
  events: Array.from({ length: 20 }, (_, i) => {
    const n = 19 - i;
    return {
      ts: NOW - n,
      level: "WARN",
      target: "intrax_control::client",
      message: `event-${n} ${LONG}`,
    };
  }),
};

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  useAppStore.setState({ role: null, meta: null, principal: null });
});

describe("ClientOverview recent events", () => {
  it("caps visible events and keeps the card height bounded", async () => {
    useAppStore.setState({
      role: "client",
      meta: { role: "client", version: "0.16.2" },
      principal: { name: "admin", role: "admin" },
    });
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url === "/api/v1/status") return jsonResponse(STATUS);
      if (url === "/api/v1/system") return jsonResponse({});
      return jsonResponse({});
    });

    const { unmount } = render(<ClientOverview />);
    await screen.findByText("最近事件");
    await waitFor(() => expect(screen.getByText(/^event-0 /)).toBeInTheDocument());

    const list = screen.getByTestId("client-recent-events");
    expect(list).toHaveClass("max-h-56", "overflow-y-auto");
    expect(screen.getByText(/^event-0 /)).toHaveClass("line-clamp-2");
    expect(screen.getByText(/^event-9 /)).toBeInTheDocument();
    expect(screen.queryByText(/^event-10 /)).not.toBeInTheDocument();
    unmount();
  });
});
