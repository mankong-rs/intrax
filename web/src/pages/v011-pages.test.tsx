import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AcmeCard, Http3Card } from "@/components/system-panels";
import { Inspector } from "./Inspector";
import { Tunnels } from "./Tunnels";
import { ClientTunnels } from "./client/ClientTunnels";
import { useAppStore } from "@/store/app";

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

afterEach(() => {
  vi.restoreAllMocks();
  useAppStore.setState({ role: null, meta: null, principal: null });
});

describe("v0.11 ACME card", () => {
  it("shows dns-01 challenge and hook configuration", async () => {
    render(
      <AcmeCard
        acme={{
          enabled: true,
          domains: ["example.com", "*.example.com"],
          directory_url: "https://acme.example/directory",
          renew_before_days: 30,
          check_interval_secs: 3600,
          timeout_secs: 120,
          eab_enabled: false,
          challenge: "dns-01",
          dns_hook_configured: true,
          renewals_success_total: 1,
          renewals_failure_total: 0,
        }}
      />,
    );
    expect(screen.getByText("dns-01")).toBeInTheDocument();
    expect(screen.getByText("dns hook")).toBeInTheDocument();
    expect(screen.getByText(/dns hook configured/)).toBeInTheDocument();
  });
});

describe("v0.11 Tunnels group and members", () => {
  it("shows group badge, health summary and member sheet", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      if (String(input).startsWith("/api/v1/lb/events")) {
        return jsonResponse([
          {
            at: 1001,
            tunnel: "http:app.example.com",
            group: "web",
            owner: "session-2",
            client_id: "edge-b",
            from: "unhealthy",
            to: "healthy",
            reason: null,
            source: "probe",
            consecutive_failures: 0,
            members_total: 2,
            members_healthy: 2,
          },
          {
            at: 1002,
            tunnel: "http:other.example.com",
            owner: "session-9",
            from: "healthy",
            to: "unhealthy",
            reason: "other tunnel event",
            source: "passive",
            consecutive_failures: 1,
            members_total: 1,
            members_healthy: 0,
          },
        ]);
      }
      if (String(input) === "/api/v1/tunnels") {
        return jsonResponse([
          {
            id: "http:app.example.com",
            tunnel_type: "http",
            public_port: null,
            domain: "app.example.com",
            group: "web",
            member_count: 2,
            healthy_members: 1,
            members: [
              {
                owner: "session-1",
                client_id: "edge-a",
                active_flows: 3,
                health: {
                  status: "healthy",
                  consecutive_failures: 0,
                  last_success_at: 1000,
                },
              },
              {
                owner: "session-2",
                client_id: "edge-b",
                active_flows: 0,
                health: {
                  status: "unhealthy",
                  consecutive_failures: 3,
                  last_error: "health probe failed",
                  unhealthy_until: 2000,
                },
              },
            ],
            local_host: "127.0.0.1",
            local_port: 8080,
            tls_terminate: false,
            owner: "session-1",
            client_id: "edge-a",
            active_flows: 3,
            total_flows: 5,
            bytes_egress: 100,
            bytes_ingress: 200,
            errors: 0,
            daily_quota: 0,
            used_today: 0,
            remaining: 0,
            limited: false,
          },
        ]);
      }
      return jsonResponse({});
    });
    const { unmount } = render(<Tunnels />);
    expect(await screen.findByText("web")).toBeInTheDocument();
    const summary = await screen.findByRole("button", { name: "1/2 healthy" });
    fireEvent.click(summary);
    expect(await screen.findByText("成员与健康状态")).toBeInTheDocument();
    expect(screen.getAllByText(/edge-a/).length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText(/edge-b/).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText(/health probe failed/)).toBeInTheDocument();
    expect(screen.getByText("unhealthy")).toBeInTheDocument();
    // v0.12：成员 Sheet 显示最近健康转换（按当前隧道过滤）
    expect(await screen.findByText("最近健康转换")).toBeInTheDocument();
    expect(await screen.findByText("unhealthy → healthy")).toBeInTheDocument();
    expect(screen.queryByText("other tunnel event")).not.toBeInTheDocument();
    unmount();
  });
});

describe("v0.11 Inspector trace, server export and live stream", () => {
  const event = {
    id: 7,
    ts: 100,
    request_id: "req-7",
    tunnel: "https:app.example.com",
    scheme: "https",
    method: "GET",
    host: "app.example.com",
    path: "/hello",
    query_stripped: true,
    status: 200,
    status_class: "2xx",
    decision: "allow",
    client_ip: "127.0.0.1",
    latency_ms: 4,
    request_bytes: 10,
    response_bytes: 20,
    error: null,
    protocol: "h2",
    trace_id: "4bf92f3577b34da6a3ce929d0e0e4736",
  };

  it("filters by trace_id and uses server export endpoint", async () => {
    useAppStore.setState({
      role: "server",
      principal: { name: "admin", role: "admin" },
    });
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.startsWith("/api/v1/inspector/events")) {
        return jsonResponse({
          enabled: true,
          max_events: 500,
          stored_events: 1,
          evicted_total: 0,
          events: [event],
        });
      }
      if (url.startsWith("/api/v1/inspector/export")) {
        return new Response("id,ts\n7,100\n", {
          status: 200,
          headers: { "content-type": "text/csv; charset=utf-8" },
        });
      }
      return jsonResponse({});
    });
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    const { unmount } = render(<Inspector />);
    expect(await screen.findByText("app.example.com/hello")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("trace_id"), {
      target: { value: "4bf92f3577b34da6a3ce929d0e0e4736" },
    });
    await waitFor(() =>
      expect(
        fetchMock.mock.calls.some(([input]) =>
          String(input).includes("trace_id=4bf92f3577b34da6a3ce929d0e0e4736"),
        ),
      ).toBe(true),
    );
    fireEvent.click(screen.getByRole("button", { name: "服务端导出 CSV" }));
    await waitFor(() =>
      expect(
        fetchMock.mock.calls.some(([input]) => {
          const url = String(input);
          return (
            url.startsWith("/api/v1/inspector/export") &&
            url.includes("format=csv") &&
            url.includes("trace_id=4bf92f3577b34da6a3ce929d0e0e4736")
          );
        }),
      ).toBe(true),
    );
    await waitFor(() => expect(clickSpy).toHaveBeenCalled());
    unmount();
  });

  it("streams live events over SSE when toggled", async () => {
    useAppStore.setState({
      role: "server",
      principal: { name: "viewer", role: "viewer" },
    });
    const liveEvent = {
      ...event,
      id: 99,
      request_id: "live-req-99",
      path: "/live",
    };
    const fetchMock2 = vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.startsWith("/api/v1/inspector/stream")) {
        const encoder = new TextEncoder();
        let sent = false;
        const payload = encoder.encode(
          `id: 99\nevent: request\ndata: ${JSON.stringify(liveEvent)}\n\n`,
        );
        return {
          status: 200,
          ok: true,
          body: {
            getReader() {
              return {
                async read() {
                  if (!sent) {
                    sent = true;
                    return { done: false, value: payload };
                  }
                  return { done: true, value: undefined };
                },
              };
            },
          },
        } as unknown as Response;
      }
      if (url.startsWith("/api/v1/inspector/events")) {
        return jsonResponse({
          enabled: true,
          max_events: 500,
          stored_events: 1,
          evicted_total: 0,
          events: [event],
        });
      }
      return jsonResponse({});
    });
    const { unmount } = render(<Inspector />);
    expect(await screen.findByText("https:app.example.com")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("checkbox"));
    await waitFor(() =>
      expect(
        fetchMock2.mock.calls.some(([input]) =>
          String(input).startsWith("/api/v1/inspector/stream"),
        ),
      ).toBe(true),
    );
    expect(await screen.findByText("app.example.com/live")).toBeInTheDocument();
    unmount();
  });
});

describe("v0.11 ClientTunnels group field", () => {
  it("submits group when creating a tunnel", async () => {
    useAppStore.setState({
      role: "client",
      principal: { name: "admin", role: "admin" },
    });
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      if (String(input) === "/api/v1/tunnels" && init?.method === "POST") {
        return new Response(null, { status: 204 });
      }
      return jsonResponse([]);
    });
    const { unmount } = render(<ClientTunnels />);
    fireEvent.click(await screen.findByRole("button", { name: "新增隧道" }));
    fireEvent.change(screen.getByLabelText("local_port"), { target: { value: "8080" } });
    fireEvent.change(screen.getByLabelText("public_port"), { target: { value: "18080" } });
    fireEvent.change(screen.getByLabelText("group"), { target: { value: "web" } });
    fireEvent.click(screen.getByRole("button", { name: "保存" }));
    await waitFor(() => {
      const call = fetchMock.mock.calls.find(
        ([input, init]) => String(input) === "/api/v1/tunnels" && init?.method === "POST",
      );
      expect(call).toBeTruthy();
      expect(JSON.parse(String((call![1] as RequestInit).body))).toMatchObject({
        type: "tcp",
        local_port: 8080,
        public_port: 18080,
        group: "web",
      });
    });
    unmount();
  });
});
describe("v0.13 HTTP/3 card", () => {
  it("shows enabled listening status and counters", () => {
    render(
      <Http3Card
        http3={{
          enabled: true,
          listening: true,
          port: 8443,
          max_concurrent_streams: 128,
          max_connections: 1024,
          idle_timeout_secs: 30,
          advertise_alt_svc: true,
          active_connections: 2,
          active_streams: 3,
          total_connections: 9,
          rejected_connections: 1,
          handshake_failures: 2,
        }}
      />,
    );
    expect(screen.getByText("HTTP/3")).toBeInTheDocument();
    expect(screen.getAllByText("listening").length).toBeGreaterThan(0);
    expect(screen.getByText("8443")).toBeInTheDocument();
    expect(screen.getByText("rejected connections")).toBeInTheDocument();
  });

  it("shows disabled and old-backend states", () => {
    const { rerender } = render(
      <Http3Card
        http3={{
          enabled: false,
          listening: false,
          port: 443,
          max_concurrent_streams: 128,
          max_connections: 1024,
          idle_timeout_secs: 30,
          advertise_alt_svc: true,
          active_connections: 0,
          active_streams: 0,
          total_connections: 0,
          rejected_connections: 0,
          handshake_failures: 0,
        }}
      />,
    );
    expect(screen.getByText("disabled")).toBeInTheDocument();
    rerender(<Http3Card http3={null} />);
    expect(screen.getByText(/当前后端未提供 HTTP\/3 状态/)).toBeInTheDocument();
  });
});
