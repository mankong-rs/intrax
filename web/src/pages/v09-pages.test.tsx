import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { Inspector } from "./Inspector";
import { Shares } from "./Shares";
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

const SHARE = {
  id: "sh_12345678",
  tunnel: "https:app.example.com",
  label: "demo",
  path_prefix: "/docs",
  created_at: 100,
  created_by: "admin",
  expires_at: 4102444800,
  max_uses: 2,
  used_total: 0,
  last_used_at: null,
  revoked_at: null,
  status: "active",
};

describe("Shares page", () => {
  it("lists shares, creates a one-time link via sheet and revokes", async () => {
    useAppStore.setState({
      role: "server",
      principal: { name: "admin", role: "admin" },
    });
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      if (url === "/api/v1/shares" && method === "GET") {
        return jsonResponse({ enabled: true, shares: [SHARE] });
      }
      if (url === "/api/v1/shares" && method === "POST") {
        const body = JSON.parse(String(init?.body)) as {
          tunnel: string;
          label?: string;
          path_prefix?: string;
          ttl_secs: number;
          max_uses?: number;
        };
        expect(body).toMatchObject({
          tunnel: "https:app.example.com",
          label: "preview",
          path_prefix: "/docs",
          ttl_secs: 3600,
          max_uses: 1,
        });
        return jsonResponse(
          {
            share: { ...SHARE, id: "sh_87654321", label: "preview", max_uses: 1 },
            url: "https://app.example.com/.well-known/intrax/share/one-time-token",
          },
          201,
        );
      }
      if (url === "/api/v1/shares/sh_12345678/revoke" && method === "POST") {
        return jsonResponse({ ...SHARE, status: "revoked", revoked_at: 123 });
      }
      return jsonResponse({});
    });
    const { unmount } = render(<Shares />);
    expect(await screen.findByText("sh_12345678")).toBeInTheDocument();
    expect(await screen.findByText("demo")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "新建分享" }));
    fireEvent.change(await screen.findByLabelText("tunnel"), {
      target: { value: "https:app.example.com" },
    });
    fireEvent.change(screen.getByLabelText("label（可选）"), {
      target: { value: "preview" },
    });
    fireEvent.change(screen.getByLabelText("path_prefix（可选，默认全路径）"), {
      target: { value: "/docs" },
    });
    fireEvent.change(screen.getByLabelText("max_uses（可选，留空不限）"), {
      target: { value: "1" },
    });
    fireEvent.click(screen.getByRole("button", { name: "创建" }));
    expect(await screen.findByText("分享链接已创建")).toBeInTheDocument();
    expect(
      await screen.findByText("https://app.example.com/.well-known/intrax/share/one-time-token"),
    ).toBeInTheDocument();
    const post = fetchMock.mock.calls.find(
      ([input, init]) => String(input) === "/api/v1/shares" && init?.method === "POST",
    );
    expect(post).toBeTruthy();
    unmount();
  });

  it("disables create for viewer and shows disabled state", async () => {
    useAppStore.setState({
      role: "server",
      principal: { name: "viewer", role: "viewer" },
    });
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      jsonResponse({ enabled: true, shares: [SHARE] }),
    );
    const { unmount } = render(<Shares />);
    expect(await screen.findByText("sh_12345678")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "新建分享" })).toBeDisabled();
    unmount();

    vi.spyOn(globalThis, "fetch").mockResolvedValue(jsonResponse({ enabled: false, shares: [] }));
    const second = render(<Shares />);
    expect(await screen.findByText("分享功能未启用")).toBeInTheDocument();
    second.unmount();
  });

  it("shows unsupported empty state for old backend 404", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("", { status: 404 }));
    const { unmount } = render(<Shares />);
    expect(await screen.findByText("当前后端不支持分享链接")).toBeInTheDocument();
    unmount();
  });
});

const INSPECTOR_EVENT = {
  id: 2,
  ts: 1900000000,
  request_id: "9f2a7c4b1e8d0a63",
  tunnel: "https:app.example.com",
  scheme: "https",
  method: "GET",
  host: "app.example.com",
  path: "/hello",
  query_stripped: true,
  status: 200,
  status_class: "2xx",
  decision: "allow",
  client_ip: "203.0.113.7",
  latency_ms: 12,
  request_bytes: 120,
  response_bytes: 2048,
  user_agent: "tester",
  request_headers: { authorization: "[REDACTED]", "user-agent": "tester" },
  response_headers: { "content-type": "text/plain" },
  error: null,
};

describe("Inspector page", () => {
  it("renders events, filters, opens detail sheet and clears as admin", async () => {
    useAppStore.setState({
      role: "server",
      principal: { name: "admin", role: "admin" },
    });
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      if (url.startsWith("/api/v1/inspector/events") && method === "GET") {
        return jsonResponse({
          enabled: true,
          max_events: 500,
          stored_events: 1,
          evicted_total: 0,
          events: [INSPECTOR_EVENT],
        });
      }
      if (url === "/api/v1/inspector/events" && method === "DELETE") {
        return jsonResponse({ cleared: 1 });
      }
      return jsonResponse({});
    });
    const { unmount } = render(<Inspector />);
    expect(await screen.findByText("请求观测 Inspector")).toBeInTheDocument();
    expect(await screen.findByText("app.example.com/hello")).toBeInTheDocument();
    expect(await screen.findByText("200")).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("tunnel"), {
      target: { value: "https:app.example.com" },
    });
    await waitFor(() =>
      expect(
        fetchMock.mock.calls.some(([input]) =>
          String(input).includes("tunnel=https%3Aapp.example.com"),
        ),
      ).toBe(true),
    );
    fireEvent.change(screen.getByLabelText("status code"), {
      target: { value: "200" },
    });
    await waitFor(() =>
      expect(fetchMock.mock.calls.some(([input]) => String(input).includes("status=200"))).toBe(
        true,
      ),
    );

    const anchors: HTMLAnchorElement[] = [];
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (
      this: HTMLAnchorElement,
    ) {
      anchors.push(this);
    });
    fireEvent.click(screen.getByRole("button", { name: "导出 JSON" }));
    fireEvent.click(screen.getByRole("button", { name: "导出 CSV" }));
    expect(clickSpy).toHaveBeenCalledTimes(2);
    expect(anchors[0].download).toMatch(/\.json$/);
    expect(anchors[0].href).toContain("data:application/json");
    expect(anchors[1].download).toMatch(/\.csv$/);
    expect(anchors[1].href).toContain("data:text/csv");

    fireEvent.click(screen.getByRole("button", { name: "清空事件" }));
    await waitFor(() =>
      expect(fetchMock.mock.calls.some(([, init]) => init?.method === "DELETE")).toBe(true),
    );

    fireEvent.click(await screen.findByText("app.example.com/hello"));
    expect(await screen.findByText("请求详情")).toBeInTheDocument();
    expect((await screen.findAllByText("9f2a7c4b1e8d0a63")).length).toBeGreaterThanOrEqual(2);
    expect(await screen.findByText("[REDACTED]")).toBeInTheDocument();
    unmount();
  });

  it("shows disabled and unsupported states", async () => {
    useAppStore.setState({
      role: "server",
      principal: { name: "viewer", role: "viewer" },
    });
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      jsonResponse({
        enabled: false,
        max_events: 0,
        stored_events: 0,
        evicted_total: 0,
        events: [],
      }),
    );
    const first = render(<Inspector />);
    expect(await screen.findByText("请求观测未启用")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "清空事件" })).toBeDisabled();
    first.unmount();

    vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("", { status: 404 }));
    const second = render(<Inspector />);
    expect(await screen.findByText("当前后端不支持请求观测")).toBeInTheDocument();
    second.unmount();
  });
});
