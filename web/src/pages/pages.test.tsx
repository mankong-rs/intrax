import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { Audit } from "./Audit";
import { Clients } from "./Clients";
import { Limits } from "./Limits";
import { Settings } from "./Settings";
import { useAppStore } from "@/store/app";

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

afterEach(() => {
  vi.restoreAllMocks();
  useAppStore.setState({ role: null });
});

describe("Clients page", () => {
  it("shows stable client_id and legacy marker", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      jsonResponse([
        {
          owner: "session-1",
          session_id: 1,
          client_id: "office-nas",
          connected_since: 0,
          tunnels: [],
        },
        {
          owner: "session-2",
          session_id: 2,
          client_id: null,
          connected_since: 0,
          tunnels: [],
        },
      ]),
    );
    const { unmount } = render(<Clients />);
    expect(await screen.findByText("office-nas")).toBeInTheDocument();
    expect(await screen.findByText(/legacy/)).toBeInTheDocument();
    unmount();
  });
});

const LIMITS_FIXTURE = {
  default: { daily_egress_bytes: 0, egress_bps: 0, burst_bytes: 0 },
  tunnels: {},
  client_default: { daily_egress_bytes: 0, egress_bps: 0, burst_bytes: 0 },
  clients: {},
};

describe("Clients registry credentials", () => {
  it("creates a client and shows one-time token", async () => {
    useAppStore.setState({
      role: "server",
      principal: { name: "admin", role: "admin" },
    });
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url === "/api/v1/sessions") return jsonResponse([]);
      if (url === "/api/v1/clients" && (init?.method ?? "GET") === "GET") return jsonResponse([]);
      if (url === "/api/v1/clients" && init?.method === "POST") {
        const body = JSON.parse(String(init.body)) as { client_id: string };
        return jsonResponse({
          client: {
            client_id: body.client_id,
            enabled: true,
            created_at: 1,
            allow_tunnels: [],
            online: false,
          },
          token: "one-time-secret-token",
        });
      }
      return jsonResponse({});
    });
    const { unmount } = render(<Clients />);
    const tab = await screen.findByText("客户端凭据");
    fireEvent.pointerDown(tab, { button: 0, ctrlKey: false });
    fireEvent.mouseDown(tab, { button: 0 });
    fireEvent.click(tab);
    fireEvent.change(await screen.findByLabelText("客户端 ID"), {
      target: { value: "office-nas" },
    });
    fireEvent.click(screen.getByText("创建"));
    expect(await screen.findByText("one-time-secret-token")).toBeInTheDocument();
    const post = fetchMock.mock.calls.find(
      (c) => (c[1] as RequestInit | undefined)?.method === "POST",
    );
    expect(post).toBeTruthy();
    expect(JSON.parse(String((post![1] as RequestInit).body))).toMatchObject({
      client_id: "office-nas",
    });
    unmount();
  });
});

describe("Limits page", () => {
  it("adds a client override and saves new fields", async () => {
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(jsonResponse(LIMITS_FIXTURE))
      .mockImplementation(async (_input, init) => {
        const body = JSON.parse(String(init?.body)) as typeof LIMITS_FIXTURE;
        return jsonResponse(body);
      });
    const { unmount } = render(<Limits />);
    expect(await screen.findByText("Client limits（仅稳定 client_id 生效）")).toBeInTheDocument();
    fireEvent.change(screen.getByPlaceholderText(/office-nas/), {
      target: { value: "office-nas" },
    });
    fireEvent.click(screen.getByText("新增客户端覆盖"));
    expect(await screen.findByText("office-nas")).toBeInTheDocument();

    fireEvent.click(screen.getByText("保存"));
    await waitFor(() => {
      const put = fetchMock.mock.calls.find(
        (c) => (c[1] as RequestInit | undefined)?.method === "PUT",
      );
      expect(put).toBeTruthy();
      const body = JSON.parse(String((put![1] as RequestInit).body)) as typeof LIMITS_FIXTURE;
      expect(body.clients["office-nas"]).toBeTruthy();
    });
    expect(await screen.findByText("已保存并热应用")).toBeInTheDocument();
    unmount();
  });
});

describe("Audit page", () => {
  it("loads events and requests filtered action", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async () =>
      jsonResponse([
        {
          ts: 100,
          action: "session.connect",
          actor: "client:office-nas",
          target: "session:session-1",
          outcome: "ok",
          detail: { legacy: false },
        },
      ]),
    );
    const { unmount } = render(<Audit />);
    expect(await screen.findByText("session.connect")).toBeInTheDocument();
    const trigger = screen.getByRole("combobox", { name: "action 过滤" });
    fireEvent.pointerDown(trigger, { button: 0, ctrlKey: false, pointerType: "mouse" });
    expect(
      await screen.findByRole("option", { name: "enrollment_token.create" }),
    ).toBeInTheDocument();
    expect(screen.getByRole("option", { name: "client.cert_rotated" })).toBeInTheDocument();
    fireEvent.click(await screen.findByRole("option", { name: "tunnel.open" }));
    await waitFor(() =>
      expect(fetchMock.mock.calls.some((c) => String(c[0]).includes("action=tunnel.open"))).toBe(
        true,
      ),
    );
    unmount();
  });
});

describe("Settings page", () => {
  it("reloads config and shows report", async () => {
    useAppStore.setState({ role: "server" });
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) =>
      String(input) === "/api/v1/auth/tokens"
        ? jsonResponse([])
        : jsonResponse({ changed: ["limits"], warnings: ["bind"] }),
    );
    const { unmount } = render(<Settings />);
    fireEvent.click(screen.getByRole("button", { name: "重载配置" }));
    expect(await screen.findByText(/已热应用：limits/)).toBeInTheDocument();
    expect(await screen.findByText(/需重启后生效：bind/)).toBeInTheDocument();
    unmount();
  });

  it("hides config reload for client role", () => {
    useAppStore.setState({ role: "client" });
    const { unmount } = render(<Settings />);
    expect(screen.queryByText("重载配置")).toBeNull();
    unmount();
  });
});

const ENROLLMENT_TOKEN_FIXTURE = {
  id: "a1b2c3d4e5f6",
  client_id: "office-nas",
  created_at: 100,
  expires_at: 4102444800,
  max_uses: 2,
  used_count: 0,
  last_used_at: null,
  revoked_at: null,
  status: "active",
  replace_existing: false,
  allow_tunnels: [{ tunnel_type: "tcp", public_ports: [2222], domain_suffix: null }],
  client_expires_at: 4102444800,
};

function openTab(name: string) {
  const tab = screen.getByText(name);
  fireEvent.pointerDown(tab, { button: 0, ctrlKey: false });
  fireEvent.mouseDown(tab, { button: 0 });
  fireEvent.click(tab);
}

describe("v0.15 enrollment tokens and certificate expiry UI", () => {
  it("creates enrollment token, shows one-time value and revokes it", async () => {
    useAppStore.setState({
      role: "server",
      principal: { name: "admin", role: "admin" },
    });
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      if (url === "/api/v1/sessions") return jsonResponse([]);
      if (url === "/api/v1/clients" && method === "GET") return jsonResponse([]);
      if (url === "/api/v1/enrollment/tokens" && method === "GET") {
        return jsonResponse([ENROLLMENT_TOKEN_FIXTURE]);
      }
      if (url === "/api/v1/enrollment/tokens" && method === "POST") {
        const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
        expect(body).toMatchObject({
          client_id: "office-nas",
          ttl_secs: 900,
          max_uses: 2,
          replace_existing: true,
          allow_tunnels: [{ tunnel_type: "tcp", public_ports: [2222], domain_suffix: null }],
        });
        return jsonResponse(
          {
            token: "enr_a1b2c3d4e5f6_one_time_secret",
            record: ENROLLMENT_TOKEN_FIXTURE,
          },
          201,
        );
      }
      if (url === "/api/v1/enrollment/tokens/a1b2c3d4e5f6/revoke" && method === "POST") {
        return jsonResponse({
          ...ENROLLMENT_TOKEN_FIXTURE,
          status: "revoked",
          revoked_at: 123,
        });
      }
      return jsonResponse({});
    });
    const { unmount } = render(<Clients />);
    openTab("注册令牌");
    expect(await screen.findByText("a1b2c3d4e5f6")).toBeInTheDocument();
    expect(await screen.findByText("可用")).toBeInTheDocument();
    expect(await screen.findByText("tcp:2222")).toBeInTheDocument();
    expect(screen.getByText("允许隧道")).toBeInTheDocument();
    expect(screen.getByText("凭据过期")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("客户端 ID"), {
      target: { value: "office-nas" },
    });
    fireEvent.change(screen.getByLabelText("TTL 秒"), {
      target: { value: "900" },
    });
    fireEvent.change(screen.getByLabelText("最大使用次数"), {
      target: { value: "2" },
    });
    fireEvent.change(screen.getByLabelText("允许隧道"), {
      target: { value: "tcp:2222" },
    });
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.click(screen.getByRole("button", { name: "创建令牌" }));
    expect(await screen.findByText("enr_a1b2c3d4e5f6_one_time_secret")).toBeInTheDocument();
    expect(await screen.findByText(/office-nas 的一次性注册令牌/)).toBeInTheDocument();
    const post = fetchMock.mock.calls.find(
      ([input, init]) => String(input) === "/api/v1/enrollment/tokens" && init?.method === "POST",
    );
    expect(post).toBeTruthy();

    fireEvent.click(await screen.findByRole("button", { name: "撤销" }));
    await waitFor(() =>
      expect(
        fetchMock.mock.calls.some(
          ([input, init]) =>
            String(input) === "/api/v1/enrollment/tokens/a1b2c3d4e5f6/revoke" &&
            init?.method === "POST",
        ),
      ).toBe(true),
    );
    unmount();
  });

  it("keeps enrollment controls read-only for viewer and handles 501", async () => {
    useAppStore.setState({
      role: "server",
      principal: { name: "viewer", role: "viewer" },
    });
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url === "/api/v1/sessions") return jsonResponse([]);
      if (url === "/api/v1/clients") return jsonResponse([]);
      if (url === "/api/v1/enrollment/tokens") {
        return jsonResponse([ENROLLMENT_TOKEN_FIXTURE]);
      }
      return jsonResponse({});
    });
    const first = render(<Clients />);
    openTab("注册令牌");
    expect(await screen.findByText("a1b2c3d4e5f6")).toBeInTheDocument();
    expect(screen.getByLabelText("客户端 ID")).toBeDisabled();
    expect(screen.getByLabelText("TTL 秒")).toBeDisabled();
    expect(screen.getByRole("button", { name: "创建令牌" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "撤销" })).toBeDisabled();
    expect(screen.getByText("当前角色为 viewer，仅可查看")).toBeInTheDocument();
    first.unmount();

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url === "/api/v1/sessions") return jsonResponse([]);
      if (url === "/api/v1/enrollment/tokens") {
        return new Response("enrollment not enabled", { status: 501 });
      }
      return jsonResponse([]);
    });
    const second = render(<Clients />);
    openTab("注册令牌");
    expect(await screen.findByText("当前后端不支持注册令牌")).toBeInTheDocument();
    expect(
      await screen.findByText("需服务端 v0.15.0+ 且启用 [enrollment] enabled=true。"),
    ).toBeInTheDocument();
    second.unmount();
  });

  it("shows certificate validity badges in registry table", async () => {
    useAppStore.setState({
      role: "server",
      principal: { name: "admin", role: "admin" },
    });
    const now = Math.floor(Date.now() / 1000);
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url === "/api/v1/sessions") return jsonResponse([]);
      if (url === "/api/v1/clients") {
        return jsonResponse([
          {
            client_id: "valid-client",
            enabled: true,
            created_at: 1,
            allow_tunnels: [],
            online: false,
            cert_not_after: now + 60 * 86400,
          },
          {
            client_id: "soon-client",
            enabled: true,
            created_at: 1,
            allow_tunnels: [],
            online: false,
            cert_not_after: now + 10 * 86400,
          },
          {
            client_id: "expired-client",
            enabled: true,
            created_at: 1,
            allow_tunnels: [],
            online: false,
            cert_not_after: now - 10,
          },
          {
            client_id: "manual-client",
            enabled: true,
            created_at: 1,
            allow_tunnels: [],
            online: false,
          },
        ]);
      }
      return jsonResponse({});
    });
    const { unmount } = render(<Clients />);
    openTab("客户端凭据");
    expect(await screen.findByText("valid-client")).toBeInTheDocument();
    expect(await screen.findByText("正常")).toBeInTheDocument();
    expect(await screen.findByText("即将到期")).toBeInTheDocument();
    expect(await screen.findByText("已过期")).toBeInTheDocument();
    expect(await screen.findByText("剩余 10 天")).toBeInTheDocument();
    expect(await screen.findByText("剩余 60 天")).toBeInTheDocument();
    expect(screen.getByText("证书到期")).toBeInTheDocument();
    expect(screen.getByText("manual-client")).toBeInTheDocument();
    unmount();
  });
});
