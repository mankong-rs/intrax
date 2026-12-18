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
    fireEvent.change(await screen.findByLabelText("client id"), {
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
    const trigger = screen.getByRole("combobox", { name: "action filter" });
    fireEvent.pointerDown(trigger, { button: 0, ctrlKey: false, pointerType: "mouse" });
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
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      jsonResponse({ changed: ["limits"], warnings: ["bind"] }),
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
