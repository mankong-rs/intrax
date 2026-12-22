import { render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ClientTunnels } from "./ClientTunnels";
import { useAppStore } from "@/store/app";

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

afterEach(() => {
  vi.restoreAllMocks();
  useAppStore.setState({ role: null, principal: null });
});

describe("ClientTunnels page", () => {
  it("renders tunnel rows and disables write actions for viewer", async () => {
    useAppStore.setState({
      role: "client",
      principal: { name: "viewer", role: "viewer" },
    });
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      jsonResponse([
        {
          id: "tcp:12222",
          tunnel_type: "tcp",
          local_host: "127.0.0.1",
          local_port: 18080,
          public_port: 12222,
          domain: null,
          tls_terminate: false,
          data_transport: "auto",
          traffic_class: "standard",
          active_flows: 1,
          total_flows: 3,
          bytes_egress: 1024,
          bytes_ingress: 2048,
          errors: 0,
        },
      ]),
    );
    const { unmount } = render(<ClientTunnels />);
    expect(await screen.findByText("tcp:12222")).toBeInTheDocument();
    expect(await screen.findByText("127.0.0.1:18080")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "新增隧道" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "重连" })).toBeDisabled();
    unmount();
  });

  it("shows remote-managed tunnels as read-only", async () => {
    useAppStore.setState({
      role: "client",
      principal: { name: "admin", role: "admin" },
    });
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      jsonResponse([
        {
          id: "http:pve.apps.mankong.icu",
          tunnel_type: "http",
          local_host: "192.168.1.6",
          local_port: 8006,
          public_port: null,
          domain: "pve.apps.mankong.icu",
          tls_terminate: false,
          data_transport: "auto",
          traffic_class: "standard",
          active_flows: 0,
          total_flows: 0,
          bytes_egress: 0,
          bytes_ingress: 0,
          errors: 0,
          managed: true,
        },
      ]),
    );
    const { unmount } = render(<ClientTunnels />);
    expect(await screen.findByText("服务端托管")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "编辑" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "删除" })).toBeDisabled();
    unmount();
  });

  it("allows admin to open and submit new tunnel form", async () => {
    useAppStore.setState({
      role: "client",
      principal: { name: "admin", role: "admin" },
    });
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      if (String(input) === "/api/v1/tunnels" && init?.method === "POST") {
        return new Response(null, { status: 204 });
      }
      return jsonResponse([]);
    });
    const { unmount } = render(<ClientTunnels />);
    const addButton = await screen.findByRole("button", { name: "新增隧道" });
    expect(addButton).not.toBeDisabled();
    expect(addButton).toBeInTheDocument();
    unmount();
  });
});
