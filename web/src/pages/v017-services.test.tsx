import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { Services } from "./Services";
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

const HTTP_SERVICE = {
  id: "pve",
  name: "PVE 面板",
  client_id: "pve-gw",
  tunnel_type: "http",
  local_host: "10.0.0.6",
  local_port: 8006,
  public_port: null,
  domain: "pve.apps.example.com",
  tls_terminate: false,
  group: "infra",
  allow_cidrs: [],
  deny_cidrs: [],
  upstream_scheme: "https",
  upstream_sni: "pve.apps.example.com",
  upstream_ca_cert_path: "/etc/intrax/certs/pve-root-ca.pem",
  data_transport: "auto",
  traffic_class: "standard",
  upstream_pool: "off",
  egress_bps: 1_500_000,
  egress_limit_bps: 2_000_000,
  active_flows: 4,
  requests_total: 12,
  response_bytes_total: 4096,
  ttfb_p50_ms: 18.4,
  ttfb_p95_ms: 42.2,
  proxy_protocol: null,
  key: "http:pve.apps.example.com",
  client_online: true,
  status: "applied",
  reject_reason: null,
};

const TCP_SERVICE = {
  id: "redis",
  name: "Redis",
  client_id: "pve-gw",
  tunnel_type: "tcp",
  local_host: "127.0.0.1",
  local_port: 6379,
  public_port: 26379,
  domain: null,
  tls_terminate: false,
  group: null,
  allow_cidrs: ["203.0.113.0/24"],
  deny_cidrs: [],
  upstream_scheme: "http",
  upstream_sni: null,
  upstream_ca_cert_path: null,
  data_transport: "auto",
  traffic_class: "standard",
  upstream_pool: "off",
  proxy_protocol: null,
  key: "tcp:26379",
  client_online: true,
  status: "rejected",
  reject_reason: "route conflict with local tunnel",
};

function mockCommon(fetchMock: ReturnType<typeof vi.spyOn>) {
  fetchMock.mockImplementation(async (input, init) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    if (url === "/api/v1/services" && method === "GET") {
      return jsonResponse({ revision: 5, services: [HTTP_SERVICE, TCP_SERVICE] });
    }
    if (url === "/api/v1/sessions") return jsonResponse([]);
    if (url === "/api/v1/clients") return jsonResponse([]);
    return jsonResponse({});
  });
}

describe("Services page", () => {
  it("lists managed services with client status and apply result", async () => {
    useAppStore.setState({
      role: "server",
      principal: { name: "admin", role: "admin" },
    });
    const fetchMock = vi.spyOn(globalThis, "fetch");
    mockCommon(fetchMock);
    const { unmount } = render(<Services />);
    expect(await screen.findByText("服务目录 revision 5")).toBeInTheDocument();
    expect(await screen.findByText("PVE 面板")).toBeInTheDocument();
    expect(screen.getByText("Redis")).toBeInTheDocument();
    expect(screen.getByText("已应用")).toBeInTheDocument();
    expect(screen.getByText("被拒绝")).toBeInTheDocument();
    expect(screen.getByText("route conflict with local tunnel")).toBeInTheDocument();
    expect(screen.getByText("pve.apps.example.com")).toBeInTheDocument();
    expect(screen.getByText("upstream https · pve.apps.example.com")).toBeInTheDocument();
    expect(screen.getByText(/1\.4 MB\/s \/ 1\.9 MB\/s/)).toBeInTheDocument();
    expect(screen.getByText(/4 flows · 12 req/)).toBeInTheDocument();
    expect(screen.getByText(/TTFB 18\/42 ms/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "新增服务" })).not.toBeDisabled();
    unmount();
  });

  it("creates a managed service from the form", async () => {
    useAppStore.setState({
      role: "server",
      principal: { name: "admin", role: "admin" },
    });
    const fetchMock = vi.spyOn(globalThis, "fetch");
    mockCommon(fetchMock);
    const baseImpl = fetchMock.getMockImplementation()!;
    fetchMock.mockImplementation(async (input, init) => {
      if (String(input) === "/api/v1/services" && init?.method === "POST") {
        const body = JSON.parse(String(init.body));
        expect(body).toMatchObject({
          id: "docs",
          name: "Docs",
          client_id: "pve-gw",
          tunnel_type: "http",
          local_host: "127.0.0.1",
          local_port: 8080,
          domain: "docs.apps.example.com",
          allow_cidrs: ["203.0.113.0/24", "198.51.100.0/24"],
          deny_cidrs: [],
        });
        return jsonResponse({ revision: 6, service: body }, 201);
      }
      return baseImpl(input, init);
    });
    const { unmount } = render(<Services />);
    fireEvent.click(await screen.findByRole("button", { name: "新增服务" }));
    fireEvent.change(screen.getByLabelText("服务 id"), { target: { value: "docs" } });
    fireEvent.change(screen.getByLabelText("名称"), { target: { value: "Docs" } });
    fireEvent.change(screen.getByLabelText("客户端 ID"), { target: { value: "pve-gw" } });
    fireEvent.change(screen.getByLabelText("target port"), { target: { value: "8080" } });
    fireEvent.change(screen.getByLabelText("访问域名"), {
      target: { value: "docs.apps.example.com" },
    });
    fireEvent.change(screen.getByLabelText("允许来源 CIDR（逗号分隔）"), {
      target: { value: "203.0.113.0/24, 198.51.100.0/24" },
    });
    fireEvent.click(screen.getByRole("button", { name: "保存" }));
    await waitFor(() =>
      expect(
        fetchMock.mock.calls.some(
          ([input, init]) => String(input) === "/api/v1/services" && init?.method === "POST",
        ),
      ).toBe(true),
    );
    unmount();
  });

  it("disables writes for viewer and supports delete for admin", async () => {
    useAppStore.setState({
      role: "server",
      principal: { name: "viewer", role: "viewer" },
    });
    let fetchMock = vi.spyOn(globalThis, "fetch");
    mockCommon(fetchMock);
    const first = render(<Services />);
    expect(await screen.findByText("PVE 面板")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "新增服务" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "导出 JSON" })).toBeEnabled();
    for (const button of screen.getAllByRole("button", { name: "删除" })) {
      expect(button).toBeDisabled();
    }
    expect(screen.getAllByRole("button", { name: "复制" })[0]).not.toBeDisabled();
    first.unmount();
    vi.restoreAllMocks();

    useAppStore.setState({
      role: "server",
      principal: { name: "admin", role: "admin" },
    });
    fetchMock = vi.spyOn(globalThis, "fetch");
    mockCommon(fetchMock);
    const baseImpl = fetchMock.getMockImplementation()!;
    fetchMock.mockImplementation(async (input, init) => {
      if (String(input) === "/api/v1/services/redis" && init?.method === "DELETE") {
        return jsonResponse({ revision: 6, deleted: "redis" });
      }
      return baseImpl(input, init);
    });
    const second = render(<Services />);
    expect(await screen.findByText("Redis")).toBeInTheDocument();
    fireEvent.click(screen.getAllByRole("button", { name: "删除" })[1]);
    await waitFor(() =>
      expect(
        fetchMock.mock.calls.some(
          ([input, init]) =>
            String(input) === "/api/v1/services/redis" && init?.method === "DELETE",
        ),
      ).toBe(true),
    );
    second.unmount();
  });

  it("exports service catalog JSON", async () => {
    useAppStore.setState({
      role: "server",
      principal: { name: "admin", role: "admin" },
    });
    const fetchMock = vi.spyOn(globalThis, "fetch");
    mockCommon(fetchMock);
    const baseImpl = fetchMock.getMockImplementation()!;
    fetchMock.mockImplementation(async (input, init) => {
      if (String(input) === "/api/v1/services/export") {
        return jsonResponse({ version: 1, revision: 5, services: [HTTP_SERVICE] });
      }
      return baseImpl(input, init);
    });
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    const createUrl = vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:services");
    vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => {});
    const { unmount } = render(<Services />);
    fireEvent.click(await screen.findByRole("button", { name: "导出 JSON" }));
    expect(await screen.findByText("服务目录已导出")).toBeInTheDocument();
    expect(clickSpy).toHaveBeenCalled();
    expect(createUrl).toHaveBeenCalled();
    unmount();
  });
  it("lets a scoped operator recheck health without reading global clients", async () => {
    useAppStore.setState({
      role: "server",
      principal: {
        name: "operator",
        role: "operator",
        scope: { services: ["pve"], clients: ["pve-gw"], domains: ["apps.example.com"], ports: [] },
      },
    });
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      if (String(input) === "/api/v1/services")
        return jsonResponse({
          revision: 5,
          services: [
            {
              ...HTTP_SERVICE,
              group: null,
              health: { path: "/health", interval_secs: 30, timeout_secs: 3 },
              health_status: {
                state: "unhealthy",
                checking: false,
                checked_at: 1800000000,
                latency_ms: 3,
                http_status: 503,
                reason: "http_status",
              },
            },
          ],
        });
      return jsonResponse({ state: "healthy" });
    });
    const { unmount } = render(<Services />);
    expect(await screen.findByText(/上游异常/)).toBeInTheDocument();
    expect(screen.getByLabelText("导入 JSON")).toBeDisabled();
    fireEvent.click(screen.getByRole("button", { name: "立即检查" }));
    await waitFor(() =>
      expect(
        fetchMock.mock.calls.some(
          ([url, init]) => url === "/api/v1/services/pve/check" && init?.method === "POST",
        ),
      ).toBe(true),
    );
    expect(
      fetchMock.mock.calls.some(([url]) => url === "/api/v1/clients" || url === "/api/v1/sessions"),
    ).toBe(false);
    unmount();
  });
  it("shows external publication state and retries the public check", async () => {
    useAppStore.setState({ role: "server", principal: { name: "admin", role: "admin" } });
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url === "/api/v1/services/publication-options")
        return jsonResponse({
          enabled: true,
          external_zones: [{ domain: "apps.example.com", include_apex: false, https_port: 443 }],
        });
      if (url === "/api/v1/services")
        return jsonResponse({
          revision: 6,
          services: [
            {
              ...HTTP_SERVICE,
              group: null,
              publication: { mode: "external", zone: "apps.example.com" },
              publication_status: {
                state: "ready",
                checking: false,
                checked_at: 1800000000,
                reason: null,
                dns_state: "match",
                tls_state: "valid",
                observed_addresses: ["192.0.2.1"],
                connected_address: "192.0.2.1",
                certificate_not_after: 1900000000,
                http_status: 200,
              },
            },
          ],
        });
      if (url === "/api/v1/clients" || url === "/api/v1/sessions") return jsonResponse([]);
      return jsonResponse({ state: "ready" });
    });
    const { unmount } = render(<Services />);
    expect(await screen.findByText(/公网入口已验证/)).toBeInTheDocument();
    const button = await screen.findByRole("button", { name: "检查公网入口" });
    await waitFor(() => expect(button).toBeEnabled());
    fireEvent.click(button);
    await waitFor(() =>
      expect(
        fetchMock.mock.calls.some(
          ([url, init]) => url === "/api/v1/services/pve/publish" && init?.method === "POST",
        ),
      ).toBe(true),
    );
    unmount();
  });

  it.each(["external", "managed"] as const)(
    "requires explicit selection of %s publication when creating a service",
    async (mode) => {
      useAppStore.setState({ role: "server", principal: { name: "admin", role: "admin" } });
      let submitted: Record<string, unknown> | null = null;
      vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
        if (String(input) === "/api/v1/services/publication-options")
          return jsonResponse({
            enabled: true,
            managed_records: [
              {
                service_id: "web",
                client_id: "connector",
                zone: "apps.example.com",
                host: "web.apps.example.com",
                apply: false,
              },
            ],
            external_zones: [{ domain: "apps.example.com", include_apex: false, https_port: 443 }],
          });
        if (String(input) === "/api/v1/services" && init?.method === "POST") {
          submitted = JSON.parse(String(init.body));
          return jsonResponse({ revision: 2, service: submitted }, 201);
        }
        if (String(input) === "/api/v1/services")
          return jsonResponse({ revision: 1, services: [] });
        return jsonResponse([]);
      });
      const { unmount } = render(<Services />);
      fireEvent.click(await screen.findByRole("button", { name: "新增服务" }));
      fireEvent.change(screen.getByLabelText("服务 id"), { target: { value: "web" } });
      fireEvent.change(screen.getByLabelText("客户端 ID"), { target: { value: "connector" } });
      fireEvent.change(screen.getByLabelText("target port"), { target: { value: "8080" } });
      fireEvent.change(screen.getByLabelText("访问域名"), {
        target: { value: "web.apps.example.com" },
      });
      fireEvent.click(await screen.findByLabelText("检查已有公网入口"));
      const checkbox = await screen.findByLabelText("使用已授权的托管 DNS 记录");
      expect(checkbox).not.toBeChecked();
      if (mode === "managed") {
        fireEvent.click(checkbox);
        expect(await screen.findByText("仅预检网关与同名记录，不写入 DNS。")).toBeInTheDocument();
      }
      fireEvent.click(screen.getByRole("button", { name: "保存" }));
      await waitFor(() =>
        expect(submitted).toMatchObject({
          publication: { mode, zone: "apps.example.com" },
        }),
      );
      unmount();
    },
  );
  it("confirms owned DNS cleanup with the reviewed catalog snapshot", async () => {
    useAppStore.setState({ role: "server", principal: { name: "admin", role: "admin" } });
    vi.spyOn(window, "confirm").mockReturnValue(true);
    let submitted: Record<string, unknown> | null = null;
    let removed = false;
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url === "/api/v1/services/dns-cleanup" && init?.method === "POST") {
        submitted = JSON.parse(String(init.body));
        removed = true;
        return jsonResponse({ state: "removed", reason: null });
      }
      if (url === "/api/v1/services/dns-cleanup") {
        return jsonResponse({
          enabled: true,
          revision: 9,
          candidates: removed
            ? []
            : [
                {
                  host: "old.apps.example.com",
                  service_id: "old",
                  client_id: "connector",
                  record_id: "123",
                  entry_generation: 3,
                },
              ],
          pending: [],
        });
      }
      if (url === "/api/v1/services") return jsonResponse({ revision: 9, services: [] });
      return jsonResponse([]);
    });
    const { unmount } = render(<Services />);
    expect(await screen.findByText("已停用服务的 DNS 记录")).toBeInTheDocument();
    fireEvent.click(await screen.findByRole("button", { name: "删除记录" }));
    expect(await screen.findByText("已删除 DNS 记录 old.apps.example.com。")).toBeInTheDocument();
    expect(submitted).toMatchObject({
      host: "old.apps.example.com",
      service_id: "old",
      client_id: "connector",
      record_id: "123",
      entry_generation: 3,
      catalog_revision: 9,
    });
    expect(
      fetchMock.mock.calls.some(
        ([url, init]) => url === "/api/v1/services/dns-cleanup" && init?.method === "POST",
      ),
    ).toBe(true);
    unmount();
  });

  it("hides DNS cleanup from scoped administrators and operators", async () => {
    for (const principal of [
      {
        name: "scoped-admin",
        role: "admin" as const,
        scope: {
          services: ["web"],
          clients: ["connector"],
          domains: ["apps.example.com"],
          ports: [],
        },
      },
      { name: "operator", role: "operator" as const },
    ]) {
      useAppStore.setState({ role: "server", principal });
      const fetchMock = vi.spyOn(globalThis, "fetch");
      mockCommon(fetchMock);
      const result = render(<Services />);
      expect(await screen.findByText("服务目录 revision 5")).toBeInTheDocument();
      expect(screen.queryByText("已停用服务的 DNS 记录")).not.toBeInTheDocument();
      expect(
        fetchMock.mock.calls.some(([url]) => String(url) === "/api/v1/services/dns-cleanup"),
      ).toBe(false);
      result.unmount();
      vi.restoreAllMocks();
    }
  });

  it("shows a read-only DNS inventory when automatic publication is disabled", async () => {
    useAppStore.setState({ role: "server", principal: { name: "admin", role: "admin" } });
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url === "/api/v1/services/dns-cleanup") {
        return jsonResponse({
          enabled: false,
          revision: 9,
          candidates: [],
          pending: [],
          inventory: [
            {
              host: "active.apps.example.com",
              service_id: "active",
              client_id: "connector",
              record_id: "101",
              state: "active",
              retry_at: 0,
              failures: 0,
            },
            {
              host: "old.apps.example.com",
              service_id: "old",
              client_id: null,
              record_id: "102",
              state: "deleting",
              retry_at: 1800000100,
              failures: 2,
            },
          ],
        });
      }
      if (url === "/api/v1/services") return jsonResponse({ revision: 9, services: [] });
      return jsonResponse([]);
    });
    const { unmount } = render(<Services />);
    expect(await screen.findByText("保留的 DNS 资源")).toBeInTheDocument();
    expect(
      screen.getByText("关闭自动发布时不会写入、删除记录或继续重试清理。"),
    ).toBeInTheDocument();
    expect(screen.getByText("active.apps.example.com")).toBeInTheDocument();
    expect(screen.getByText("active")).toBeInTheDocument();
    expect(screen.getByText("使用中")).toBeInTheDocument();
    expect(screen.getByText("old.apps.example.com")).toBeInTheDocument();
    expect(screen.getByText("清理已暂停")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "删除记录" })).not.toBeInTheDocument();
    expect(
      fetchMock.mock.calls.some(
        ([url, init]) => url === "/api/v1/services/dns-cleanup" && init?.method === "POST",
      ),
    ).toBe(false);
    unmount();
  });

  it("previews and explicitly adopts an exact existing managed DNS record", async () => {
    useAppStore.setState({ role: "server", principal: { name: "admin", role: "admin" } });
    vi.spyOn(window, "confirm").mockReturnValue(true);
    let confirmed: Record<string, unknown> | null = null;
    let previewed = false;
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url === "/api/v1/services/pve/publish/adopt/preview" && init?.method === "POST") {
        previewed = true;
        return jsonResponse({
          service_id: "pve",
          client_id: "pve-gw",
          host: "pve.apps.example.com",
          record_id: "123",
          provider: "alidns",
          target: { type: "A", value: "192.0.2.10" },
          ttl: 600,
          catalog_revision: 5,
        });
      }
      if (url === "/api/v1/services/pve/publish/adopt" && init?.method === "POST") {
        confirmed = JSON.parse(String(init.body));
        return jsonResponse({ state: "adopted", record_id: "123" });
      }
      if (url === "/api/v1/services/publication-options") {
        return jsonResponse({
          enabled: true,
          managed_records: [
            {
              service_id: "pve",
              client_id: "pve-gw",
              host: "pve.apps.example.com",
              zone: "apps.example.com",
              apply: true,
              certificate: "existing",
            },
          ],
          external_zones: [{ domain: "apps.example.com", include_apex: false, https_port: 443 }],
        });
      }
      if (url === "/api/v1/services/dns-cleanup") {
        return jsonResponse({
          enabled: false,
          revision: 5,
          candidates: [],
          pending: [],
          inventory: [],
        });
      }
      if (url === "/api/v1/services") {
        return jsonResponse({
          revision: 5,
          services: [
            {
              ...HTTP_SERVICE,
              group: null,
              publication: { mode: "managed", zone: "apps.example.com" },
              publication_status: {
                state: "degraded",
                checking: false,
                checked_at: 1800000000,
                reason: "provider_conflict",
                dns_state: "unchecked",
                tls_state: "valid",
                observed_addresses: [],
                connected_address: null,
                certificate_not_after: 1900000000,
                http_status: 200,
              },
            },
          ],
        });
      }
      return jsonResponse([]);
    });
    const { unmount } = render(<Services />);
    fireEvent.click(await screen.findByRole("button", { name: "接管已有记录" }));
    expect(await screen.findByText("已接管已有 DNS 记录 123。")).toBeInTheDocument();
    expect(confirmed).toEqual({ record_id: "123", catalog_revision: 5 });
    expect(previewed).toBe(true);
    expect(window.confirm).toHaveBeenCalledWith(
      "接管 pve.apps.example.com 的厂商记录 123？intrax 只登记所有权，之后仍须单独确认清理才会删除。",
    );
    expect(
      fetchMock.mock.calls.some(
        ([url, init]) => url === "/api/v1/services/pve/publish/adopt" && init?.method === "POST",
      ),
    ).toBe(true);
    unmount();
  });

  it("labels cleanup of a superseded domain and uses the old-domain warning", async () => {
    useAppStore.setState({ role: "server", principal: { name: "admin", role: "admin" } });
    vi.spyOn(window, "confirm").mockReturnValue(true);
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url === "/api/v1/services/dns-cleanup" && init?.method === "POST") {
        return jsonResponse({ state: "removed", reason: null });
      }
      if (url === "/api/v1/services/dns-cleanup") {
        return jsonResponse({
          enabled: true,
          revision: 9,
          candidates: [
            {
              host: "old.apps.example.com",
              service_id: "web",
              client_id: "connector",
              record_id: "123",
              entry_generation: 4,
              superseded: true,
            },
          ],
          pending: [],
          inventory: [],
        });
      }
      if (url === "/api/v1/services") return jsonResponse({ revision: 9, services: [] });
      return jsonResponse([]);
    });
    const { unmount } = render(<Services />);
    fireEvent.click(await screen.findByRole("button", { name: "清理旧域名" }));
    expect(window.confirm).toHaveBeenCalledWith(
      "清理旧域名 old.apps.example.com 的 DNS 记录？当前服务已使用验证通过的新域名，清理后旧主机名将不再解析。",
    );
    expect(await screen.findByText("已删除 DNS 记录 old.apps.example.com。")).toBeInTheDocument();
    expect(
      fetchMock.mock.calls.some(
        ([url, init]) => url === "/api/v1/services/dns-cleanup" && init?.method === "POST",
      ),
    ).toBe(true);
    unmount();
  });

  it("pre-provisions an explicitly allowed future domain without changing the active route", async () => {
    useAppStore.setState({ role: "server", principal: { name: "admin", role: "admin" } });
    vi.spyOn(window, "confirm").mockReturnValue(true);
    let request: Record<string, unknown> | null = null;
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url === "/api/v1/services/pve/publish/preprovision" && init?.method === "POST") {
        request = JSON.parse(String(init.body));
        return jsonResponse({
          state: "ready",
          checking: false,
          checked_at: 1800000000,
          reason: null,
          dns_state: "match",
          tls_state: "valid",
          observed_addresses: ["192.0.2.10"],
          connected_address: "192.0.2.10",
          certificate_not_after: 1900000000,
          http_status: 200,
        });
      }
      if (url === "/api/v1/services/publication-options") {
        return jsonResponse({
          enabled: true,
          managed_records: [
            {
              service_id: "pve",
              client_id: "pve-gw",
              host: "pve.apps.example.com",
              zone: "apps.example.com",
              apply: true,
              certificate: "existing",
            },
            {
              service_id: "pve",
              client_id: "pve-gw",
              host: "new.apps.example.com",
              zone: "apps.example.com",
              apply: true,
              certificate: "existing",
              preprovision: true,
            },
          ],
          external_zones: [{ domain: "apps.example.com", include_apex: false, https_port: 443 }],
        });
      }
      if (url === "/api/v1/services/dns-cleanup") {
        return jsonResponse({
          enabled: false,
          revision: 5,
          candidates: [],
          pending: [],
          inventory: [],
        });
      }
      if (url === "/api/v1/services") {
        return jsonResponse({
          revision: 5,
          services: [
            {
              ...HTTP_SERVICE,
              group: null,
              publication: { mode: "managed", zone: "apps.example.com" },
            },
          ],
        });
      }
      return jsonResponse([]);
    });
    const { unmount } = render(<Services />);
    fireEvent.click(await screen.findByRole("button", { name: "预创建 new.apps.example.com" }));
    expect(
      await screen.findByText("新域名 new.apps.example.com 已验证就绪，请在合适时更新服务路由。"),
    ).toBeInTheDocument();
    expect(request).toEqual({ host: "new.apps.example.com", catalog_revision: 5 });
    expect(window.confirm).toHaveBeenCalledWith(
      "在修改服务路由前准备并验证 new.apps.example.com 的 DNS？现有流量仍使用当前域名。",
    );
    unmount();
  });
});
