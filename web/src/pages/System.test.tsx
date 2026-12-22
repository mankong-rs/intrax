import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { CapacityCard, EnrollmentCard, MuxCard, RotationCard } from "@/components/system-panels";
import { System } from "./System";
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

describe("System page", () => {
  it("shows mux heartbeat timeout and connection eviction counters", () => {
    const { unmount } = render(
      <MuxCard
        config={{ mode: "auto", connections: 4, streams: 512 }}
        status={{
          enabled: true,
          connections: 3,
          streams_opened: 20,
          fallback_total: 0,
          open_timeouts_total: 0,
          ping_timeouts_total: 2,
          connections_evicted_total: 4,
        }}
      />,
    );
    expect(screen.getByText("心跳超时")).toBeInTheDocument();
    expect(screen.getByText("2")).toBeInTheDocument();
    expect(screen.getByText("淘汰连接")).toBeInTheDocument();
    expect(screen.getByText("4")).toBeInTheDocument();
    unmount();
  });

  it("shows capacity utilization and 80/95 percent warnings", () => {
    const { rerender, unmount } = render(
      <CapacityCard
        observedEgress={650000}
        observedIngress={1200}
        publicEgress={800000}
        utilization={81.25}
      />,
    );
    expect(screen.getByText("出口已超过参考值的 80%")).toBeInTheDocument();
    rerender(
      <CapacityCard
        observedEgress={770000}
        observedIngress={1200}
        publicEgress={800000}
        utilization={96.25}
      />,
    );
    expect(screen.getByText("出口已超过参考值的 95%")).toBeInTheDocument();
    unmount();
  });

  it("renders build, host, config, fastpath degradation and peers", async () => {
    useAppStore.setState({
      role: "server",
      meta: { role: "server", version: "0.4.0", protocol_version: "1.2" },
    });
    const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      jsonResponse({
        build: {
          version: "0.4.0",
          protocol_version: "1.2",
          git_sha: "abc1234",
          target: "aarch64-unknown-linux-gnu",
          os: "linux",
          arch: "aarch64",
          profile: "release",
          features: ["quic", "ktls", "splice"],
        },
        host: {
          hostname: "debian",
          os_name: "Debian",
          os_version: "13",
          kernel_version: "6.12.122",
          cpu_count: 4,
          memory_total_bytes: 4 * 1024 * 1024 * 1024,
          memory_used_bytes: 1024 * 1024 * 1024,
        },
        process: {
          pid: 123,
          started_at: 100,
          uptime_secs: 3600,
          rss_bytes: 1024 * 1024,
          cpu_percent: 1.5,
          open_fds: 12,
        },
        config: {
          config_path: "/tmp/server.toml",
          transport: "tcp",
          bind: "127.0.0.1",
          control_port: 7000,
          dashboard_bind: "127.0.0.1",
          dashboard_port: 7500,
          ledger_enabled: true,
          audit_enabled: true,
          audit_max_bytes: 67108864,
          audit_max_files: 5,
          limits_enabled: true,
          data_mux: "auto",
          data_mux_connections: 4,
          data_mux_streams: 512,
          linux: { ktls: "auto", zero_copy: "auto" },
        },
        fastpath: {
          probe: {
            basic_ktls: true,
            online_rekey: false,
            splice: true,
            enabled_ktls: false,
            enabled_splice: false,
            disable_reason: "online key update unsupported (EBUSY/EKEYEXPIRED)",
          },
          flows: { splice: 0, ktls_copy: 0, userspace: 5 },
          fallbacks: {
            rate_limited: 1,
            zero_copy_off: 0,
            splice_unsupported: 0,
            ktls_unavailable: 2,
          },
        },
        certificates: [
          {
            kind: "tls",
            subject: "CN=intrax-test-server",
            issuer: "CN=intrax-test-ca",
            not_before: 1700000000,
            not_after: 1900000000,
            days_remaining: 10,
            expired: false,
            expiring_soon: true,
            error: null,
          },
        ],
        storage: {
          ledger: { enabled: true, ready: true, files: 3, bytes: 4096, backups: 0 },
          audit: { enabled: true, ready: true, files: 3, bytes: 2048, backups: 2 },
        },
        acme: {
          enabled: true,
          domains: ["app.example.com"],
          directory_url: "https://acme-staging-v02.api.letsencrypt.org/directory",
          renew_before_days: 30,
          check_interval_secs: 3600,
          timeout_secs: 120,
          eab_enabled: true,
          last_attempt_at: 1900000000,
          last_success_at: 1900000000,
          last_error_at: null,
          last_error: null,
          renewals_success_total: 2,
          renewals_failure_total: 0,
          next_check_at: 1900003600,
        },
        telemetry: {
          enabled: true,
          endpoint: "http://127.0.0.1:4318",
          service_name: "intrax-server",
          headers_env: "OTEL_EXPORTER_OTLP_HEADERS",
          headers_configured: true,
          interval_secs: 15,
          timeout_secs: 5,
          metrics_exports_success_total: 4,
          metrics_exports_failure_total: 0,
          traces_exports_success_total: 3,
          traces_exports_failure_total: 0,
          spans_dropped_total: 0,
          last_export_at: 1900000000,
          last_success_at: 1900000000,
          last_error_at: null,
          last_error: null,
        },
        inspector: {
          enabled: true,
          max_events: 500,
          stored_events: 12,
          evicted_total: 3,
        },
        oidc: {
          enabled: true,
          issuer_url: "https://idp.example.com",
          client_id: "intrax-client",
          client_secret_configured: true,
          scopes: ["openid", "email", "profile"],
          allowed_emails: 1,
          allowed_domains: 2,
          allowed_groups: 3,
          groups_claim: "groups",
          active_sessions: 4,
          max_sessions: 1000,
          session_ttl_secs: 28800,
          cookie_secure: "auto",
        },
        runtime: {
          sessions_online: 1,
          handshake_failures_total: 0,
          session_takeovers_total: 0,
          admission_denied_total: 0,
          audit_write_errors_total: 0,
          config_reload_ok_total: 0,
          config_reload_error_total: 0,
          dashboard_auth_failures_total: 0,
          mux_connections_active: 2,
          mux_connections_total: 4,
          mux_streams_total: 18,
          mux_auth_failures_total: 1,
        },
        peers: {
          total: 1,
          by_version: [{ version: "0.3.1", platform: "linux/aarch64", protocol: "1.1", count: 1 }],
          unknown: 0,
        },
      }),
    );
    const { unmount } = render(<System />);
    expect(await screen.findByText("版本与构建")).toBeInTheDocument();
    expect(await screen.findByText("aarch64-unknown-linux-gnu")).toBeInTheDocument();
    expect(await screen.findByText("在线换钥: 不可用")).toBeInTheDocument();
    expect(await screen.findByText("kTLS 基础: 可用")).toBeInTheDocument();
    expect(
      await screen.findByText("online key update unsupported (EBUSY/EKEYEXPIRED)"),
    ).toBeInTheDocument();
    expect(await screen.findByText("6.12.122")).toBeInTheDocument();
    expect(await screen.findByText("/tmp/server.toml")).toBeInTheDocument();
    expect(await screen.findByText("0.3.1")).toBeInTheDocument();
    expect(await screen.findByText("64 MiB × 5")).toBeInTheDocument();
    expect(await screen.findByText("回退 ktls_unavailable")).toBeInTheDocument();
    expect(await screen.findByText("数据面多路复用 (TCP)")).toBeInTheDocument();
    expect(await screen.findByText("data_mux=auto")).toBeInTheDocument();
    expect(await screen.findByText("pool=4 连接 × 512 流")).toBeInTheDocument();
    expect(await screen.findByText("认证失败")).toBeInTheDocument();
    expect(await screen.findByText("CN=intrax-test-server")).toBeInTheDocument();
    expect(await screen.findByText("剩余 10 天")).toBeInTheDocument();
    expect(await screen.findByText("即将到期")).toBeInTheDocument();
    expect(await screen.findByText("账本与审计存储")).toBeInTheDocument();
    expect(await screen.findByText("ACME 自动证书")).toBeInTheDocument();
    expect(await screen.findByText("app.example.com")).toBeInTheDocument();
    expect(await screen.findByText("2 成功 / 0 失败")).toBeInTheDocument();
    expect(await screen.findByText("check=3600s timeout=120s")).toBeInTheDocument();
    expect(await screen.findByText("EAB")).toBeInTheDocument();
    expect(await screen.findByText("OpenTelemetry 导出")).toBeInTheDocument();
    expect(await screen.findByText("http://127.0.0.1:4318")).toBeInTheDocument();
    expect(await screen.findByText("OTEL_EXPORTER_OTLP_HEADERS（已配置）")).toBeInTheDocument();
    expect(await screen.findByText("4 成功 / 0 失败")).toBeInTheDocument();
    expect(await screen.findByText("请求观测 Inspector")).toBeInTheDocument();
    expect(await screen.findByText("12 / 500")).toBeInTheDocument();
    expect(await screen.findByText("访客 OIDC/SSO")).toBeInTheDocument();
    expect(await screen.findByText("https://idp.example.com")).toBeInTheDocument();
    expect(await screen.findByText("1 邮箱 / 2 域名 / 3 组")).toBeInTheDocument();
    expect(await screen.findByText("4 / 1000")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "立即检查/续期" }));
    await waitFor(() =>
      expect(
        fetchMock.mock.calls.some(
          ([input, init]) =>
            String(input) === "/api/v1/acme/renew" &&
            (init as RequestInit | undefined)?.method === "POST",
        ),
      ).toBe(true),
    );
    unmount();
  });

  it("renders client multi-server and failover status", async () => {
    useAppStore.setState({
      role: "client",
      meta: { role: "client", version: "0.7.0", protocol_version: "1.3" },
    });
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      jsonResponse({
        build: {
          version: "0.7.0",
          protocol_version: "1.3",
          target: "aarch64-apple-darwin",
          os: "macos",
          arch: "aarch64",
          profile: "release",
          features: [],
        },
        config: {
          client_id: "office-nas",
          server_addr: "primary.example.com",
          server_port: 7000,
          transport: "tcp",
          dashboard_bind: "127.0.0.1",
          dashboard_port: 7600,
          tunnels: 1,
          data_mux: "auto",
          data_mux_connections: 4,
          data_mux_streams: 512,
          linux: { ktls: "off", zero_copy: "off" },
        },
        mux: { enabled: true, connections: 1, streams_opened: 5, fallback_total: 0 },
        servers: [
          {
            name: "primary",
            addr: "primary.example.com",
            port: 7000,
            priority: 1,
            transport: "tcp",
            active: false,
            status: "failed",
            last_error: "connection refused",
            last_success: null,
          },
          {
            name: "backup",
            addr: "backup.example.com",
            port: 7000,
            priority: 2,
            transport: "tcp",
            active: true,
            status: "connected",
            last_error: null,
            last_success: 1900000000,
          },
        ],
        failover: {
          total: 1,
          last: {
            from: "primary",
            to: "backup",
            reason: "connect_failed",
            at: 1900000000,
          },
        },
        telemetry: {
          enabled: false,
          endpoint: null,
          service_name: "intrax-client",
          headers_env: null,
          headers_configured: false,
          interval_secs: 15,
          timeout_secs: 5,
          metrics_exports_success_total: 0,
          metrics_exports_failure_total: 0,
          traces_exports_success_total: 0,
          traces_exports_failure_total: 0,
          spans_dropped_total: 0,
          last_export_at: null,
          last_success_at: null,
          last_error_at: null,
          last_error: null,
        },
      }),
    );
    const { unmount } = render(<System />);
    expect(await screen.findByText("多服务端与故障转移")).toBeInTheDocument();
    expect(await screen.findByText("connection refused")).toBeInTheDocument();
    expect(await screen.findByText("backup")).toBeInTheDocument();
    expect(await screen.findByText(/primary → backup/)).toBeInTheDocument();
    expect(await screen.findByText("data_mux=auto")).toBeInTheDocument();
    expect(await screen.findByText("OpenTelemetry 导出")).toBeInTheDocument();
    expect(await screen.findByText("已禁用")).toBeInTheDocument();
    unmount();
  });

  it("disables ACME renew button for viewer role", async () => {
    useAppStore.setState({
      role: "server",
      meta: { role: "server", version: "0.8.0", protocol_version: "1.3" },
      principal: { name: "viewer", role: "viewer" },
    });
    const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      jsonResponse({
        acme: {
          enabled: true,
          domains: ["app.example.com"],
          directory_url: "https://acme.example.com/directory",
          renew_before_days: 30,
          check_interval_secs: 3600,
          timeout_secs: 120,
          eab_enabled: false,
          last_attempt_at: null,
          last_success_at: null,
          last_error_at: null,
          last_error: null,
          renewals_success_total: 0,
          renewals_failure_total: 0,
          next_check_at: null,
        },
      }),
    );
    const { unmount } = render(<System />);
    const button = await screen.findByRole("button", { name: "立即检查/续期" });
    expect(button).toBeDisabled();
    fireEvent.click(button);
    expect(fetchMock.mock.calls.some(([input]) => String(input) === "/api/v1/acme/renew")).toBe(
      false,
    );
    unmount();
  });

  it("shows unsupported empty state for old backend 404", async () => {
    useAppStore.setState({ role: "server", meta: null });
    vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("", { status: 404 }));
    const { unmount } = render(<System />);
    expect(await screen.findByText("当前后端不支持系统信息")).toBeInTheDocument();
    unmount();
  });
});

describe("v0.15 Enrollment system card", () => {
  it("renders enabled summary, disabled state and legacy empty state", () => {
    const { unmount } = render(
      <EnrollmentCard
        enrollment={{
          enabled: true,
          port: 7443,
          active_tokens: 2,
          total_tokens: 5,
          clients_with_cert: 3,
          clients_expiring_soon: 1,
          cert_validity_days: 90,
          token_default_ttl_secs: 1800,
          max_tokens: 1000,
          max_connections: 64,
        }}
      />,
    );
    expect(screen.getByText("客户端接入（Enrollment）")).toBeInTheDocument();
    expect(screen.getByText("已启用")).toBeInTheDocument();
    expect(screen.getByText("7443")).toBeInTheDocument();
    expect(screen.getByText("2 活跃 / 5 总数")).toBeInTheDocument();
    expect(screen.getByText("已签发证书客户端")).toBeInTheDocument();
    expect(screen.getByText("即将到期客户端")).toBeInTheDocument();
    expect(screen.getByText("90 天")).toBeInTheDocument();
    expect(screen.getByText("1800s")).toBeInTheDocument();
    expect(screen.getByText("1000")).toBeInTheDocument();
    expect(screen.getByText("64")).toBeInTheDocument();
    unmount();

    const disabled = render(
      <EnrollmentCard
        enrollment={{
          enabled: false,
          port: null,
          active_tokens: 0,
          total_tokens: 0,
          clients_with_cert: 0,
          clients_expiring_soon: 0,
        }}
      />,
    );
    expect(screen.getByText("已禁用")).toBeInTheDocument();
    expect(screen.getByText("0 活跃 / 0 总数")).toBeInTheDocument();
    disabled.unmount();

    render(<EnrollmentCard enrollment={null} />);
    expect(screen.getByText("当前后端未提供客户端接入状态（旧版本 API）。")).toBeInTheDocument();
  });
});

describe("v0.15.1 client rotation visibility", () => {
  it("renders rotation config, timestamps, error and empty state", () => {
    const { unmount } = render(
      <RotationCard
        rotation={{
          enabled: true,
          port: 7443,
          server_name: "localhost",
          renew_before_days: 14,
          check_interval_secs: 600,
          last_check_at: 100,
          last_success_at: 200,
          last_cert_not_after: 1900000000,
          last_error: "connect refused",
        }}
      />,
    );
    expect(screen.getByText("客户端证书自动轮换")).toBeInTheDocument();
    expect(screen.getByText("已启用")).toBeInTheDocument();
    expect(screen.getByText("7443")).toBeInTheDocument();
    expect(screen.getByText("14 天")).toBeInTheDocument();
    expect(screen.getByText("600s")).toBeInTheDocument();
    expect(screen.getByText("localhost")).toBeInTheDocument();
    expect(screen.getByText("最近检查")).toBeInTheDocument();
    expect(screen.getByText("最近续期成功")).toBeInTheDocument();
    expect(screen.getByText(/connect refused/)).toBeInTheDocument();
    unmount();

    const { container } = render(<RotationCard rotation={null} />);
    expect(container).toBeEmptyDOMElement();
  });

  it("renders rotation card on client system page without server enrollment card", async () => {
    useAppStore.setState({
      role: "client",
      meta: { role: "client", version: "0.15.1", protocol_version: "1.4" },
      principal: { name: "client-admin", role: "admin" },
    });
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      jsonResponse({
        build: {
          version: "0.15.1",
          protocol_version: "1.4",
          git_sha: "abc1234",
          target: "x86_64-unknown-linux-gnu",
          os: "linux",
          arch: "x86_64",
          profile: "release",
          features: ["quic"],
        },
        config: {
          config_path: "/tmp/client.toml",
          client_id: "office-nas",
          server_addr: "127.0.0.1",
          server_port: 7000,
          transport: "tcp",
          dashboard_bind: "127.0.0.1",
          dashboard_port: 7600,
          tunnels: 1,
          linux: { ktls: "off", zero_copy: "off" },
        },
        rotation: {
          enabled: true,
          port: 7443,
          server_name: "localhost",
          renew_before_days: 14,
          check_interval_secs: 3600,
          last_check_at: 1790000000,
          last_success_at: 1790000000,
          last_error: null,
          last_cert_not_after: 1800000000,
        },
      }),
    );
    const { unmount } = render(<System />);
    expect(await screen.findByText("客户端证书自动轮换")).toBeInTheDocument();
    expect(await screen.findByText("7443")).toBeInTheDocument();
    expect(screen.queryByText("客户端接入（Enrollment）")).not.toBeInTheDocument();
    unmount();
  });
});
