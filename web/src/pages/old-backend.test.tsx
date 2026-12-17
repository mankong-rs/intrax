import { render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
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

describe("old backend compatibility", () => {
  it("renders v0.4 system payload without v0.5/v0.6 fields", async () => {
    useAppStore.setState({
      role: "server",
      meta: { role: "server", version: "0.4.0", protocol_version: "1.2" },
    });
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      jsonResponse({
        build: {
          version: "0.4.0",
          protocol_version: "1.2",
          git_sha: "oldsha",
          target: "x86_64-unknown-linux-gnu",
          os: "linux",
          arch: "x86_64",
          profile: "release",
          features: ["quic"],
        },
        host: {
          hostname: "old-host",
          os_name: "Debian",
          os_version: "12",
          kernel_version: "6.1.0",
          cpu_count: 2,
          memory_total_bytes: 2 * 1024 * 1024 * 1024,
          memory_used_bytes: 512 * 1024 * 1024,
        },
        process: {
          pid: 42,
          started_at: 100,
          uptime_secs: 120,
          rss_bytes: 1024,
          cpu_percent: 0.1,
          open_fds: 4,
        },
        config: {
          config_path: "/tmp/server.toml",
          transport: "tcp",
          bind: "127.0.0.1",
          control_port: 7000,
          dashboard_bind: "127.0.0.1",
          dashboard_port: 7500,
          ledger_enabled: false,
          audit_enabled: false,
          limits_enabled: true,
          linux: { ktls: "off", zero_copy: "off" },
        },
        fastpath: {
          probe: {
            basic_ktls: true,
            online_rekey: true,
            splice: true,
            enabled_ktls: false,
            enabled_splice: false,
            disable_reason: "disabled by config (linux.ktls=off)",
          },
          flows: { splice: 0, ktls_copy: 0, userspace: 1 },
          fallbacks: { rate_limited: 0, zero_copy_off: 0, splice_unsupported: 0 },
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
        },
        peers: {
          total: 1,
          by_version: [{ version: "0.4.0", platform: "linux/x86_64", protocol: "1.2", count: 1 }],
          unknown: 0,
        },
      }),
    );
    render(<System />);
    expect(await screen.findByText("oldsha")).toBeInTheDocument();
    expect(await screen.findByText("/tmp/server.toml")).toBeInTheDocument();
    expect(await screen.findByText("当前后端未提供证书信息（旧版本 API）。")).toBeInTheDocument();
    expect(screen.queryByText("账本与审计存储")).not.toBeInTheDocument();
  });
});
