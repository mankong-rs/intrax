import { expect, test, type Page } from "@playwright/test";

const serverSystem = {
  build: {
    version: "0.6.0",
    protocol_version: "1.2",
    git_sha: "abc1234",
    target: "x86_64-unknown-linux-gnu",
    os: "linux",
    arch: "x86_64",
    profile: "release",
    features: ["quic"],
  },
  host: {
    hostname: "intrax-host",
    os_name: "Debian",
    os_version: "13",
    kernel_version: "6.12",
    cpu_count: 4,
    memory_total_bytes: 4 * 1024 * 1024 * 1024,
    memory_used_bytes: 1024 * 1024 * 1024,
  },
  process: {
    pid: 100,
    started_at: 100,
    uptime_secs: 3600,
    rss_bytes: 1024 * 1024,
    cpu_percent: 1.2,
    open_fds: 10,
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
    flows: { splice: 0, ktls_copy: 0, userspace: 2 },
    fallbacks: { rate_limited: 0, zero_copy_off: 0, splice_unsupported: 0, ktls_unavailable: 0 },
  },
  runtime: {
    sessions_online: 1,
    handshake_failures_total: 0,
    identity_mismatches_total: 0,
    session_takeovers_total: 0,
    admission_denied_total: 0,
    audit_write_errors_total: 0,
    config_reload_ok_total: 0,
    config_reload_error_total: 0,
    dashboard_auth_failures_total: 0,
  },
  peers: {
    total: 1,
    by_version: [{ version: "0.6.0", platform: "linux/x86_64", protocol: "1.2", count: 1 }],
    unknown: 0,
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
    ledger: { enabled: true, ready: true, files: 2, bytes: 4096, backups: 0 },
    audit: { enabled: true, ready: true, files: 3, bytes: 2048, backups: 2 },
  },
};

const clientSystem = {
  build: serverSystem.build,
  host: serverSystem.host,
  process: serverSystem.process,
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
  fastpath: serverSystem.fastpath,
  peer: {
    server_version: "0.6.0",
    server_platform: "linux/x86_64",
    protocol_version: "1.2",
    session_id: 1,
  },
  certificates: [
    {
      kind: "client",
      subject: "CN=intrax-test-client",
      issuer: "CN=intrax-test-ca",
      days_remaining: 200,
      expired: false,
      expiring_soon: false,
      error: null,
    },
  ],
};

async function mockApi(
  page: Page,
  opts: {
    role: "server" | "client";
    version?: string;
    auth?: { name: string; role: "viewer" | "admin" };
    system: unknown;
  },
) {
  const version = opts.version ?? "0.6.0";
  const auth = opts.auth ?? { name: "admin", role: "admin" };
  await page.route("**/api/v1/**", async (route) => {
    const url = new URL(route.request().url());
    const path = url.pathname;
    const reply = (body: unknown, status = 200) =>
      route.fulfill({
        status,
        contentType: "application/json",
        body: JSON.stringify(body),
      });
    if (path === "/api/v1/meta") {
      return reply({ role: opts.role, version, protocol_version: "1.2" });
    }
    if (path === "/api/v1/auth") return reply(auth);
    if (path === "/api/v1/system") return reply(opts.system);
    if (path === "/api/v1/limits") return reply([]);
    if (path === "/api/v1/limits/config") {
      if (route.request().method() === "PUT") {
        return reply(await route.request().postDataJSON());
      }
      return reply({ default: {}, tunnels: {}, client_default: {}, clients: {} });
    }
    if (path === "/api/v1/sessions") return reply([]);
    if (path === "/api/v1/audit/export") {
      return route.fulfill({
        status: 200,
        contentType: "text/csv; charset=utf-8",
        headers: { "content-disposition": 'attachment; filename="intrax-audit.csv"' },
        body: "ts,action,actor,target,outcome,detail\n1,tunnel.open,admin,t1,ok,\n",
      });
    }
    if (path === "/api/v1/audit") {
      return reply([
        {
          ts: 1700000001,
          action: "tunnel.open",
          actor: "admin",
          target: "tunnel:tcp:2222",
          outcome: "ok",
          detail: null,
        },
      ]);
    }
    if (path === "/api/v1/status") {
      return reply({ connection: { state: "connected" }, tunnels: [] });
    }
    return reply({});
  });
}

test("viewer sees system cert/storage and cannot save limits", async ({ page }) => {
  await mockApi(page, {
    role: "server",
    auth: { name: "audit-viewer", role: "viewer" },
    system: serverSystem,
  });
  await page.goto("/system");
  await expect(page.getByText("版本与构建")).toBeVisible();
  await expect(page.getByText("v0.6.0").first()).toBeVisible();
  await expect(page.getByText("CN=intrax-test-server")).toBeVisible();
  await expect(page.getByText("剩余 10 天")).toBeVisible();
  await expect(page.getByText("账本与审计存储")).toBeVisible();
  await expect(page.getByText("audit-viewer · viewer")).toBeVisible();
  await page.goto("/limits");
  await expect(page.getByRole("button", { name: "保存" })).toBeDisabled();
});

test("admin can save limits and export audit CSV", async ({ page }) => {
  await mockApi(page, {
    role: "server",
    auth: { name: "admin", role: "admin" },
    system: serverSystem,
  });
  await page.goto("/limits");
  await expect(page.getByRole("button", { name: "保存" })).toBeEnabled();
  await page.goto("/audit");
  await expect(page.getByText("tunnel.open")).toBeVisible();
  const downloadPromise = page.waitForEvent("download");
  await page.getByRole("button", { name: "导出 CSV" }).click();
  const download = await downloadPromise;
  expect(download.suggestedFilename()).toBe("intrax-audit.csv");
});

test("old v0.4 backend system payload degrades gracefully", async ({ page }) => {
  const oldSystem = { ...serverSystem } as Record<string, unknown>;
  delete oldSystem.certificates;
  delete oldSystem.storage;
  await mockApi(page, {
    role: "server",
    version: "0.4.0",
    system: oldSystem,
  });
  await page.goto("/system");
  await expect(page.getByText("版本与构建")).toBeVisible();
  await expect(page.getByText("当前后端未提供证书信息（旧版本 API）。")).toBeVisible();
  await expect(page.getByText("账本与审计存储")).toHaveCount(0);
});

test("client portal renders client system info", async ({ page }) => {
  await mockApi(page, {
    role: "client",
    auth: { name: "client-admin", role: "admin" },
    system: clientSystem,
  });
  await page.goto("/system");
  await expect(page.getByText("版本与构建")).toBeVisible();
  await expect(page.getByText("office-nas")).toBeVisible();
  await expect(page.getByText("CN=intrax-test-client")).toBeVisible();
  await expect(page.getByText("client-admin · admin")).toBeVisible();
});
