import { afterEach, describe, expect, it, vi } from "vitest";
import {
  createEnrollmentToken,
  fetchEnrollmentTokens,
  fetchRegistryClients,
  fetchSystem,
  fetchLimits,
  fetchReport,
  revokeEnrollmentToken,
  type LiveView,
} from "./api";

afterEach(() => vi.restoreAllMocks());

describe("fetchLimits", () => {
  it("parses limit rows", async () => {
    const payload: [string, unknown][] = [
      [
        "tcp:2222",
        { daily_quota: 100, used_today: 40, remaining: 60, egress_bps: 0, limited: false },
      ],
    ];
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify(payload), { status: 200 }),
    );
    const rows = await fetchLimits();
    expect(rows[0][0]).toBe("tcp:2222");
    expect(rows[0][1].remaining).toBe(60);
  });
});

describe("fetchReport", () => {
  it("returns null on 501", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("", { status: 501 }));
    expect(await fetchReport(0, 1)).toBeNull();
  });
});

describe("LiveView type", () => {
  it("accepts egress/ingress bps fields", () => {
    const v: LiveView = {
      total_active_flows: 1,
      total_bytes_egress: 2,
      total_bytes_ingress: 3,
      tunnels: [
        {
          id: "tcp:1",
          active_flows: 1,
          total_flows: 1,
          bytes_egress: 2,
          bytes_ingress: 3,
          errors: 0,
          egress_bps: 10,
          ingress_bps: 5,
          daily_quota: 0,
          used_today: 0,
          remaining: 0,
          limited: false,
        },
      ],
      clients: [],
    };
    expect(v.tunnels[0].egress_bps).toBe(10);
  });
});

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

const ENROLL_TOKEN = {
  id: "a1b2c3d4e5f6",
  client_id: "office-nas",
  created_at: 100,
  expires_at: 1900,
  max_uses: 2,
  used_count: 0,
  last_used_at: null,
  revoked_at: null,
  status: "active",
  replace_existing: true,
  allow_tunnels: [],
  client_expires_at: 5000,
};

describe("v0.15 enrollment API and system/clients fields", () => {
  it("fetches, creates and revokes enrollment tokens with auth and payload", async () => {
    localStorage.setItem("intrax_token", "panel-secret");
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      if (url === "/api/v1/enrollment/tokens" && method === "GET") {
        return jsonResponse([ENROLL_TOKEN]);
      }
      if (url === "/api/v1/enrollment/tokens" && method === "POST") {
        expect(JSON.parse(String(init?.body))).toMatchObject({
          client_id: "office-nas",
          ttl_secs: 900,
          max_uses: 2,
          replace_existing: true,
          allow_tunnels: [{ tunnel_type: "tcp", public_ports: [2222], domain_suffix: null }],
        });
        return jsonResponse({ token: "enr_a1b2c3d4e5f6_secret", record: ENROLL_TOKEN }, 201);
      }
      if (url === "/api/v1/enrollment/tokens/a1b2c3d4e5f6/revoke" && method === "POST") {
        return jsonResponse({ ...ENROLL_TOKEN, status: "revoked", revoked_at: 123 });
      }
      return jsonResponse({});
    });
    const list = await fetchEnrollmentTokens();
    expect(list[0].id).toBe("a1b2c3d4e5f6");
    expect(list[0].status).toBe("active");
    expect((fetchMock.mock.calls[0][1] as RequestInit).headers).toMatchObject({
      Authorization: "Bearer panel-secret",
    });
    const created = await createEnrollmentToken({
      client_id: "office-nas",
      ttl_secs: 900,
      max_uses: 2,
      allow_tunnels: [{ tunnel_type: "tcp", public_ports: [2222], domain_suffix: null }],
      replace_existing: true,
    });
    expect(created.token).toBe("enr_a1b2c3d4e5f6_secret");
    expect(created.record.client_id).toBe("office-nas");
    const revoked = await revokeEnrollmentToken("a1b2c3d4e5f6");
    expect(revoked.status).toBe("revoked");
    const revokeCall = fetchMock.mock.calls.find(([input]) => String(input).endsWith("/revoke"));
    const revokeInit = revokeCall?.[1] as RequestInit | undefined;
    expect(revokeInit?.method).toBe("POST");
    localStorage.removeItem("intrax_token");
  });

  it("maps 404/501 on enrollment endpoints to disabled error", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("", { status: 501 }));
    await expect(fetchEnrollmentTokens()).rejects.toThrow("enrollment not enabled");
    await expect(createEnrollmentToken({ client_id: "edge" })).rejects.toThrow(
      "enrollment not enabled",
    );
    await expect(revokeEnrollmentToken("a1b2c3d4e5f6")).rejects.toThrow("enrollment not enabled");
  });

  it("parses system enrollment summary and registry cert_not_after", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url === "/api/v1/system") {
        return jsonResponse({
          enrollment: {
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
          },
          rotation: {
            enabled: true,
            port: 7443,
            server_name: "localhost",
            renew_before_days: 14,
            check_interval_secs: 600,
            last_check_at: 100,
            last_success_at: 120,
            last_error: null,
            last_cert_not_after: 1900000000,
          },
        });
      }
      if (url === "/api/v1/clients") {
        return jsonResponse([
          {
            client_id: "office-nas",
            enabled: true,
            created_at: 1,
            allow_tunnels: [],
            online: true,
            cert_not_after: 1234567890,
          },
        ]);
      }
      return jsonResponse({});
    });
    const system = await fetchSystem();
    expect(system.enrollment).toMatchObject({
      enabled: true,
      port: 7443,
      active_tokens: 2,
      total_tokens: 5,
      clients_with_cert: 3,
      clients_expiring_soon: 1,
    });
    expect(system.rotation).toMatchObject({
      enabled: true,
      port: 7443,
      server_name: "localhost",
      renew_before_days: 14,
      last_success_at: 120,
    });
    const clients = await fetchRegistryClients();
    expect(clients[0].cert_not_after).toBe(1234567890);
  });
});
