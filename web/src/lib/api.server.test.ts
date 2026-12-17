import { afterEach, describe, expect, it, vi } from "vitest";
import { fetchAudit, fetchSessions, reloadConfig, saveLimitsConfig } from "./api";
import type { LimitsConfig } from "./api";

afterEach(() => vi.restoreAllMocks());

const EMPTY_LIMIT = { daily_egress_bytes: 0, egress_bps: 0, burst_bytes: 0 };

describe("fetchSessions", () => {
  it("parses sessions including stable client_id", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(
        JSON.stringify([
          {
            owner: "session-1",
            session_id: 1,
            client_id: "office-nas",
            connected_since: 0,
            tunnels: [],
          },
        ]),
        { status: 200 },
      ),
    );
    const sessions = await fetchSessions();
    expect(sessions[0].owner).toBe("session-1");
    expect(sessions[0].client_id).toBe("office-nas");
  });
});

describe("saveLimitsConfig", () => {
  it("throws on 401", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("", { status: 401 }));
    const cfg: LimitsConfig = {
      default: EMPTY_LIMIT,
      tunnels: {},
      client_default: EMPTY_LIMIT,
      clients: {},
    };
    await expect(saveLimitsConfig(cfg)).rejects.toThrow("unauthorized");
  });

  it("sends client limits fields", async () => {
    const spy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValue(new Response(JSON.stringify({}), { status: 200 }));
    const cfg: LimitsConfig = {
      default: EMPTY_LIMIT,
      tunnels: {},
      client_default: { daily_egress_bytes: 100, egress_bps: 0, burst_bytes: 0 },
      clients: { "office-nas": { daily_egress_bytes: 50, egress_bps: 0, burst_bytes: 0 } },
    };
    await saveLimitsConfig(cfg);
    const init = spy.mock.calls[0][1] as RequestInit;
    const sent = JSON.parse(String(init.body)) as LimitsConfig;
    expect(sent.client_default.daily_egress_bytes).toBe(100);
    expect(sent.clients["office-nas"].daily_egress_bytes).toBe(50);
  });
});

describe("fetchAudit", () => {
  it("builds query and parses events", async () => {
    const spy = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(
        JSON.stringify([
          {
            ts: 100,
            action: "tunnel.open",
            actor: "client:office-nas",
            target: "tunnel:tcp:2222",
            outcome: "ok",
          },
        ]),
        { status: 200 },
      ),
    );
    const events = await fetchAudit({ limit: 50, action: "tunnel.open", before_ts: 200 });
    expect(spy.mock.calls[0][0]).toBe("/api/v1/audit?limit=50&action=tunnel.open&before_ts=200");
    expect(events[0].action).toBe("tunnel.open");
  });

  it("omits empty query", async () => {
    const spy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValue(new Response("[]", { status: 200 }));
    await fetchAudit();
    expect(spy.mock.calls[0][0]).toBe("/api/v1/audit");
  });
});

describe("reloadConfig", () => {
  it("posts and parses report", async () => {
    const spy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValue(
        new Response(JSON.stringify({ changed: ["limits"], warnings: ["bind"] }), { status: 200 }),
      );
    const report = await reloadConfig();
    expect(spy.mock.calls[0][0]).toBe("/api/v1/config/reload");
    expect((spy.mock.calls[0][1] as RequestInit).method).toBe("POST");
    expect(report.changed).toEqual(["limits"]);
    expect(report.warnings).toEqual(["bind"]);
  });

  it("throws unauthorized on 401", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("", { status: 401 }));
    await expect(reloadConfig()).rejects.toThrow("unauthorized");
  });
});
