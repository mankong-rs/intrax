import { afterEach, describe, expect, it, vi } from "vitest";
import { fetchLimits, fetchReport, type LiveView } from "./api";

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
