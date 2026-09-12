import { afterEach, describe, expect, it, vi } from "vitest";
import { fetchSessions, saveLimitsConfig } from "./api";

afterEach(() => vi.restoreAllMocks());

describe("fetchSessions", () => {
  it("parses sessions", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(
        JSON.stringify([{ owner: "session-1", session_id: 1, connected_since: 0, tunnels: [] }]),
        { status: 200 },
      ),
    );
    expect((await fetchSessions())[0].owner).toBe("session-1");
  });
});

describe("saveLimitsConfig", () => {
  it("throws on 401", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("", { status: 401 }));
    await expect(
      saveLimitsConfig({
        default: { daily_egress_bytes: 0, egress_bps: 0, burst_bytes: 0 },
        tunnels: {},
      }),
    ).rejects.toThrow("unauthorized");
  });
});
