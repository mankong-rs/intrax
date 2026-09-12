import { afterEach, describe, expect, it, vi } from "vitest";
import { fetchClientLogs, fetchMeta } from "./api";

afterEach(() => vi.restoreAllMocks());

describe("fetchMeta", () => {
  it("parses role", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify({ role: "client", version: "0.1.0" }), { status: 200 }),
    );
    expect((await fetchMeta()).role).toBe("client");
  });
});

describe("fetchClientLogs", () => {
  it("passes level and limit", async () => {
    const spy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValue(new Response("[]", { status: 200 }));
    await fetchClientLogs("warn", 50);
    expect(spy.mock.calls[0][0]).toBe("/api/v1/logs?level=warn&limit=50");
  });
});
