import { afterEach, describe, expect, it, vi } from "vitest";
import { addTunnel } from "./api";

afterEach(() => vi.restoreAllMocks());

describe("addTunnel", () => {
  it("posts to /api/v1/tunnels", async () => {
    const spy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValue(new Response(null, { status: 204 }));
    await addTunnel({
      type: "tcp",
      local_host: "127.0.0.1",
      local_port: 22,
      public_port: 2222,
      tls_terminate: false,
    });
    expect(spy.mock.calls[0][0]).toBe("/api/v1/tunnels");
    expect((spy.mock.calls[0][1] as RequestInit).method).toBe("POST");
  });
});
