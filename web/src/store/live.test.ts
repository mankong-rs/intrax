import { beforeEach, describe, expect, it } from "vitest";
import { SERIES_MAX, useLiveStore } from "./live";
import type { LiveView } from "@/lib/api";

function view(bps: number): LiveView {
  return {
    total_active_flows: 1,
    total_bytes_egress: 100,
    total_bytes_ingress: 50,
    tunnels: [
      {
        id: "tcp:1",
        active_flows: 1,
        total_flows: 1,
        bytes_egress: 100,
        bytes_ingress: 50,
        errors: 0,
        egress_bps: bps,
        ingress_bps: 0,
        daily_quota: 0,
        used_today: 0,
        remaining: 0,
        limited: false,
      },
    ],
    clients: [],
  };
}

describe("useLiveStore", () => {
  beforeEach(() => useLiveStore.getState().reset());

  it("stores latest view and appends a series point", () => {
    useLiveStore.getState().apply(view(10), 1000);
    useLiveStore.getState().apply(view(20), 1001);
    const s = useLiveStore.getState();
    expect(s.totals.egress_bps).toBe(20);
    expect(s.series).toHaveLength(2);
    expect(s.series[1].ts).toBe(1001);
  });

  it("truncates series to SERIES_MAX", () => {
    for (let i = 0; i < SERIES_MAX + 10; i++) {
      useLiveStore.getState().apply(view(i), 1000 + i);
    }
    expect(useLiveStore.getState().series.length).toBe(SERIES_MAX);
  });
});
