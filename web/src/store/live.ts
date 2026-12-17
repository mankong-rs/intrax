import { create } from "zustand";
import type { ClientView, FastpathLive, LiveView, TunnelView } from "@/lib/api";

export const SERIES_MAX = 300;

export interface SeriesPoint {
  ts: number;
  egress_bps: number;
  ingress_bps: number;
}

interface Totals {
  active_flows: number;
  bytes_egress: number;
  bytes_ingress: number;
  egress_bps: number;
  ingress_bps: number;
}

interface LiveState {
  tunnels: TunnelView[];
  clients: ClientView[];
  totals: Totals;
  series: SeriesPoint[];
  lastUpdated: number;
  sessionsOnline: number;
  uptimeSecs: number;
  totalErrors: number;
  fastpath: FastpathLive | null;
  apply: (view: LiveView, ts: number) => void;
  reset: () => void;
}

function sumBps<T extends { egress_bps: number; ingress_bps: number }>(rows: T[]) {
  return rows.reduce((a, r) => ({ e: a.e + r.egress_bps, i: a.i + r.ingress_bps }), { e: 0, i: 0 });
}

const emptyTotals: Totals = {
  active_flows: 0,
  bytes_egress: 0,
  bytes_ingress: 0,
  egress_bps: 0,
  ingress_bps: 0,
};

export const useLiveStore = create<LiveState>((set) => ({
  tunnels: [],
  clients: [],
  totals: emptyTotals,
  series: [],
  lastUpdated: 0,
  sessionsOnline: 0,
  uptimeSecs: 0,
  totalErrors: 0,
  fastpath: null,
  apply: (view, ts) =>
    set((s) => {
      const bps = sumBps(view.tunnels);
      const point: SeriesPoint = { ts, egress_bps: bps.e, ingress_bps: bps.i };
      const series = [...s.series, point].slice(-SERIES_MAX);
      return {
        tunnels: view.tunnels,
        clients: view.clients,
        totals: {
          active_flows: view.total_active_flows,
          bytes_egress: view.total_bytes_egress,
          bytes_ingress: view.total_bytes_ingress,
          egress_bps: bps.e,
          ingress_bps: bps.i,
        },
        series,
        lastUpdated: ts,
        sessionsOnline: view.sessions_online ?? 0,
        uptimeSecs: view.uptime_secs ?? 0,
        totalErrors: view.total_errors ?? 0,
        fastpath: view.fastpath ?? null,
      };
    }),
  reset: () =>
    set({
      tunnels: [],
      clients: [],
      totals: emptyTotals,
      series: [],
      lastUpdated: 0,
      sessionsOnline: 0,
      uptimeSecs: 0,
      totalErrors: 0,
      fastpath: null,
    }),
}));
