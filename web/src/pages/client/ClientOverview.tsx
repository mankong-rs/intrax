import { useEffect, useRef, useState } from "react";
import { Empty } from "@/components/Empty";
import { KpiCard } from "@/components/KpiCard";
import { ThroughputChart } from "@/components/ThroughputChart";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardTitle } from "@/components/ui/card";
import { fetchClientStatus, type ClientStatus } from "@/lib/api";
import { formatBps, formatBytes, formatDuration } from "@/lib/format";
import type { SeriesPoint } from "@/store/live";

function stateBadge(state: ClientStatus["connection"]["state"]) {
  if (state === "connected") return <Badge variant="ok">connected</Badge>;
  if (state === "reconnecting") return <Badge variant="warn">reconnecting</Badge>;
  return <Badge variant="neutral">connecting</Badge>;
}

export function ClientOverview() {
  const [status, setStatus] = useState<ClientStatus | null>(null);
  const [series, setSeries] = useState<SeriesPoint[]>([]);
  const prev = useRef<{ t: number; e: number; i: number } | null>(null);

  useEffect(() => {
    let alive = true;
    const tick = () =>
      fetchClientStatus()
        .then((s) => {
          if (alive) setStatus(s);
        })
        .catch(() => {});
    tick();
    const h = setInterval(tick, 1000);
    return () => {
      alive = false;
      clearInterval(h);
    };
  }, []);

  useEffect(() => {
    if (!status) return;
    const e = status.tunnels.reduce((a, t) => a + t.bytes_egress, 0);
    const i = status.tunnels.reduce((a, t) => a + t.bytes_ingress, 0);
    const now = Date.now();
    const p = prev.current;
    if (p) {
      const dt = Math.max(0.001, (now - p.t) / 1000);
      setSeries((s) =>
        [...s, { ts: now, egress_bps: (e - p.e) / dt, ingress_bps: (i - p.i) / dt }].slice(-300),
      );
    }
    prev.current = { t: now, e, i };
  }, [status]);

  if (!status) return <Empty title="加载中…" />;

  const last = series[series.length - 1];
  const conn = status.connection;
  const since = conn.state === "connected" && conn.since ? conn.since : null;

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardContent className="flex flex-wrap items-center gap-4 text-sm">
          <div className="flex items-center gap-2">
            <span className="text-[var(--muted)]">状态</span>
            {stateBadge(conn.state)}
          </div>
          <div className="text-[var(--muted)]">
            服务端{" "}
            <span className="text-[var(--foreground)]">
              {status.server_addr}:{status.server_port}
            </span>{" "}
            · {status.transport}
          </div>
          <div className="text-[var(--muted)]">
            重连 <span className="text-[var(--foreground)]">{status.reconnect_count}</span>
          </div>
          <div className="text-[var(--muted)]">
            RTT{" "}
            <span className="text-[var(--foreground)]">
              {status.heartbeat_rtt_ms != null ? `${status.heartbeat_rtt_ms} ms` : "—"}
            </span>
          </div>
          {since ? (
            <div className="text-[var(--muted)]">
              已连接{" "}
              <span className="text-[var(--foreground)]">
                {formatDuration(Math.floor(Date.now() / 1000) - since)}
              </span>
            </div>
          ) : null}
        </CardContent>
      </Card>

      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <KpiCard title="Up / s" value={formatBps(last?.egress_bps ?? 0)} />
        <KpiCard title="Down / s" value={formatBps(last?.ingress_bps ?? 0)} />
        <KpiCard title="Tunnels" value={String(status.tunnels.length)} />
        <KpiCard
          title="Total up"
          value={formatBytes(status.tunnels.reduce((a, t) => a + t.bytes_egress, 0))}
        />
      </div>

      <Card>
        <CardContent>
          <CardTitle>Throughput (live)</CardTitle>
          <div className="mt-2">
            {series.length > 1 ? <ThroughputChart data={series} /> : <Empty title="等待数据…" />}
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardContent>
          <CardTitle>最近事件</CardTitle>
          <div className="mt-2 flex flex-col gap-1 text-xs">
            {status.events.length === 0 ? (
              <Empty title="暂无事件" />
            ) : (
              status.events
                .slice(-20)
                .reverse()
                .map((e) => (
                  <div key={`${e.ts}-${e.target}-${e.message}`} className="flex gap-2">
                    <span className="text-[var(--muted)]">{e.level}</span>
                    <span className="text-[var(--muted)]">{e.target}</span>
                    <span>{e.message}</span>
                  </div>
                ))
            )}
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
