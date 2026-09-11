import { Empty } from "@/components/Empty";
import { KpiCard } from "@/components/KpiCard";
import { ThroughputChart } from "@/components/ThroughputChart";
import { Card, CardContent, CardTitle } from "@/components/ui/card";
import { Table, TBody, TD, TH, THead, TR } from "@/components/ui/table";
import { formatBps, formatBytes, formatDuration } from "@/lib/format";
import { useLiveStore } from "@/store/live";

export function Overview() {
  const totals = useLiveStore((s) => s.totals);
  const tunnels = useLiveStore((s) => s.tunnels);
  const clients = useLiveStore((s) => s.clients);
  const series = useLiveStore((s) => s.series);
  const uptime = Math.floor((Date.now() - (series[0]?.ts ?? Date.now())) / 1000);

  const top = [...tunnels].sort((a, b) => b.bytes_egress - a.bytes_egress).slice(0, 5);

  return (
    <div className="flex flex-col gap-4">
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <KpiCard title="Egress / s" value={formatBps(totals.egress_bps)} />
        <KpiCard title="Ingress / s" value={formatBps(totals.ingress_bps)} />
        <KpiCard title="Active flows" value={String(totals.active_flows)} />
        <KpiCard
          title="Uptime (buffer)"
          value={formatDuration(uptime)}
          hint={`${tunnels.length} tunnels · ${clients.length} clients`}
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

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card>
          <CardContent>
            <CardTitle>Top tunnels by egress</CardTitle>
            <Table className="mt-2">
              <THead>
                <TR>
                  <TH>id</TH>
                  <TH>egress/s</TH>
                  <TH>total egress</TH>
                </TR>
              </THead>
              <TBody>
                {top.map((t) => (
                  <TR key={t.id}>
                    <TD>{t.id}</TD>
                    <TD>{formatBps(t.egress_bps)}</TD>
                    <TD>{formatBytes(t.bytes_egress)}</TD>
                  </TR>
                ))}
              </TBody>
            </Table>
            {top.length === 0 ? <Empty title="暂无隧道" /> : null}
          </CardContent>
        </Card>

        <Card>
          <CardContent>
            <CardTitle>Clients</CardTitle>
            <Table className="mt-2">
              <THead>
                <TR>
                  <TH>id</TH>
                  <TH>flows</TH>
                  <TH>egress</TH>
                </TR>
              </THead>
              <TBody>
                {clients.slice(0, 5).map((c) => (
                  <TR key={c.id}>
                    <TD>{c.id}</TD>
                    <TD>{c.active_flows}</TD>
                    <TD>{formatBytes(c.bytes_egress)}</TD>
                  </TR>
                ))}
              </TBody>
            </Table>
            {clients.length === 0 ? <Empty title="暂无客户端" /> : null}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
