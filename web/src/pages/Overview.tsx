import { ChartAreaInteractive } from "@/components/chart-area-interactive";
import { Empty } from "@/components/Empty";
import { SectionCards } from "@/components/section-cards";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { formatBps, formatBytes, formatDuration } from "@/lib/format";
import { useLiveStore } from "@/store/live";

export function Overview() {
  const totals = useLiveStore((s) => s.totals);
  const tunnels = useLiveStore((s) => s.tunnels);
  const clients = useLiveStore((s) => s.clients);
  const series = useLiveStore((s) => s.series);
  const uptime = Math.floor((Date.now() - (series[0]?.ts ?? Date.now())) / 1000);
  const totalEgress = tunnels.reduce((a, t) => a + t.bytes_egress, 0);
  const totalIngress = tunnels.reduce((a, t) => a + t.bytes_ingress, 0);

  const top = [...tunnels].sort((a, b) => b.bytes_egress - a.bytes_egress).slice(0, 5);

  const cards = [
    {
      title: "Egress / s",
      value: formatBps(totals.egress_bps),
      badge: "live",
      trend: "up" as const,
      hint: "Realtime egress throughput",
      detail: `${formatBytes(totalEgress)} total · ${tunnels.length} tunnels`,
    },
    {
      title: "Ingress / s",
      value: formatBps(totals.ingress_bps),
      badge: "live",
      trend: "up" as const,
      hint: "Realtime ingress throughput",
      detail: `${formatBytes(totalIngress)} total · ${clients.length} clients`,
    },
    {
      title: "Active flows",
      value: String(totals.active_flows),
      badge: `${clients.length} clients`,
      trend: "neutral" as const,
      hint: "Active relay flows",
      detail: `${tunnels.length} tunnels online`,
    },
    {
      title: "Uptime (buffer)",
      value: formatDuration(uptime),
      badge: `${series.length} pts`,
      trend: "neutral" as const,
      hint: "Dashboard live buffer",
      detail: `${tunnels.length} tunnels · ${clients.length} clients`,
    },
  ];

  return (
    <div className="flex flex-col gap-4">
      <SectionCards items={cards} />

      <ChartAreaInteractive data={series} />

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Top tunnels by egress</CardTitle>
          </CardHeader>
          <CardContent>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>id</TableHead>
                  <TableHead>egress/s</TableHead>
                  <TableHead>total egress</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {top.map((t) => (
                  <TableRow key={t.id}>
                    <TableCell>{t.id}</TableCell>
                    <TableCell>{formatBps(t.egress_bps)}</TableCell>
                    <TableCell>{formatBytes(t.bytes_egress)}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
            {top.length === 0 ? <Empty title="暂无隧道" /> : null}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Clients</CardTitle>
          </CardHeader>
          <CardContent>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>id</TableHead>
                  <TableHead>flows</TableHead>
                  <TableHead>egress</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {clients.slice(0, 5).map((c) => (
                  <TableRow key={c.id}>
                    <TableCell>{c.id}</TableCell>
                    <TableCell>{c.active_flows}</TableCell>
                    <TableCell>{formatBytes(c.bytes_egress)}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
            {clients.length === 0 ? <Empty title="暂无客户端" /> : null}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
