import { ChartAreaInteractive } from "@/components/chart-area-interactive";
import { Empty } from "@/components/Empty";
import { QuotaBar } from "@/components/QuotaBar";
import { SectionCards } from "@/components/section-cards";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { fetchSessions, fetchSystem } from "@/lib/api";
import { formatBps, formatBytes, formatDuration } from "@/lib/format";
import { usePolling } from "@/lib/hooks";
import { useAppStore } from "@/store/app";
import { useLiveStore } from "@/store/live";

export function Overview() {
  const totals = useLiveStore((s) => s.totals);
  const tunnels = useLiveStore((s) => s.tunnels);
  const clients = useLiveStore((s) => s.clients);
  const series = useLiveStore((s) => s.series);
  const sessionsOnline = useLiveStore((s) => s.sessionsOnline);
  const liveUptime = useLiveStore((s) => s.uptimeSecs);
  const totalErrors = useLiveStore((s) => s.totalErrors);
  const liveFastpath = useLiveStore((s) => s.fastpath);
  const meta = useAppStore((s) => s.meta);
  const { data: system } = usePolling(fetchSystem, 5000, true);
  const { data: sessions } = usePolling(fetchSessions, 5000, true);
  const uptime = liveUptime || system?.process?.uptime_secs || 0;
  const totalEgress = tunnels.reduce((a, t) => a + t.bytes_egress, 0);
  const totalIngress = tunnels.reduce((a, t) => a + t.bytes_ingress, 0);
  const top = [...tunnels].sort((a, b) => b.bytes_egress - a.bytes_egress).slice(0, 5);
  const sessionByClient = new Map((sessions ?? []).map((s) => [s.client_id ?? s.owner, s]));

  const cards = [
    {
      title: "Egress / s",
      value: formatBps(totals.egress_bps),
      badge: `${tunnels.length} tunnels`,
      trend: "up" as const,
      hint: "Realtime egress throughput",
      detail: `${formatBytes(totalEgress)} total egress`,
    },
    {
      title: "Ingress / s",
      value: formatBps(totals.ingress_bps),
      badge: `${clients.length} clients`,
      trend: "up" as const,
      hint: "Realtime ingress throughput",
      detail: `${formatBytes(totalIngress)} total ingress`,
    },
    {
      title: "Active flows",
      value: String(totals.active_flows),
      badge: `${sessionsOnline} sessions`,
      trend: "neutral" as const,
      hint: "Active relay flows",
      detail: `${totalErrors} errors · ${sessions?.length ?? 0} online sessions`,
    },
    {
      title: "Uptime",
      value: formatDuration(uptime),
      badge: `v${meta?.version ?? "?"}`,
      trend: "neutral" as const,
      hint: "Process uptime",
      detail: `${system?.host?.os_name ?? meta?.build?.os ?? "unknown"} · ${system?.host?.arch ?? meta?.build?.arch ?? "unknown"}`,
    },
  ];

  const fpProbe = system?.fastpath?.probe;
  const fpFlows = system?.fastpath?.flows ?? liveFastpath?.flows;
  const fpFallbacks = system?.fastpath?.fallbacks ?? liveFastpath?.fallbacks;

  return (
    <div className="flex flex-col gap-4">
      <SectionCards items={cards} />

      <Card>
        <CardContent className="flex flex-wrap items-center gap-3 py-3 text-xs text-muted-foreground">
          <span className="text-foreground">System</span>
          <Badge variant="outline" className="font-mono">
            v{meta?.version ?? "unknown"}
          </Badge>
          <Badge variant="outline" className="font-mono">
            proto {meta?.protocol_version ?? "unknown"}
          </Badge>
          {meta?.build ? (
            <>
              <span>{meta.build.target}</span>
              <span>·</span>
              <span>{meta.build.profile}</span>
              <span>·</span>
              <span className="font-mono">{meta.build.git_sha ?? "unknown"}</span>
            </>
          ) : null}
          {system?.host ? (
            <>
              <span>·</span>
              <span>
                {system.host.hostname ?? "—"} / {system.host.kernel_version ?? "—"}
              </span>
            </>
          ) : null}
          <a className="ml-auto text-primary underline-offset-4 hover:underline" href="/system">
            查看系统详情 →
          </a>
        </CardContent>
      </Card>

      {fpProbe ? (
        <Card>
          <CardHeader className="flex flex-row flex-wrap items-center gap-2 space-y-0">
            <CardTitle className="text-sm">Linux fastpath</CardTitle>
            <Badge variant="outline">basic kTLS: {fpProbe.basic_ktls ? "yes" : "no"}</Badge>
            <Badge variant="outline">rekey: {fpProbe.online_rekey ? "yes" : "no"}</Badge>
            <Badge variant="outline">splice: {fpProbe.splice ? "yes" : "no"}</Badge>
            <Badge variant={fpProbe.enabled_ktls ? "default" : "secondary"}>
              {fpProbe.enabled_ktls ? "enabled" : "fallback userspace"}
            </Badge>
            {fpProbe.disable_reason ? (
              <span className="text-xs text-muted-foreground">{fpProbe.disable_reason}</span>
            ) : null}
          </CardHeader>
          <CardContent className="grid grid-cols-2 gap-2 text-xs text-muted-foreground md:grid-cols-6">
            <span>splice: {fpFlows?.splice ?? 0}</span>
            <span>ktls copy: {fpFlows?.ktls_copy ?? 0}</span>
            <span>userspace: {fpFlows?.userspace ?? 0}</span>
            <span>rate limited: {fpFallbacks?.rate_limited ?? 0}</span>
            <span>zero_copy off: {fpFallbacks?.zero_copy_off ?? 0}</span>
            <span>splice fallback: {fpFallbacks?.splice_unsupported ?? 0}</span>
          </CardContent>
        </Card>
      ) : null}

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
                  <TableHead>ingress/s</TableHead>
                  <TableHead>flows</TableHead>
                  <TableHead>errors</TableHead>
                  <TableHead>quota</TableHead>
                  <TableHead>total egress</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {top.map((t) => (
                  <TableRow key={t.id}>
                    <TableCell className="font-medium">{t.id}</TableCell>
                    <TableCell>{formatBps(t.egress_bps)}</TableCell>
                    <TableCell>{formatBps(t.ingress_bps)}</TableCell>
                    <TableCell>{t.active_flows}</TableCell>
                    <TableCell>{t.errors}</TableCell>
                    <TableCell>
                      <QuotaBar quota={t.daily_quota} used={t.used_today} />
                    </TableCell>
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
                  <TableHead>client</TableHead>
                  <TableHead>version</TableHead>
                  <TableHead>flows</TableHead>
                  <TableHead>egress/s</TableHead>
                  <TableHead>egress</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {clients.slice(0, 5).map((c) => {
                  const s = sessionByClient.get(c.id);
                  return (
                    <TableRow key={c.id}>
                      <TableCell className="font-medium">{c.id}</TableCell>
                      <TableCell className="font-mono text-xs">
                        {s?.client_version ?? "unknown"}
                      </TableCell>
                      <TableCell>{c.active_flows}</TableCell>
                      <TableCell>{formatBps(c.egress_bps)}</TableCell>
                      <TableCell>{formatBytes(c.bytes_egress)}</TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
            {clients.length === 0 ? <Empty title="暂无客户端" /> : null}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
