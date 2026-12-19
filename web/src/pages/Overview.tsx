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
import { useI18n } from "@/i18n";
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
  const { t } = useI18n();
  const uptime = liveUptime || system?.process?.uptime_secs || 0;
  const totalEgress = tunnels.reduce((a, t) => a + t.bytes_egress, 0);
  const totalIngress = tunnels.reduce((a, t) => a + t.bytes_ingress, 0);
  const top = [...tunnels].sort((a, b) => b.bytes_egress - a.bytes_egress).slice(0, 5);
  const sessionByClient = new Map((sessions ?? []).map((s) => [s.client_id ?? s.owner, s]));

  const cards = [
    {
      title: t("overview.egressTitle"),
      value: formatBps(totals.egress_bps),
      badge: t("overview.egressBadge", { count: tunnels.length }),
      trend: "up" as const,
      hint: t("overview.egressHint"),
      detail: t("overview.totalEgress", { bytes: formatBytes(totalEgress) }),
    },
    {
      title: t("overview.ingressTitle"),
      value: formatBps(totals.ingress_bps),
      badge: t("overview.ingressBadge", { count: clients.length }),
      trend: "up" as const,
      hint: t("overview.ingressHint"),
      detail: t("overview.totalIngress", { bytes: formatBytes(totalIngress) }),
    },
    {
      title: t("overview.activeFlowsTitle"),
      value: String(totals.active_flows),
      badge: t("overview.activeFlowsBadge", { count: sessionsOnline }),
      trend: "neutral" as const,
      hint: t("overview.activeFlowsHint"),
      detail: t("overview.activeFlowsDetail", {
        errors: totalErrors,
        sessions: sessions?.length ?? 0,
      }),
    },
    {
      title: t("overview.uptimeTitle"),
      value: formatDuration(uptime),
      badge: `v${meta?.version ?? "?"}`,
      trend: "neutral" as const,
      hint: t("overview.uptimeHint"),
      detail: `${system?.host?.os_name ?? meta?.build?.os ?? t("common.unknown")} · ${system?.host?.arch ?? meta?.build?.arch ?? t("common.unknown")}`,
    },
  ];

  const fpProbe = system?.fastpath?.probe;
  const fpFlows = system?.fastpath?.flows ?? liveFastpath?.flows;
  const fpFallbacks = system?.fastpath?.fallbacks ?? liveFastpath?.fallbacks;
  const yesNo = (value: boolean) => (value ? t("system.fastpath.yes") : t("system.fastpath.no"));

  return (
    <div className="flex flex-col gap-4">
      <SectionCards items={cards} />

      <Card>
        <CardContent className="flex flex-wrap items-center gap-3 py-3 text-xs text-muted-foreground">
          <span className="text-foreground">{t("overview.system")}</span>
          <Badge variant="outline" className="font-mono">
            v{meta?.version ?? t("common.unknown")}
          </Badge>
          <Badge variant="outline" className="font-mono">
            {t("overview.protoBadge", {
              version: meta?.protocol_version ?? t("common.unknown"),
            })}
          </Badge>
          {meta?.build ? (
            <>
              <span>{meta.build.target}</span>
              <span>·</span>
              <span>{meta.build.profile}</span>
              <span>·</span>
              <span className="font-mono">{meta.build.git_sha ?? t("common.unknown")}</span>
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
            {t("overview.systemLink")}
          </a>
        </CardContent>
      </Card>

      {fpProbe ? (
        <Card>
          <CardHeader className="flex flex-row flex-wrap items-center gap-2 space-y-0">
            <CardTitle className="text-sm">{t("system.fastpath.title")}</CardTitle>
            <Badge variant="outline">
              {t("system.fastpath.capKtlsBasic")}: {yesNo(fpProbe.basic_ktls)}
            </Badge>
            <Badge variant="outline">
              {t("system.fastpath.capOnlineRekey")}: {yesNo(fpProbe.online_rekey)}
            </Badge>
            <Badge variant="outline">
              {t("system.fastpath.capSplice")}: {yesNo(fpProbe.splice)}
            </Badge>
            <Badge variant={fpProbe.enabled_ktls ? "default" : "secondary"}>
              {fpProbe.enabled_ktls
                ? t("overview.fastpathEnabled")
                : t("overview.fastpathFallback")}
            </Badge>
            {fpProbe.disable_reason ? (
              <span className="text-xs text-muted-foreground">{fpProbe.disable_reason}</span>
            ) : null}
          </CardHeader>
          <CardContent className="grid grid-cols-2 gap-2 text-xs text-muted-foreground md:grid-cols-6">
            <span>
              {t("system.fastpath.spliceFlows")}: {fpFlows?.splice ?? 0}
            </span>
            <span>
              {t("system.fastpath.ktlsCopyFlows")}: {fpFlows?.ktls_copy ?? 0}
            </span>
            <span>
              {t("system.fastpath.userspaceFlows")}: {fpFlows?.userspace ?? 0}
            </span>
            <span>
              {t("system.fastpath.fallbackRateLimited")}: {fpFallbacks?.rate_limited ?? 0}
            </span>
            <span>
              {t("system.fastpath.fallbackZeroCopyOff")}: {fpFallbacks?.zero_copy_off ?? 0}
            </span>
            <span>
              {t("system.fastpath.fallbackSpliceUnsupported")}:{" "}
              {fpFallbacks?.splice_unsupported ?? 0}
            </span>
          </CardContent>
        </Card>
      ) : null}

      <ChartAreaInteractive data={series} />

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>{t("overview.topTunnels")}</CardTitle>
          </CardHeader>
          <CardContent>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t("overview.colId")}</TableHead>
                  <TableHead>{t("overview.colEgressPerSec")}</TableHead>
                  <TableHead>{t("overview.colIngressPerSec")}</TableHead>
                  <TableHead>{t("overview.colFlows")}</TableHead>
                  <TableHead>{t("overview.colErrors")}</TableHead>
                  <TableHead>{t("overview.colQuota")}</TableHead>
                  <TableHead>{t("overview.colTotalEgress")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {top.map((tunnel) => (
                  <TableRow key={tunnel.id}>
                    <TableCell className="font-medium">{tunnel.id}</TableCell>
                    <TableCell>{formatBps(tunnel.egress_bps)}</TableCell>
                    <TableCell>{formatBps(tunnel.ingress_bps)}</TableCell>
                    <TableCell>{tunnel.active_flows}</TableCell>
                    <TableCell>{tunnel.errors}</TableCell>
                    <TableCell>
                      <QuotaBar quota={tunnel.daily_quota} used={tunnel.used_today} />
                    </TableCell>
                    <TableCell>{formatBytes(tunnel.bytes_egress)}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
            {top.length === 0 ? <Empty title={t("overview.emptyTunnels")} /> : null}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>{t("overview.clients")}</CardTitle>
          </CardHeader>
          <CardContent>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t("overview.colClient")}</TableHead>
                  <TableHead>{t("overview.colVersion")}</TableHead>
                  <TableHead>{t("overview.colFlows")}</TableHead>
                  <TableHead>{t("overview.colEgressPerSec")}</TableHead>
                  <TableHead>{t("overview.colEgress")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {clients.slice(0, 5).map((c) => {
                  const s = sessionByClient.get(c.id);
                  return (
                    <TableRow key={c.id}>
                      <TableCell className="font-medium">{c.id}</TableCell>
                      <TableCell className="font-mono text-xs">
                        {s?.client_version ?? t("common.unknown")}
                      </TableCell>
                      <TableCell>{c.active_flows}</TableCell>
                      <TableCell>{formatBps(c.egress_bps)}</TableCell>
                      <TableCell>{formatBytes(c.bytes_egress)}</TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
            {clients.length === 0 ? <Empty title={t("overview.emptyClients")} /> : null}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
