import type { ReactNode } from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { useI18n } from "@/i18n";
import type {
  AcmeStatus,
  BuildInfo,
  EnrollmentSummary,
  InspectorStatus,
  RotationStatus,
  OidcStatus,
  Http3Status,
  CertificateInfo,
  ClientSystemConfig,
  LinuxProbeDetail,
  ServerStatus,
  FailoverStatus,
  ServerSystemConfig,
  StorageSnapshot,
  SystemHost,
  SystemPeer,
  SystemPeers,
  SystemProcess,
  TelemetryStatus,
  FastpathFlows,
  FastpathFallbacks,
} from "@/lib/api";
import { formatBps, formatBytes, formatDuration } from "@/lib/format";

const OK =
  "border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-500/30 dark:bg-emerald-500/15 dark:text-emerald-300";
const WARN =
  "border-amber-200 bg-amber-50 text-amber-800 dark:border-amber-500/30 dark:bg-amber-500/15 dark:text-amber-300";

function Field({ label, value }: { label: string; value: ReactNode }) {
  return (
    <div className="flex min-w-0 flex-col gap-0.5">
      <span className="break-words text-xs text-muted-foreground">{label}</span>
      <span className="break-all font-mono text-sm">{value ?? "—"}</span>
    </div>
  );
}

export function BuildInfoCard({ build }: { build?: BuildInfo | null }) {
  const { t } = useI18n();
  if (!build) {
    return (
      <Card className="min-w-0">
        <CardHeader>
          <CardTitle>{t("system.build.title")}</CardTitle>
          <CardDescription>{t("system.build.descEmpty")}</CardDescription>
        </CardHeader>
      </Card>
    );
  }
  return (
    <Card className="min-w-0">
      <CardHeader>
        <CardTitle>{t("system.build.title")}</CardTitle>
        <CardDescription>{t("system.build.desc")}</CardDescription>
      </CardHeader>
      <CardContent className="grid grid-cols-2 gap-4 md:grid-cols-3">
        <Field label={t("system.field.version")} value={build.version} />
        <Field label={t("system.field.protocol")} value={build.protocol_version} />
        <Field label={t("system.field.gitSha")} value={build.git_sha ?? t("common.unknown")} />
        <Field label={t("system.field.target")} value={build.target} />
        <Field label={t("system.field.osArch")} value={`${build.os}/${build.arch}`} />
        <Field label={t("system.field.profile")} value={build.profile} />
        <div className="col-span-2 flex flex-col gap-1 md:col-span-1">
          <span className="text-xs text-muted-foreground">{t("system.field.features")}</span>
          <div className="flex flex-wrap gap-1">
            {build.features?.length ? (
              build.features.map((f) => (
                <Badge key={f} variant="secondary" className="font-mono">
                  {f}
                </Badge>
              ))
            ) : (
              <span className="text-sm text-muted-foreground">—</span>
            )}
          </div>
        </div>
      </CardContent>
    </Card>
  );
}

export function HostProcessCard({
  host,
  process,
}: {
  host?: SystemHost | null;
  process?: SystemProcess | null;
}) {
  const { t } = useI18n();
  const total = host?.memory_total_bytes ?? 0;
  const used = host?.memory_used_bytes ?? 0;
  const pct = total > 0 ? Math.min(100, Math.round((used / total) * 100)) : 0;
  return (
    <Card className="min-w-0">
      <CardHeader>
        <CardTitle>{t("system.host.title")}</CardTitle>
        <CardDescription>{t("system.host.desc")}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="grid grid-cols-2 gap-4 md:grid-cols-3">
          <Field label={t("system.host.hostname")} value={host?.hostname ?? "—"} />
          <Field label={t("system.host.os")} value={host?.os_name ?? "—"} />
          <Field label={t("system.host.osVersion")} value={host?.os_version ?? "—"} />
          <Field label={t("system.host.kernel")} value={host?.kernel_version ?? "—"} />
          <Field
            label={t("system.host.cpu")}
            value={
              host?.cpu_count != null ? t("system.host.cores", { count: host.cpu_count }) : "—"
            }
          />
          <Field
            label={t("system.host.loadAvg")}
            value={host?.load_avg ? host.load_avg.map((v) => v.toFixed(2)).join(" / ") : "—"}
          />
          <Field label={t("system.host.process")} value={process ? `pid ${process.pid}` : "—"} />
          <Field
            label={t("system.host.processUptime")}
            value={process ? formatDuration(process.uptime_secs) : "—"}
          />
          <Field
            label={t("system.host.rss")}
            value={process?.rss_bytes != null ? formatBytes(process.rss_bytes) : "—"}
          />
          <Field
            label={t("system.host.cpuPercent")}
            value={process?.cpu_percent != null ? `${process.cpu_percent.toFixed(1)}%` : "—"}
          />
          <Field
            label={t("system.host.openFds")}
            value={process?.open_fds != null ? String(process.open_fds) : "—"}
          />
          <Field
            label={t("system.host.startedAt")}
            value={process ? new Date(process.started_at * 1000).toLocaleString() : "—"}
          />
        </div>
        <div className="flex flex-col gap-1.5">
          <div className="flex items-center justify-between text-xs text-muted-foreground">
            <span>{t("system.host.memory")}</span>
            <span>
              {total > 0 ? `${formatBytes(used)} / ${formatBytes(total)} (${pct}%)` : "—"}
            </span>
          </div>
          <Progress value={pct} />
        </div>
      </CardContent>
    </Card>
  );
}

export function ConfigSummaryCard({
  config,
}: {
  config?: ServerSystemConfig | ClientSystemConfig | null;
}) {
  const { t } = useI18n();
  if (!config) {
    return (
      <Card className="min-w-0">
        <CardHeader>
          <CardTitle>{t("system.config.title")}</CardTitle>
          <CardDescription>{t("system.config.descEmpty")}</CardDescription>
        </CardHeader>
      </Card>
    );
  }
  const server = "bind" in config ? config : null;
  const client = "server_addr" in config ? config : null;
  return (
    <Card className="min-w-0">
      <CardHeader>
        <CardTitle>{t("system.config.title")}</CardTitle>
        <CardDescription>{t("system.config.desc")}</CardDescription>
      </CardHeader>
      <CardContent className="grid grid-cols-2 gap-4 md:grid-cols-3">
        <Field label={t("system.config.configPath")} value={config.config_path ?? "—"} />
        <Field label={t("system.config.transport")} value={config.transport} />
        {server ? (
          <>
            <Field
              label={t("system.config.bindControl")}
              value={`${server.bind}:${server.control_port}`}
            />
            <Field
              label={t("system.config.httpHttps")}
              value={`${server.http_port ?? "—"} / ${server.https_port ?? "—"}`}
            />
            <Field
              label={t("system.config.dashboard")}
              value={`${server.dashboard_bind}:${server.dashboard_port ?? "—"}`}
            />
            <Field
              label={t("system.config.ledger")}
              value={server.ledger_enabled ? t("common.enabled") : t("common.disabled")}
            />
            <Field
              label={t("system.config.audit")}
              value={server.audit_enabled ? t("common.enabled") : t("common.disabled")}
            />
            {server.audit_max_bytes != null ? (
              <Field
                label={t("system.config.auditRotation")}
                value={
                  server.audit_max_bytes === 0
                    ? t("common.disabled")
                    : `${Math.round((server.audit_max_bytes / 1048576) * 10) / 10} MiB × ${server.audit_max_files ?? "—"}`
                }
              />
            ) : null}
            <Field
              label={t("system.config.limits")}
              value={server.limits_enabled ? t("common.enabled") : t("common.disabled")}
            />
            {server.max_clients != null ? (
              <Field label={t("system.config.maxClients")} value={String(server.max_clients)} />
            ) : null}
            {server.data_mux ? (
              <Field
                label={t("system.config.dataMux")}
                value={`${server.data_mux} (${server.data_mux_connections ?? "—"} conns × ${server.data_mux_streams ?? "—"} streams)`}
              />
            ) : null}
            {server.public_egress_bps ? (
              <Field
                label={t("system.config.capacity")}
                value={formatBps(server.public_egress_bps)}
              />
            ) : null}
          </>
        ) : null}
        {client ? (
          <>
            <Field
              label={t("system.config.clientId")}
              value={client.client_id ?? t("system.config.clientIdUnset")}
            />
            <Field
              label={t("system.config.server")}
              value={`${client.server_addr}:${client.server_port}`}
            />
            <Field
              label={t("system.config.dashboard")}
              value={`${client.dashboard_bind}:${client.dashboard_port ?? "—"}`}
            />
            <Field label={t("system.config.tunnels")} value={String(client.tunnels)} />
            {client.data_mux ? (
              <Field
                label={t("system.config.dataMux")}
                value={`${client.data_mux} (${client.data_mux_connections ?? "—"} conns × ${client.data_mux_streams ?? "—"} streams)`}
              />
            ) : null}
          </>
        ) : null}
        <div className="flex flex-col gap-1">
          <span className="text-xs text-muted-foreground">{t("system.config.linuxFastpath")}</span>
          <div className="flex gap-1">
            <Badge variant="outline" className="font-mono">
              ktls={config.linux?.ktls ?? "off"}
            </Badge>
            <Badge variant="outline" className="font-mono">
              zero_copy={config.linux?.zero_copy ?? "off"}
            </Badge>
          </div>
        </div>
      </CardContent>
    </Card>
  );
}

export function CapacityCard({
  observedEgress,
  observedIngress,
  publicEgress,
  utilization,
}: {
  observedEgress: number;
  observedIngress: number;
  publicEgress: number;
  utilization: number;
}) {
  const { t } = useI18n();
  const pct = Math.min(100, Math.max(0, utilization));
  return (
    <Card className="min-w-0">
      <CardHeader>
        <CardTitle>{t("system.capacity.title")}</CardTitle>
        <CardDescription>{t("system.capacity.desc")}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="grid grid-cols-2 gap-4 md:grid-cols-4">
          <Field label={t("system.capacity.observedEgress")} value={formatBps(observedEgress)} />
          <Field label={t("system.capacity.observedIngress")} value={formatBps(observedIngress)} />
          <Field
            label={t("system.capacity.reference")}
            value={publicEgress > 0 ? formatBps(publicEgress) : "—"}
          />
          <Field
            label={t("system.capacity.utilization")}
            value={publicEgress > 0 ? `${utilization.toFixed(1)}%` : "—"}
          />
        </div>
        {publicEgress > 0 ? (
          <>
            <Progress value={pct} />
            {utilization >= 95 ? (
              <Badge variant="outline" className={WARN}>
                {t("system.capacity.critical")}
              </Badge>
            ) : utilization >= 80 ? (
              <Badge variant="outline" className={WARN}>
                {t("system.capacity.high")}
              </Badge>
            ) : null}
          </>
        ) : null}
      </CardContent>
    </Card>
  );
}

function CapBadge({ label, ok }: { label: string; ok: boolean }) {
  const { t } = useI18n();
  return (
    <Badge variant="outline" className={ok ? OK : WARN}>
      {label}: {t(ok ? "system.fastpath.available" : "system.fastpath.unavailable")}
    </Badge>
  );
}

export function FastpathCard({
  probe,
  flows,
  fallbacks,
}: {
  probe?: LinuxProbeDetail | null;
  flows?: FastpathFlows | null;
  fallbacks?: FastpathFallbacks | null;
}) {
  const { t } = useI18n();
  const p = probe ?? {
    basic_ktls: false,
    online_rekey: false,
    splice: false,
    enabled_ktls: false,
    enabled_splice: false,
    disable_reason: t("system.fastpath.notProbed"),
  };
  const yesNo = (value: boolean) => (value ? t("system.fastpath.yes") : t("system.fastpath.no"));
  return (
    <Card className="min-w-0">
      <CardHeader>
        <CardTitle>{t("system.fastpath.title")}</CardTitle>
        <CardDescription>{t("system.fastpath.desc")}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="flex flex-wrap items-center gap-2">
          <CapBadge label={t("system.fastpath.capKtlsBasic")} ok={p.basic_ktls} />
          <CapBadge label={t("system.fastpath.capOnlineRekey")} ok={p.online_rekey} />
          <CapBadge label={t("system.fastpath.capSplice")} ok={p.splice} />
          <Badge variant="outline" className={p.enabled_ktls ? OK : undefined}>
            {t("system.fastpath.enabledKtls", { value: yesNo(p.enabled_ktls) })}
          </Badge>
          <Badge variant="outline" className={p.enabled_splice ? OK : undefined}>
            {t("system.fastpath.enabledSplice", { value: yesNo(p.enabled_splice) })}
          </Badge>
        </div>
        {p.disable_reason ? (
          <div className="break-words rounded-md border border-border/60 bg-muted/40 px-3 py-2 text-xs text-muted-foreground">
            {p.disable_reason}
          </div>
        ) : null}
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-4">
          <Field label={t("system.fastpath.spliceFlows")} value={String(flows?.splice ?? 0)} />
          <Field label={t("system.fastpath.ktlsCopyFlows")} value={String(flows?.ktls_copy ?? 0)} />
          <Field
            label={t("system.fastpath.userspaceFlows")}
            value={String(flows?.userspace ?? 0)}
          />
          <Field
            label={t("system.fastpath.fallbackRateLimited")}
            value={String(fallbacks?.rate_limited ?? 0)}
          />
          <Field
            label={t("system.fastpath.fallbackZeroCopyOff")}
            value={String(fallbacks?.zero_copy_off ?? 0)}
          />
          <Field
            label={t("system.fastpath.fallbackSpliceUnsupported")}
            value={String(fallbacks?.splice_unsupported ?? 0)}
          />
          <Field
            label={t("system.fastpath.fallbackKtlsUnavailable")}
            value={String(fallbacks?.ktls_unavailable ?? 0)}
          />
        </div>
      </CardContent>
    </Card>
  );
}

export function PeerCard({
  peers,
  peer,
}: {
  peers?: SystemPeers | null;
  peer?: SystemPeer | null;
}) {
  const { t } = useI18n();
  if (peers) {
    return (
      <Card className="min-w-0">
        <CardHeader>
          <CardTitle>{t("system.peers.title")}</CardTitle>
          <CardDescription>
            {t("system.peers.desc", { total: peers.total, unknown: peers.unknown })}
          </CardDescription>
        </CardHeader>
        <CardContent>
          {peers.by_version.length === 0 ? (
            <div className="text-sm text-muted-foreground">{t("system.peers.empty")}</div>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t("system.peers.version")}</TableHead>
                  <TableHead>{t("system.peers.platform")}</TableHead>
                  <TableHead>{t("system.peers.protocol")}</TableHead>
                  <TableHead>{t("system.peers.count")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {peers.by_version.map((p) => (
                  <TableRow key={`${p.version}-${p.platform}-${p.protocol}`}>
                    <TableCell className="font-mono">{p.version}</TableCell>
                    <TableCell className="font-mono">{p.platform}</TableCell>
                    <TableCell className="font-mono">{p.protocol}</TableCell>
                    <TableCell>{p.count}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
    );
  }
  return (
    <Card className="min-w-0">
      <CardHeader>
        <CardTitle>{t("system.peer.title")}</CardTitle>
        <CardDescription>{t("system.peer.desc")}</CardDescription>
      </CardHeader>
      <CardContent className="grid grid-cols-2 gap-4 md:grid-cols-3">
        <Field
          label={t("system.peer.serverVersion")}
          value={peer?.server_version ?? t("common.unknown")}
        />
        <Field
          label={t("system.peer.serverPlatform")}
          value={peer?.server_platform ?? t("common.unknown")}
        />
        <Field
          label={t("system.peer.protocol")}
          value={peer?.protocol_version ?? t("common.unknown")}
        />
        <Field
          label={t("system.peer.sessionId")}
          value={peer?.session_id != null ? String(peer.session_id) : "—"}
        />
        <Field
          label={t("system.peer.connectedAt")}
          value={
            peer?.connected_since ? new Date(peer.connected_since * 1000).toLocaleString() : "—"
          }
        />
        <Field
          label={t("system.peer.lastPong")}
          value={peer?.last_pong_at ? new Date(peer.last_pong_at * 1000).toLocaleString() : "—"}
        />
      </CardContent>
    </Card>
  );
}

export function CertificateCard({ certificates }: { certificates?: CertificateInfo[] | null }) {
  const { t } = useI18n();
  if (!certificates) {
    return (
      <Card className="min-w-0">
        <CardHeader>
          <CardTitle>{t("system.certs.title")}</CardTitle>
          <CardDescription>{t("system.certs.descEmpty")}</CardDescription>
        </CardHeader>
      </Card>
    );
  }
  return (
    <Card className="min-w-0">
      <CardHeader>
        <CardTitle>{t("system.certs.title")}</CardTitle>
        <CardDescription>{t("system.certs.desc")}</CardDescription>
      </CardHeader>
      <CardContent>
        {certificates.length === 0 ? (
          <div className="text-sm text-muted-foreground">{t("system.certs.empty")}</div>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t("system.certs.kind")}</TableHead>
                <TableHead>{t("system.certs.subject")}</TableHead>
                <TableHead>{t("system.certs.notAfter")}</TableHead>
                <TableHead>{t("system.certs.remaining")}</TableHead>
                <TableHead>{t("system.certs.status")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {certificates.map((c) => (
                <TableRow key={c.kind}>
                  <TableCell className="font-mono">{c.kind}</TableCell>
                  <TableCell className="font-mono text-xs">{c.subject ?? "—"}</TableCell>
                  <TableCell className="font-mono text-xs">
                    {c.not_after != null ? new Date(c.not_after * 1000).toLocaleString() : "—"}
                  </TableCell>
                  <TableCell className="font-mono text-xs">
                    {c.days_remaining != null
                      ? t("system.certs.daysRemaining", { days: c.days_remaining })
                      : "—"}
                  </TableCell>
                  <TableCell>
                    {c.error ? (
                      <Badge variant="destructive" title={c.error}>
                        {t("system.certs.parseFailed")}
                      </Badge>
                    ) : c.expired ? (
                      <Badge variant="destructive">{t("system.certs.expired")}</Badge>
                    ) : c.expiring_soon ? (
                      <Badge variant="outline" className={WARN}>
                        {t("system.certs.expiringSoon")}
                      </Badge>
                    ) : (
                      <Badge variant="outline" className={OK}>
                        {t("system.certs.ok")}
                      </Badge>
                    )}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </CardContent>
    </Card>
  );
}

function StorageEntryBadge({ enabled, ready }: { enabled: boolean; ready: boolean }) {
  const { t } = useI18n();
  if (!enabled) return <Badge variant="outline">{t("common.disabled")}</Badge>;
  return (
    <Badge variant="outline" className={ready ? OK : WARN}>
      {ready ? t("system.storage.ready") : t("system.storage.notReady")}
    </Badge>
  );
}

export function StorageCard({ storage }: { storage?: StorageSnapshot | null }) {
  const { t } = useI18n();
  if (!storage) return null;
  return (
    <Card className="min-w-0">
      <CardHeader>
        <CardTitle>{t("system.storage.title")}</CardTitle>
        <CardDescription>{t("system.storage.desc")}</CardDescription>
      </CardHeader>
      <CardContent className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <div className="flex flex-col gap-2 rounded-md border border-border/60 p-3">
          <div className="flex items-center justify-between">
            <span className="text-sm font-medium">{t("system.storage.ledger")}</span>
            <StorageEntryBadge enabled={storage.ledger.enabled} ready={storage.ledger.ready} />
          </div>
          <div className="grid grid-cols-2 gap-3">
            <Field label={t("system.storage.files")} value={String(storage.ledger.files)} />
            <Field label={t("system.storage.size")} value={formatBytes(storage.ledger.bytes)} />
          </div>
        </div>
        <div className="flex flex-col gap-2 rounded-md border border-border/60 p-3">
          <div className="flex items-center justify-between">
            <span className="text-sm font-medium">{t("system.storage.audit")}</span>
            <StorageEntryBadge enabled={storage.audit.enabled} ready={storage.audit.ready} />
          </div>
          <div className="grid grid-cols-3 gap-3">
            <Field label={t("system.storage.files")} value={String(storage.audit.files)} />
            <Field label={t("system.storage.backups")} value={String(storage.audit.backups)} />
            <Field label={t("system.storage.size")} value={formatBytes(storage.audit.bytes)} />
          </div>
        </div>
      </CardContent>
    </Card>
  );
}

export interface MuxCardStatus {
  enabled?: boolean;
  connections?: number;
  total_connections?: number;
  streams_opened?: number;
  fallback_total?: number;
  open_timeouts_total?: number;
  ping_timeouts_total?: number;
  connections_evicted_total?: number;
  queued_frames?: number;
  queued_bytes?: number;
  control_frames_total?: number;
  flow_control_stalls_total?: number;
  auth_failures?: number;
}

export function MuxCard({
  config,
  status,
}: {
  config?: {
    mode?: string;
    connections?: number;
    streams?: number;
  } | null;
  status?: MuxCardStatus | null;
}) {
  const { t } = useI18n();
  const enabled = status?.enabled;
  return (
    <Card className="min-w-0">
      <CardHeader>
        <CardTitle>{t("system.mux.title")}</CardTitle>
        <CardDescription>{t("system.mux.desc")}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="flex flex-wrap items-center gap-2">
          <Badge variant="outline" className="font-mono">
            data_mux={config?.mode ?? "off"}
          </Badge>
          <Badge variant="outline" className="font-mono">
            {t("system.mux.pool", {
              connections: config?.connections ?? "—",
              streams: config?.streams ?? "—",
            })}
          </Badge>
          {enabled !== undefined ? (
            <Badge variant="outline" className={enabled ? OK : undefined}>
              {enabled
                ? t("common.enabled")
                : config?.mode === "auto"
                  ? t("system.mux.idle")
                  : t("common.disabled")}
            </Badge>
          ) : null}
        </div>
        <div className="grid grid-cols-2 gap-3 md:grid-cols-5">
          <Field
            label={t("system.mux.activeConnections")}
            value={String(status?.connections ?? 0)}
          />
          {status?.total_connections != null ? (
            <Field
              label={t("system.mux.totalConnections")}
              value={String(status.total_connections)}
            />
          ) : null}
          <Field
            label={t("system.mux.streamsOpened")}
            value={String(status?.streams_opened ?? 0)}
          />
          {status?.fallback_total != null ? (
            <Field label={t("system.mux.fallbackTotal")} value={String(status.fallback_total)} />
          ) : null}
          {status?.open_timeouts_total != null ? (
            <Field
              label={t("system.mux.openTimeouts")}
              value={String(status.open_timeouts_total)}
            />
          ) : null}
          {status?.ping_timeouts_total != null ? (
            <Field
              label={t("system.mux.pingTimeouts")}
              value={String(status.ping_timeouts_total)}
            />
          ) : null}
          {status?.connections_evicted_total != null ? (
            <Field
              label={t("system.mux.connectionEvictions")}
              value={String(status.connections_evicted_total)}
            />
          ) : null}
          {status?.queued_frames != null ? (
            <Field
              label={t("system.mux.queue")}
              value={`${status.queued_frames} / ${formatBytes(status.queued_bytes ?? 0)}`}
            />
          ) : null}
          {status?.control_frames_total != null ? (
            <Field
              label={t("system.mux.controlFrames")}
              value={String(status.control_frames_total)}
            />
          ) : null}
          {status?.flow_control_stalls_total != null ? (
            <Field
              label={t("system.mux.flowStalls")}
              value={String(status.flow_control_stalls_total)}
            />
          ) : null}
          {status?.auth_failures != null ? (
            <Field label={t("system.mux.authFailures")} value={String(status.auth_failures)} />
          ) : null}
        </div>
      </CardContent>
    </Card>
  );
}

export function AcmeCard({
  acme,
  onRenew,
  canRenew = true,
  renewing = false,
}: {
  acme?: AcmeStatus | null;
  onRenew?: () => void | Promise<void>;
  canRenew?: boolean;
  renewing?: boolean;
}) {
  const { t } = useI18n();
  if (!acme) return null;
  return (
    <Card className="min-w-0">
      <CardHeader>
        <CardTitle>{t("system.acme.title")}</CardTitle>
        <CardDescription>{t("system.acme.desc")}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="flex flex-wrap items-center gap-2">
          <Badge variant="outline" className={acme.enabled ? OK : undefined}>
            {acme.enabled ? t("common.enabled") : t("common.disabled")}
          </Badge>
          <Badge variant="outline" className="font-mono">
            renew_before={acme.renew_before_days}d
          </Badge>
          <Badge variant="outline" className="font-mono">
            check={acme.check_interval_secs}s timeout={acme.timeout_secs}s
          </Badge>
          <Badge variant="outline" className="font-mono">
            {acme.challenge ?? "http-01"}
          </Badge>
          {acme.dns_hook_configured ? (
            <Badge variant="outline" className="font-mono">
              {t("system.acme.dnsHook")}
            </Badge>
          ) : null}
          {acme.eab_enabled ? (
            <Badge variant="outline" className="font-mono">
              {t("system.acme.eab")}
            </Badge>
          ) : null}
          {onRenew ? (
            <Button
              variant="outline"
              size="sm"
              disabled={!canRenew || renewing || !acme.enabled}
              onClick={() => void onRenew()}
            >
              {renewing ? t("system.acme.renewing") : t("system.acme.renew")}
            </Button>
          ) : null}
        </div>
        <div className="grid grid-cols-2 gap-4 md:grid-cols-3">
          <Field label={t("system.acme.domains")} value={acme.domains.join(", ") || "—"} />
          <Field label={t("system.acme.directory")} value={acme.directory_url} />
          <Field
            label={t("system.acme.challenge")}
            value={
              acme.dns_hook_configured
                ? t("system.acme.dnsHookConfigured", {
                    challenge: acme.challenge ?? "http-01",
                  })
                : (acme.challenge ?? "http-01")
            }
          />
          <Field
            label={t("system.acme.renewals")}
            value={t("system.acme.renewalsValue", {
              ok: acme.renewals_success_total,
              failed: acme.renewals_failure_total,
            })}
          />
          <Field
            label={t("system.acme.lastSuccess")}
            value={
              acme.last_success_at ? new Date(acme.last_success_at * 1000).toLocaleString() : "—"
            }
          />
          <Field
            label={t("system.acme.lastAttempt")}
            value={
              acme.last_attempt_at ? new Date(acme.last_attempt_at * 1000).toLocaleString() : "—"
            }
          />
          <Field
            label={t("system.acme.nextCheck")}
            value={acme.next_check_at ? new Date(acme.next_check_at * 1000).toLocaleString() : "—"}
          />
        </div>
        {acme.last_error ? (
          <div className="rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 font-mono text-xs text-destructive">
            {acme.last_error}
          </div>
        ) : null}
      </CardContent>
    </Card>
  );
}

export function TelemetryCard({ telemetry }: { telemetry?: TelemetryStatus | null }) {
  const { t } = useI18n();
  if (!telemetry) return null;
  return (
    <Card className="min-w-0">
      <CardHeader>
        <CardTitle>{t("system.telemetry.title")}</CardTitle>
        <CardDescription>{t("system.telemetry.desc")}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="flex flex-wrap items-center gap-2">
          <Badge variant="outline" className={telemetry.enabled ? OK : undefined}>
            {telemetry.enabled ? t("common.enabled") : t("common.disabled")}
          </Badge>
          <Badge variant="outline" className="font-mono">
            interval={telemetry.interval_secs}s timeout={telemetry.timeout_secs}s
          </Badge>
        </div>
        <div className="grid grid-cols-2 gap-4 md:grid-cols-3">
          <Field label={t("system.telemetry.endpoint")} value={telemetry.endpoint ?? "—"} />
          <Field label={t("system.telemetry.service")} value={telemetry.service_name} />
          <Field
            label={t("system.telemetry.headers")}
            value={
              telemetry.headers_env
                ? t("system.telemetry.headersValue", {
                    env: telemetry.headers_env,
                    state: telemetry.headers_configured
                      ? t("system.telemetry.configured")
                      : t("system.telemetry.unset"),
                  })
                : "—"
            }
          />
          <Field
            label={t("system.telemetry.metricsExports")}
            value={t("system.telemetry.exportsValue", {
              ok: telemetry.metrics_exports_success_total,
              failed: telemetry.metrics_exports_failure_total,
            })}
          />
          <Field
            label={t("system.telemetry.tracesExports")}
            value={t("system.telemetry.exportsValue", {
              ok: telemetry.traces_exports_success_total,
              failed: telemetry.traces_exports_failure_total,
            })}
          />
          <Field
            label={t("system.telemetry.spansDropped")}
            value={String(telemetry.spans_dropped_total)}
          />
          <Field
            label={t("system.telemetry.lastSuccess")}
            value={
              telemetry.last_success_at
                ? new Date(telemetry.last_success_at * 1000).toLocaleString()
                : "—"
            }
          />
        </div>
        {telemetry.last_error ? (
          <div className="rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 font-mono text-xs text-destructive">
            {telemetry.last_error}
          </div>
        ) : null}
      </CardContent>
    </Card>
  );
}

export function InspectorCard({ inspector }: { inspector?: InspectorStatus | null }) {
  const { t } = useI18n();
  if (!inspector) return null;
  return (
    <Card className="min-w-0">
      <CardHeader>
        <CardTitle>{t("system.inspector.title")}</CardTitle>
        <CardDescription>{t("system.inspector.desc")}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="flex flex-wrap items-center gap-2">
          <Badge variant="outline" className={inspector.enabled ? OK : undefined}>
            {inspector.enabled ? t("common.enabled") : t("common.disabled")}
          </Badge>
          <Badge variant="outline" className="font-mono">
            {t("system.inspector.memoryRing")}
          </Badge>
        </div>
        <div className="grid grid-cols-2 gap-4 md:grid-cols-3">
          <Field
            label={t("system.inspector.buffer")}
            value={`${inspector.stored_events} / ${inspector.max_events}`}
          />
          <Field label={t("system.inspector.evicted")} value={String(inspector.evicted_total)} />
          <Field label={t("system.inspector.scope")} value={t("system.inspector.scopeValue")} />
        </div>
      </CardContent>
    </Card>
  );
}

export function OidcCard({ oidc }: { oidc?: OidcStatus | null }) {
  const { t } = useI18n();
  if (!oidc) return null;
  return (
    <Card className="min-w-0">
      <CardHeader>
        <CardTitle>{t("system.oidc.title")}</CardTitle>
        <CardDescription>{t("system.oidc.desc")}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="flex flex-wrap items-center gap-2">
          <Badge variant="outline" className={oidc.enabled ? OK : undefined}>
            {oidc.enabled ? t("common.enabled") : t("common.disabled")}
          </Badge>
          <Badge variant="outline" className="font-mono">
            cookie={oidc.cookie_secure}
          </Badge>
          {oidc.enabled ? (
            <Badge variant="outline" className="font-mono">
              {oidc.client_secret_configured
                ? t("system.oidc.secretConfigured")
                : t("system.oidc.secretPkce")}
            </Badge>
          ) : null}
        </div>
        <div className="grid grid-cols-2 gap-4 md:grid-cols-3">
          <Field label={t("system.oidc.issuer")} value={oidc.issuer_url || "—"} />
          <Field label={t("system.oidc.clientId")} value={oidc.client_id || "—"} />
          <Field label={t("system.oidc.scopes")} value={oidc.scopes.join(" ") || "—"} />
          <Field
            label={t("system.oidc.whitelists")}
            value={t("system.oidc.whitelistsValue", {
              emails: oidc.allowed_emails,
              domains: oidc.allowed_domains,
              groups: oidc.allowed_groups,
            })}
          />
          <Field label={t("system.oidc.groupsClaim")} value={oidc.groups_claim} />
          <Field
            label={t("system.oidc.sessions")}
            value={`${oidc.active_sessions} / ${oidc.max_sessions}`}
          />
          <Field label={t("system.oidc.sessionTtl")} value={`${oidc.session_ttl_secs}s`} />
        </div>
      </CardContent>
    </Card>
  );
}

export function EnrollmentCard({ enrollment }: { enrollment?: EnrollmentSummary | null }) {
  const { t } = useI18n();
  if (!enrollment) {
    return (
      <Card className="min-w-0">
        <CardHeader>
          <CardTitle>{t("system.enrollment.title")}</CardTitle>
          <CardDescription>{t("system.enrollment.descEmpty")}</CardDescription>
        </CardHeader>
      </Card>
    );
  }
  return (
    <Card className="min-w-0">
      <CardHeader>
        <div className="flex flex-wrap items-center gap-2">
          <CardTitle>{t("system.enrollment.title")}</CardTitle>
          <Badge variant="outline" className={enrollment.enabled ? OK : undefined}>
            {enrollment.enabled ? t("common.enabled") : t("common.disabled")}
          </Badge>
        </div>
        <CardDescription>{t("system.enrollment.desc")}</CardDescription>
      </CardHeader>
      <CardContent className="grid grid-cols-2 gap-4 md:grid-cols-4">
        <Field
          label={t("system.enrollment.port")}
          value={enrollment.port != null ? String(enrollment.port) : "—"}
        />
        <Field
          label={t("system.enrollment.tokens")}
          value={t("system.enrollment.tokensValue", {
            active: enrollment.active_tokens,
            total: enrollment.total_tokens,
          })}
        />
        <Field
          label={t("system.enrollment.clientsWithCert")}
          value={String(enrollment.clients_with_cert)}
        />
        <Field
          label={t("system.enrollment.clientsExpiring")}
          value={String(enrollment.clients_expiring_soon)}
        />
        {enrollment.cert_validity_days != null && enrollment.cert_validity_days > 0 ? (
          <Field
            label={t("system.enrollment.certValidity")}
            value={t("system.enrollment.daysValue", {
              days: enrollment.cert_validity_days,
            })}
          />
        ) : null}
        {enrollment.token_default_ttl_secs != null && enrollment.token_default_ttl_secs > 0 ? (
          <Field
            label={t("system.enrollment.tokenTtl")}
            value={`${enrollment.token_default_ttl_secs}s`}
          />
        ) : null}
        {enrollment.max_tokens != null && enrollment.max_tokens > 0 ? (
          <Field label={t("system.enrollment.maxTokens")} value={String(enrollment.max_tokens)} />
        ) : null}
        {enrollment.max_connections != null && enrollment.max_connections > 0 ? (
          <Field
            label={t("system.enrollment.maxConnections")}
            value={String(enrollment.max_connections)}
          />
        ) : null}
      </CardContent>
    </Card>
  );
}

function formatTs(ts?: number | null): string {
  return ts != null ? new Date(ts * 1000).toLocaleString() : "—";
}

export function RotationCard({ rotation }: { rotation?: RotationStatus | null }) {
  const { t } = useI18n();
  if (!rotation) return null;
  return (
    <Card className="min-w-0">
      <CardHeader>
        <div className="flex flex-wrap items-center gap-2">
          <CardTitle>{t("system.rotation.title")}</CardTitle>
          <Badge variant="outline" className={rotation.enabled ? OK : undefined}>
            {rotation.enabled ? t("common.enabled") : t("common.disabled")}
          </Badge>
        </div>
        <CardDescription>{t("system.rotation.desc")}</CardDescription>
      </CardHeader>
      <CardContent className="grid grid-cols-2 gap-4 md:grid-cols-4">
        <Field
          label={t("system.rotation.port")}
          value={rotation.port != null ? String(rotation.port) : "—"}
        />
        <Field
          label={t("system.rotation.renewBefore")}
          value={t("system.rotation.daysValue", { days: rotation.renew_before_days })}
        />
        <Field
          label={t("system.rotation.checkInterval")}
          value={`${rotation.check_interval_secs}s`}
        />
        <Field label={t("system.rotation.serverName")} value={rotation.server_name ?? "—"} />
        <Field label={t("system.rotation.lastCheck")} value={formatTs(rotation.last_check_at)} />
        <Field
          label={t("system.rotation.lastSuccess")}
          value={formatTs(rotation.last_success_at)}
        />
        <Field
          label={t("system.rotation.certNotAfter")}
          value={formatTs(rotation.last_cert_not_after)}
        />
        {rotation.last_error ? (
          <div className="col-span-2 rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 font-mono text-xs text-destructive md:col-span-4">
            {t("system.rotation.lastError")}: {rotation.last_error}
          </div>
        ) : null}
      </CardContent>
    </Card>
  );
}

export function ServersCard({
  servers,
  failover,
  onSwitch,
  canSwitch = false,
}: {
  servers?: ServerStatus[] | null;
  failover?: FailoverStatus | null;
  onSwitch?: (name: string) => void;
  canSwitch?: boolean;
}) {
  const { t } = useI18n();
  if (!servers || servers.length === 0) return null;
  return (
    <Card className="min-w-0">
      <CardHeader>
        <CardTitle>{t("system.servers.title")}</CardTitle>
        <CardDescription>
          {t("system.servers.desc")}
          {failover ? t("system.servers.descTotal", { total: failover.total }) : ""}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t("system.servers.name")}</TableHead>
              <TableHead>{t("system.servers.endpoint")}</TableHead>
              <TableHead>{t("system.servers.priority")}</TableHead>
              <TableHead>{t("system.servers.transport")}</TableHead>
              <TableHead>{t("system.servers.status")}</TableHead>
              <TableHead>{t("system.servers.lastSuccess")}</TableHead>
              <TableHead>{t("system.servers.lastError")}</TableHead>
              {onSwitch ? <TableHead>{t("common.actions")}</TableHead> : null}
            </TableRow>
          </TableHeader>
          <TableBody>
            {servers.map((sv) => (
              <TableRow key={sv.name}>
                <TableCell className="font-mono">
                  {sv.name}
                  {sv.active ? (
                    <Badge variant="outline" className="ml-2">
                      {t("system.servers.active")}
                    </Badge>
                  ) : null}
                </TableCell>
                <TableCell className="font-mono text-xs">
                  {sv.addr}:{sv.port}
                </TableCell>
                <TableCell>{sv.priority}</TableCell>
                <TableCell className="font-mono">{sv.transport}</TableCell>
                <TableCell>
                  <Badge
                    variant="outline"
                    className={
                      sv.status === "connected"
                        ? OK
                        : sv.status === "failed"
                          ? "border-destructive/40 text-destructive"
                          : undefined
                    }
                  >
                    {sv.status}
                  </Badge>
                </TableCell>
                <TableCell className="font-mono text-xs">
                  {sv.last_success ? new Date(sv.last_success * 1000).toLocaleTimeString() : "—"}
                </TableCell>
                <TableCell
                  className="max-w-64 truncate font-mono text-xs"
                  title={sv.last_error ?? ""}
                >
                  {sv.last_error ?? "—"}
                </TableCell>
                {onSwitch ? (
                  <TableCell>
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={!canSwitch || sv.active}
                      onClick={() => onSwitch(sv.name)}
                    >
                      {t("system.servers.switch")}
                    </Button>
                  </TableCell>
                ) : null}
              </TableRow>
            ))}
          </TableBody>
        </Table>
        {failover?.last ? (
          <div className="text-xs text-muted-foreground">
            {t("system.servers.recentFailover", {
              from: failover.last.from,
              to: failover.last.to,
              reason: failover.last.reason,
              time: new Date(failover.last.at * 1000).toLocaleString(),
            })}
          </div>
        ) : null}
      </CardContent>
    </Card>
  );
}

export function Http3Card({ http3 }: { http3?: Http3Status | null }) {
  const { t } = useI18n();
  if (!http3) {
    return (
      <Card className="min-w-0">
        <CardHeader>
          <CardTitle>{t("system.http3.title")}</CardTitle>
          <CardDescription>{t("system.http3.descEmpty")}</CardDescription>
        </CardHeader>
        <CardContent>
          <span className="text-sm text-muted-foreground">{t("system.http3.unsupported")}</span>
        </CardContent>
      </Card>
    );
  }
  const listening = http3.enabled && http3.listening;
  return (
    <Card className="min-w-0">
      <CardHeader>
        <div className="flex flex-wrap items-center gap-2">
          <CardTitle>{t("system.http3.title")}</CardTitle>
          <Badge variant="outline" className={listening ? OK : WARN}>
            {listening
              ? t("system.http3.listening")
              : http3.enabled
                ? t("system.http3.notListening")
                : t("common.disabled")}
          </Badge>
        </div>
        <CardDescription>{t("system.http3.desc")}</CardDescription>
      </CardHeader>
      <CardContent className="grid grid-cols-2 gap-4 md:grid-cols-3">
        <Field label={t("system.http3.port")} value={http3.port} />
        <Field label={t("system.http3.enabled")} value={http3.enabled ? "true" : "false"} />
        <Field label={t("system.http3.isListening")} value={http3.listening ? "true" : "false"} />
        <Field
          label={t("system.http3.maxConcurrentStreams")}
          value={http3.max_concurrent_streams}
        />
        <Field label={t("system.http3.maxConnections")} value={http3.max_connections} />
        <Field label={t("system.http3.idleTimeout")} value={`${http3.idle_timeout_secs}s`} />
        <Field
          label={t("system.http3.advertiseAltSvc")}
          value={http3.advertise_alt_svc ? "true" : "false"}
        />
        <Field label={t("system.http3.activeConnections")} value={http3.active_connections} />
        <Field label={t("system.http3.activeStreams")} value={http3.active_streams} />
        <Field label={t("system.http3.totalConnections")} value={http3.total_connections} />
        <Field label={t("system.http3.rejectedConnections")} value={http3.rejected_connections} />
        <Field label={t("system.http3.handshakeFailures")} value={http3.handshake_failures} />
      </CardContent>
    </Card>
  );
}
