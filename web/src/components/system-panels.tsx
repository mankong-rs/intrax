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
import type {
  AcmeStatus,
  BuildInfo,
  InspectorStatus,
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
import { formatBytes, formatDuration } from "@/lib/format";

const OK =
  "border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-500/30 dark:bg-emerald-500/15 dark:text-emerald-300";
const WARN =
  "border-amber-200 bg-amber-50 text-amber-800 dark:border-amber-500/30 dark:bg-amber-500/15 dark:text-amber-300";

function Field({ label, value }: { label: string; value: ReactNode }) {
  return (
    <div className="flex flex-col gap-0.5">
      <span className="text-xs text-muted-foreground">{label}</span>
      <span className="break-all font-mono text-sm">{value ?? "—"}</span>
    </div>
  );
}

export function BuildInfoCard({ build }: { build?: BuildInfo | null }) {
  if (!build) {
    return (
      <Card>
        <CardHeader>
          <CardTitle>版本与构建</CardTitle>
          <CardDescription>当前后端未提供构建元数据（旧版本 API）。</CardDescription>
        </CardHeader>
      </Card>
    );
  }
  return (
    <Card>
      <CardHeader>
        <CardTitle>版本与构建</CardTitle>
        <CardDescription>二进制版本、协议版本与编译目标。</CardDescription>
      </CardHeader>
      <CardContent className="grid grid-cols-2 gap-4 md:grid-cols-3">
        <Field label="version" value={build.version} />
        <Field label="protocol" value={build.protocol_version} />
        <Field label="git sha" value={build.git_sha ?? "unknown"} />
        <Field label="target" value={build.target} />
        <Field label="os / arch" value={`${build.os}/${build.arch}`} />
        <Field label="profile" value={build.profile} />
        <div className="col-span-2 flex flex-col gap-1 md:col-span-1">
          <span className="text-xs text-muted-foreground">features</span>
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
  const total = host?.memory_total_bytes ?? 0;
  const used = host?.memory_used_bytes ?? 0;
  const pct = total > 0 ? Math.min(100, Math.round((used / total) * 100)) : 0;
  return (
    <Card>
      <CardHeader>
        <CardTitle>主机与进程</CardTitle>
        <CardDescription>运行环境与资源占用（后台每 2s 采样缓存）。</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="grid grid-cols-2 gap-4 md:grid-cols-3">
          <Field label="hostname" value={host?.hostname ?? "—"} />
          <Field label="os" value={host?.os_name ?? "—"} />
          <Field label="os version" value={host?.os_version ?? "—"} />
          <Field label="kernel" value={host?.kernel_version ?? "—"} />
          <Field label="cpu" value={host?.cpu_count != null ? `${host.cpu_count} cores` : "—"} />
          <Field
            label="load avg"
            value={host?.load_avg ? host.load_avg.map((v) => v.toFixed(2)).join(" / ") : "—"}
          />
          <Field label="process" value={process ? `pid ${process.pid}` : "—"} />
          <Field
            label="process uptime"
            value={process ? formatDuration(process.uptime_secs) : "—"}
          />
          <Field
            label="process rss"
            value={process?.rss_bytes != null ? formatBytes(process.rss_bytes) : "—"}
          />
          <Field
            label="process cpu"
            value={process?.cpu_percent != null ? `${process.cpu_percent.toFixed(1)}%` : "—"}
          />
          <Field
            label="open fds"
            value={process?.open_fds != null ? String(process.open_fds) : "—"}
          />
          <Field
            label="started at"
            value={process ? new Date(process.started_at * 1000).toLocaleString() : "—"}
          />
        </div>
        <div className="flex flex-col gap-1.5">
          <div className="flex items-center justify-between text-xs text-muted-foreground">
            <span>memory</span>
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
  if (!config) {
    return (
      <Card>
        <CardHeader>
          <CardTitle>配置摘要</CardTitle>
          <CardDescription>当前后端未提供配置摘要。</CardDescription>
        </CardHeader>
      </Card>
    );
  }
  const server = "bind" in config ? config : null;
  const client = "server_addr" in config ? config : null;
  return (
    <Card>
      <CardHeader>
        <CardTitle>配置摘要</CardTitle>
        <CardDescription>仅展示脱敏字段；不包含 token、证书/私钥路径或内容。</CardDescription>
      </CardHeader>
      <CardContent className="grid grid-cols-2 gap-4 md:grid-cols-3">
        <Field label="config path" value={config.config_path ?? "—"} />
        <Field label="transport" value={config.transport} />
        {server ? (
          <>
            <Field label="bind / control" value={`${server.bind}:${server.control_port}`} />
            <Field
              label="http / https"
              value={`${server.http_port ?? "—"} / ${server.https_port ?? "—"}`}
            />
            <Field
              label="dashboard"
              value={`${server.dashboard_bind}:${server.dashboard_port ?? "—"}`}
            />
            <Field label="ledger" value={server.ledger_enabled ? "enabled" : "disabled"} />
            <Field label="audit" value={server.audit_enabled ? "enabled" : "disabled"} />
            {server.audit_max_bytes != null ? (
              <Field
                label="audit rotation"
                value={
                  server.audit_max_bytes === 0
                    ? "disabled"
                    : `${Math.round((server.audit_max_bytes / 1048576) * 10) / 10} MiB × ${server.audit_max_files ?? "—"}`
                }
              />
            ) : null}
            <Field label="limits" value={server.limits_enabled ? "enabled" : "disabled"} />
            {server.max_clients != null ? (
              <Field label="max clients" value={String(server.max_clients)} />
            ) : null}
            {server.data_mux ? (
              <Field
                label="data mux"
                value={`${server.data_mux} (${server.data_mux_connections ?? "—"} conns × ${server.data_mux_streams ?? "—"} streams)`}
              />
            ) : null}
          </>
        ) : null}
        {client ? (
          <>
            <Field label="client id" value={client.client_id ?? "unset"} />
            <Field label="server" value={`${client.server_addr}:${client.server_port}`} />
            <Field
              label="dashboard"
              value={`${client.dashboard_bind}:${client.dashboard_port ?? "—"}`}
            />
            <Field label="tunnels" value={String(client.tunnels)} />
            {client.data_mux ? (
              <Field
                label="data mux"
                value={`${client.data_mux} (${client.data_mux_connections ?? "—"} conns × ${client.data_mux_streams ?? "—"} streams)`}
              />
            ) : null}
          </>
        ) : null}
        <div className="flex flex-col gap-1">
          <span className="text-xs text-muted-foreground">linux fastpath config</span>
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

function CapBadge({ label, ok }: { label: string; ok: boolean }) {
  return (
    <Badge variant="outline" className={ok ? OK : WARN}>
      {label}: {ok ? "available" : "unavailable"}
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
  const p = probe ?? {
    basic_ktls: false,
    online_rekey: false,
    splice: false,
    enabled_ktls: false,
    enabled_splice: false,
    disable_reason: "not probed",
  };
  return (
    <Card>
      <CardHeader>
        <CardTitle>Linux 快路径</CardTitle>
        <CardDescription>启动探针能力、当前启用状态与活跃流模式/回退计数。</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="flex flex-wrap items-center gap-2">
          <CapBadge label="kTLS basic" ok={p.basic_ktls} />
          <CapBadge label="online rekey" ok={p.online_rekey} />
          <CapBadge label="splice" ok={p.splice} />
          <Badge variant="outline" className={p.enabled_ktls ? OK : undefined}>
            enabled kTLS: {p.enabled_ktls ? "yes" : "no"}
          </Badge>
          <Badge variant="outline" className={p.enabled_splice ? OK : undefined}>
            enabled splice: {p.enabled_splice ? "yes" : "no"}
          </Badge>
        </div>
        {p.disable_reason ? (
          <div className="rounded-md border border-border/60 bg-muted/40 px-3 py-2 text-xs text-muted-foreground">
            {p.disable_reason}
          </div>
        ) : null}
        <div className="grid grid-cols-3 gap-3 md:grid-cols-6">
          <Field label="splice flows" value={String(flows?.splice ?? 0)} />
          <Field label="ktls copy flows" value={String(flows?.ktls_copy ?? 0)} />
          <Field label="userspace flows" value={String(flows?.userspace ?? 0)} />
          <Field label="fallback rate_limited" value={String(fallbacks?.rate_limited ?? 0)} />
          <Field label="fallback zero_copy_off" value={String(fallbacks?.zero_copy_off ?? 0)} />
          <Field
            label="fallback splice_unsupported"
            value={String(fallbacks?.splice_unsupported ?? 0)}
          />
          <Field
            label="fallback ktls_unavailable"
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
  if (peers) {
    return (
      <Card>
        <CardHeader>
          <CardTitle>在线客户端版本分布</CardTitle>
          <CardDescription>
            共 {peers.total} 个在线会话，其中未知版本 {peers.unknown} 个。
          </CardDescription>
        </CardHeader>
        <CardContent>
          {peers.by_version.length === 0 ? (
            <div className="text-sm text-muted-foreground">暂无可识别版本的客户端</div>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>version</TableHead>
                  <TableHead>platform</TableHead>
                  <TableHead>protocol</TableHead>
                  <TableHead>count</TableHead>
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
    <Card>
      <CardHeader>
        <CardTitle>对端信息</CardTitle>
        <CardDescription>当前控制连接的服务端版本与协议。</CardDescription>
      </CardHeader>
      <CardContent className="grid grid-cols-2 gap-4 md:grid-cols-3">
        <Field label="server version" value={peer?.server_version ?? "unknown"} />
        <Field label="server platform" value={peer?.server_platform ?? "unknown"} />
        <Field label="protocol" value={peer?.protocol_version ?? "unknown"} />
        <Field
          label="session id"
          value={peer?.session_id != null ? String(peer.session_id) : "—"}
        />
        <Field
          label="connected at"
          value={
            peer?.connected_since ? new Date(peer.connected_since * 1000).toLocaleString() : "—"
          }
        />
        <Field
          label="last pong"
          value={peer?.last_pong_at ? new Date(peer.last_pong_at * 1000).toLocaleString() : "—"}
        />
      </CardContent>
    </Card>
  );
}

export function CertificateCard({ certificates }: { certificates?: CertificateInfo[] | null }) {
  if (!certificates) {
    return (
      <Card>
        <CardHeader>
          <CardTitle>证书有效期</CardTitle>
          <CardDescription>当前后端未提供证书信息（旧版本 API）。</CardDescription>
        </CardHeader>
      </Card>
    );
  }
  return (
    <Card>
      <CardHeader>
        <CardTitle>证书有效期</CardTitle>
        <CardDescription>
          叶子证书有效期（不展示证书/私钥路径与内容；临期阈值 30 天）。
        </CardDescription>
      </CardHeader>
      <CardContent>
        {certificates.length === 0 ? (
          <div className="text-sm text-muted-foreground">未配置可解析的证书。</div>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>kind</TableHead>
                <TableHead>subject</TableHead>
                <TableHead>not after</TableHead>
                <TableHead>remaining</TableHead>
                <TableHead>status</TableHead>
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
                    {c.days_remaining != null ? `剩余 ${c.days_remaining} 天` : "—"}
                  </TableCell>
                  <TableCell>
                    {c.error ? (
                      <Badge variant="destructive" title={c.error}>
                        解析失败
                      </Badge>
                    ) : c.expired ? (
                      <Badge variant="destructive">已过期</Badge>
                    ) : c.expiring_soon ? (
                      <Badge variant="outline" className={WARN}>
                        即将到期
                      </Badge>
                    ) : (
                      <Badge variant="outline" className={OK}>
                        正常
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
  if (!enabled) return <Badge variant="outline">disabled</Badge>;
  return (
    <Badge variant="outline" className={ready ? OK : WARN}>
      {ready ? "ready" : "not ready"}
    </Badge>
  );
}

export function StorageCard({ storage }: { storage?: StorageSnapshot | null }) {
  if (!storage) return null;
  return (
    <Card>
      <CardHeader>
        <CardTitle>账本与审计存储</CardTitle>
        <CardDescription>磁盘占用与轮转文件统计（只读统计，不包含文件内容）。</CardDescription>
      </CardHeader>
      <CardContent className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <div className="flex flex-col gap-2 rounded-md border border-border/60 p-3">
          <div className="flex items-center justify-between">
            <span className="text-sm font-medium">ledger</span>
            <StorageEntryBadge enabled={storage.ledger.enabled} ready={storage.ledger.ready} />
          </div>
          <div className="grid grid-cols-2 gap-3">
            <Field label="files" value={String(storage.ledger.files)} />
            <Field label="size" value={formatBytes(storage.ledger.bytes)} />
          </div>
        </div>
        <div className="flex flex-col gap-2 rounded-md border border-border/60 p-3">
          <div className="flex items-center justify-between">
            <span className="text-sm font-medium">audit</span>
            <StorageEntryBadge enabled={storage.audit.enabled} ready={storage.audit.ready} />
          </div>
          <div className="grid grid-cols-3 gap-3">
            <Field label="files" value={String(storage.audit.files)} />
            <Field label="backups" value={String(storage.audit.backups)} />
            <Field label="size" value={formatBytes(storage.audit.bytes)} />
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
  const enabled = status?.enabled;
  return (
    <Card>
      <CardHeader>
        <CardTitle>数据面多路复用 (TCP)</CardTitle>
        <CardDescription>
          协议 v1.3 持久 TLS 数据连接复用、流级/连接级流控与 v1.2 逐流回退。
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="flex flex-wrap items-center gap-2">
          <Badge variant="outline" className="font-mono">
            data_mux={config?.mode ?? "off"}
          </Badge>
          <Badge variant="outline" className="font-mono">
            pool={config?.connections ?? "—"} conns × {config?.streams ?? "—"} streams
          </Badge>
          {enabled !== undefined ? (
            <Badge variant="outline" className={enabled ? OK : undefined}>
              {enabled ? "enabled" : config?.mode === "auto" ? "idle" : "disabled"}
            </Badge>
          ) : null}
        </div>
        <div className="grid grid-cols-2 gap-3 md:grid-cols-5">
          <Field label="active connections" value={String(status?.connections ?? 0)} />
          {status?.total_connections != null ? (
            <Field label="total connections" value={String(status.total_connections)} />
          ) : null}
          <Field label="streams opened" value={String(status?.streams_opened ?? 0)} />
          {status?.fallback_total != null ? (
            <Field label="fallback total" value={String(status.fallback_total)} />
          ) : null}
          {status?.auth_failures != null ? (
            <Field label="auth failures" value={String(status.auth_failures)} />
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
  if (!acme) return null;
  return (
    <Card>
      <CardHeader>
        <CardTitle>ACME 自动证书</CardTitle>
        <CardDescription>
          HTTP-01 / DNS-01（本地 hook）自动签发/续期，续期成功后热替换 HTTPS 终结证书。
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="flex flex-wrap items-center gap-2">
          <Badge variant="outline" className={acme.enabled ? OK : undefined}>
            {acme.enabled ? "enabled" : "disabled"}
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
              dns hook
            </Badge>
          ) : null}
          {acme.eab_enabled ? (
            <Badge variant="outline" className="font-mono">
              EAB
            </Badge>
          ) : null}
          {onRenew ? (
            <Button
              variant="outline"
              size="sm"
              disabled={!canRenew || renewing || !acme.enabled}
              onClick={() => void onRenew()}
            >
              {renewing ? "请求中…" : "立即检查/续期"}
            </Button>
          ) : null}
        </div>
        <div className="grid grid-cols-2 gap-4 md:grid-cols-3">
          <Field label="domains" value={acme.domains.join(", ") || "—"} />
          <Field label="directory" value={acme.directory_url} />
          <Field
            label="challenge"
            value={`${acme.challenge ?? "http-01"}${acme.dns_hook_configured ? " (dns hook configured)" : ""}`}
          />
          <Field
            label="renewals"
            value={`${acme.renewals_success_total} ok / ${acme.renewals_failure_total} failed`}
          />
          <Field
            label="last success"
            value={
              acme.last_success_at ? new Date(acme.last_success_at * 1000).toLocaleString() : "—"
            }
          />
          <Field
            label="last attempt"
            value={
              acme.last_attempt_at ? new Date(acme.last_attempt_at * 1000).toLocaleString() : "—"
            }
          />
          <Field
            label="next check"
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
  if (!telemetry) return null;
  return (
    <Card>
      <CardHeader>
        <CardTitle>OpenTelemetry 导出</CardTitle>
        <CardDescription>
          可选 OTLP/HTTP JSON 指标与 span 导出（默认关闭；不替代 Prometheus）。
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="flex flex-wrap items-center gap-2">
          <Badge variant="outline" className={telemetry.enabled ? OK : undefined}>
            {telemetry.enabled ? "enabled" : "disabled"}
          </Badge>
          <Badge variant="outline" className="font-mono">
            interval={telemetry.interval_secs}s timeout={telemetry.timeout_secs}s
          </Badge>
        </div>
        <div className="grid grid-cols-2 gap-4 md:grid-cols-3">
          <Field label="endpoint" value={telemetry.endpoint ?? "—"} />
          <Field label="service" value={telemetry.service_name} />
          <Field
            label="headers"
            value={
              telemetry.headers_env
                ? `${telemetry.headers_env} (${telemetry.headers_configured ? "configured" : "unset"})`
                : "—"
            }
          />
          <Field
            label="metrics exports"
            value={`${telemetry.metrics_exports_success_total} ok / ${telemetry.metrics_exports_failure_total} failed`}
          />
          <Field
            label="traces exports"
            value={`${telemetry.traces_exports_success_total} ok / ${telemetry.traces_exports_failure_total} failed`}
          />
          <Field label="spans dropped" value={String(telemetry.spans_dropped_total)} />
          <Field
            label="last success"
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
  if (!inspector) return null;
  return (
    <Card>
      <CardHeader>
        <CardTitle>请求观测 Inspector</CardTitle>
        <CardDescription>
          HTTP/HTTPS 终结请求的有界内存观测（默认关闭；不捕获正文，默认剥离 query 与 Header）。
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="flex flex-wrap items-center gap-2">
          <Badge variant="outline" className={inspector.enabled ? OK : undefined}>
            {inspector.enabled ? "enabled" : "disabled"}
          </Badge>
          <Badge variant="outline" className="font-mono">
            memory-only ring
          </Badge>
        </div>
        <div className="grid grid-cols-2 gap-4 md:grid-cols-3">
          <Field label="buffer" value={`${inspector.stored_events} / ${inspector.max_events}`} />
          <Field label="evicted" value={String(inspector.evicted_total)} />
          <Field label="scope" value="HTTP / HTTPS termination" />
        </div>
      </CardContent>
    </Card>
  );
}

export function OidcCard({ oidc }: { oidc?: OidcStatus | null }) {
  if (!oidc) return null;
  return (
    <Card>
      <CardHeader>
        <CardTitle>访客 OIDC/SSO</CardTitle>
        <CardDescription>
          HTTP/HTTPS 终结隧道的访客 OIDC 登录（Authorization Code + PKCE、JWKS
          校验、邮箱/域名/组白名单；默认关闭）。
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="flex flex-wrap items-center gap-2">
          <Badge variant="outline" className={oidc.enabled ? OK : undefined}>
            {oidc.enabled ? "enabled" : "disabled"}
          </Badge>
          <Badge variant="outline" className="font-mono">
            cookie={oidc.cookie_secure}
          </Badge>
          {oidc.enabled ? (
            <Badge variant="outline" className="font-mono">
              secret {oidc.client_secret_configured ? "configured" : "public PKCE"}
            </Badge>
          ) : null}
        </div>
        <div className="grid grid-cols-2 gap-4 md:grid-cols-3">
          <Field label="issuer" value={oidc.issuer_url || "—"} />
          <Field label="client_id" value={oidc.client_id || "—"} />
          <Field label="scopes" value={oidc.scopes.join(" ") || "—"} />
          <Field
            label="whitelists"
            value={`${oidc.allowed_emails} emails / ${oidc.allowed_domains} domains / ${oidc.allowed_groups} groups`}
          />
          <Field label="groups claim" value={oidc.groups_claim} />
          <Field label="sessions" value={`${oidc.active_sessions} / ${oidc.max_sessions}`} />
          <Field label="session ttl" value={`${oidc.session_ttl_secs}s`} />
        </div>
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
  if (!servers || servers.length === 0) return null;
  return (
    <Card>
      <CardHeader>
        <CardTitle>多服务端与故障转移</CardTitle>
        <CardDescription>
          按 priority 升序尝试，连续失败达到阈值自动切换；active 表示当前选中服务端。
          {failover ? ` 累计切换 ${failover.total} 次。` : ""}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>name</TableHead>
              <TableHead>endpoint</TableHead>
              <TableHead>priority</TableHead>
              <TableHead>transport</TableHead>
              <TableHead>status</TableHead>
              <TableHead>last success</TableHead>
              <TableHead>last error</TableHead>
              {onSwitch ? <TableHead>actions</TableHead> : null}
            </TableRow>
          </TableHeader>
          <TableBody>
            {servers.map((sv) => (
              <TableRow key={sv.name}>
                <TableCell className="font-mono">
                  {sv.name}
                  {sv.active ? (
                    <Badge variant="outline" className="ml-2">
                      active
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
                      切换
                    </Button>
                  </TableCell>
                ) : null}
              </TableRow>
            ))}
          </TableBody>
        </Table>
        {failover?.last ? (
          <div className="text-xs text-muted-foreground">
            最近切换：{failover.last.from} → {failover.last.to}（{failover.last.reason}，
            {new Date(failover.last.at * 1000).toLocaleString()}）
          </div>
        ) : null}
      </CardContent>
    </Card>
  );
}

export function Http3Card({ http3 }: { http3?: Http3Status | null }) {
  if (!http3) {
    return (
      <Card>
        <CardHeader>
          <CardTitle>HTTP/3</CardTitle>
          <CardDescription>QUIC 访客终结（v0.13+）。</CardDescription>
        </CardHeader>
        <CardContent>
          <span className="text-sm text-muted-foreground">
            当前后端未提供 HTTP/3 状态（旧版本 API）。
          </span>
        </CardContent>
      </Card>
    );
  }
  const listening = http3.enabled && http3.listening;
  return (
    <Card>
      <CardHeader>
        <div className="flex flex-wrap items-center gap-2">
          <CardTitle>HTTP/3</CardTitle>
          <Badge variant="outline" className={listening ? OK : WARN}>
            {listening ? "listening" : http3.enabled ? "not listening" : "disabled"}
          </Badge>
        </div>
        <CardDescription>
          QUIC TLS 1.3 + ALPN h3；默认关闭，Alt-Svc 由 HTTPS 响应广告。
        </CardDescription>
      </CardHeader>
      <CardContent className="grid grid-cols-2 gap-4 md:grid-cols-3">
        <Field label="port (UDP)" value={http3.port} />
        <Field label="enabled" value={http3.enabled ? "true" : "false"} />
        <Field label="listening" value={http3.listening ? "true" : "false"} />
        <Field label="max concurrent streams" value={http3.max_concurrent_streams} />
        <Field label="max connections" value={http3.max_connections} />
        <Field label="idle timeout" value={`${http3.idle_timeout_secs}s`} />
        <Field label="advertise Alt-Svc" value={http3.advertise_alt_svc ? "true" : "false"} />
        <Field label="active connections" value={http3.active_connections} />
        <Field label="active streams" value={http3.active_streams} />
        <Field label="total connections" value={http3.total_connections} />
        <Field label="rejected connections" value={http3.rejected_connections} />
        <Field label="handshake failures" value={http3.handshake_failures} />
      </CardContent>
    </Card>
  );
}
