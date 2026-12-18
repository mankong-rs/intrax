import { useMemo, useState } from "react";
import { VersionSkewBadge } from "@/components/version-badge";
import { Empty } from "@/components/Empty";
import { ErrorState } from "@/components/ErrorState";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  bindRegistryCert,
  createRegistryClient,
  disconnectSession,
  fetchRegistryClients,
  fetchSessions,
  revokeRegistryClient,
  rotateRegistryToken,
  type RegistryClient,
  type SessionInfo,
  type TunnelAclRule,
} from "@/lib/api";
import { formatBps, formatBytes, formatDuration } from "@/lib/format";
import { usePolling } from "@/lib/hooks";
import { useAppStore } from "@/store/app";
import { useLiveStore } from "@/store/live";

export function Clients() {
  const canWrite = useAppStore((s) => (s.principal?.role ?? "admin") === "admin");
  const meta = useAppStore((s) => s.meta);
  const liveClients = useLiveStore((s) => s.clients);
  const { data, error, refresh } = usePolling(fetchSessions, 2000, true);
  const [filter, setFilter] = useState("");
  const sessions = data ?? [];
  const liveById = useMemo(() => {
    const m = new Map<string, (typeof liveClients)[number]>();
    for (const c of liveClients) m.set(c.id, c);
    return m;
  }, [liveClients]);

  const filtered = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return sessions;
    return sessions.filter((s) =>
      `${s.client_id ?? ""} ${s.owner} ${s.client_version ?? ""} ${s.client_platform ?? ""}`
        .toLowerCase()
        .includes(q),
    );
  }, [sessions, filter]);

  const onDisconnect = async (owner: string) => {
    await disconnectSession(owner).catch(() => {});
    refresh();
  };

  if (error && !data) return <ErrorState message={error} />;

  const now = Math.floor(Date.now() / 1000);
  return (
    <Tabs defaultValue="sessions" className="gap-3">
      <TabsList>
        <TabsTrigger value="sessions">在线会话</TabsTrigger>
        <TabsTrigger value="registry">客户端凭据</TabsTrigger>
      </TabsList>
      <TabsContent value="sessions" className="flex flex-col gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <Input
            className="w-64"
            placeholder="过滤 client / version / platform…"
            aria-label="过滤客户端"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
          />
          <Badge variant="outline">{sessions.length} online</Badge>
          <Button variant="outline" size="sm" onClick={refresh}>
            刷新
          </Button>
        </div>
        {sessions.length === 0 ? (
          <Empty title="暂无在线会话" />
        ) : (
          <Card>
            <CardContent className="p-0">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>client</TableHead>
                    <TableHead>version</TableHead>
                    <TableHead>platform</TableHead>
                    <TableHead>protocol</TableHead>
                    <TableHead>transport</TableHead>
                    <TableHead>connected</TableHead>
                    <TableHead>tunnels</TableHead>
                    <TableHead>flows</TableHead>
                    <TableHead>egress/s</TableHead>
                    <TableHead>egress</TableHead>
                    <TableHead>actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {filtered.map((s: SessionInfo) => {
                    const key = s.client_id ?? s.owner;
                    const live = liveById.get(key);
                    return (
                      <TableRow key={s.owner}>
                        <TableCell className="font-medium">
                          {s.client_id ?? (
                            <span className="text-muted-foreground">
                              legacy（未配置 client_id）
                            </span>
                          )}
                          <div className="font-mono text-xs text-muted-foreground">{s.owner}</div>
                        </TableCell>
                        <TableCell>
                          <div className="flex flex-col gap-1">
                            <span className="font-mono text-xs">
                              {s.client_version ?? "unknown"}
                            </span>
                            <VersionSkewBadge
                              localVersion={meta?.version}
                              remoteVersion={s.client_version}
                            />
                          </div>
                        </TableCell>
                        <TableCell className="font-mono text-xs">
                          {s.client_platform ?? "unknown"}
                        </TableCell>
                        <TableCell className="font-mono text-xs">
                          {s.protocol_version ?? "unknown"}
                        </TableCell>
                        <TableCell className="font-mono text-xs">
                          {s.client_transport ?? "unknown"}
                        </TableCell>
                        <TableCell>{formatDuration(now - s.connected_since)}</TableCell>
                        <TableCell className="text-xs">
                          {s.tunnels.length === 0 ? "—" : s.tunnels.join(", ")}
                        </TableCell>
                        <TableCell>{live?.active_flows ?? "—"}</TableCell>
                        <TableCell>{live ? formatBps(live.egress_bps) : "—"}</TableCell>
                        <TableCell>{live ? formatBytes(live.bytes_egress) : "—"}</TableCell>
                        <TableCell>
                          <Button
                            variant="destructive"
                            size="sm"
                            disabled={!canWrite}
                            onClick={() => void onDisconnect(s.owner)}
                          >
                            断开
                          </Button>
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
              {filtered.length === 0 ? <Empty title="无匹配会话" /> : null}
            </CardContent>
          </Card>
        )}
      </TabsContent>
      <TabsContent value="registry">
        <RegistryPanel canWrite={canWrite} />
      </TabsContent>
    </Tabs>
  );
}

function formatAllowRule(rule: TunnelAclRule): string {
  if (rule.tunnel_type === "http" || rule.tunnel_type === "https") {
    return `${rule.tunnel_type}:${rule.domain_suffix ?? ""}`;
  }
  return `${rule.tunnel_type}:${rule.public_ports.length ? rule.public_ports.join(",") : "*"}`;
}

function parseAllowRules(text: string): TunnelAclRule[] {
  const rules: TunnelAclRule[] = [];
  for (const raw of text
    .split(";")
    .map((s) => s.trim())
    .filter(Boolean)) {
    const idx = raw.indexOf(":");
    if (idx <= 0) throw new Error(`规则格式应为 type:value：${raw}`);
    const tunnel_type = raw.slice(0, idx).trim().toLowerCase();
    const value = raw.slice(idx + 1).trim();
    if (!["tcp", "udp", "http", "https"].includes(tunnel_type)) {
      throw new Error(`未知隧道类型：${tunnel_type}`);
    }
    if (tunnel_type === "http" || tunnel_type === "https") {
      if (!value) throw new Error(`域名规则需要值：${raw}`);
      rules.push({ tunnel_type, public_ports: [], domain_suffix: value.toLowerCase() });
    } else {
      const public_ports =
        !value || value === "*"
          ? []
          : value.split(",").map((p) => {
              const n = Number(p.trim());
              if (!Number.isInteger(n) || n <= 0 || n > 65535) {
                throw new Error(`端口无效：${p}`);
              }
              return n;
            });
      rules.push({ tunnel_type, public_ports, domain_suffix: null });
    }
  }
  return rules;
}

function RegistryPanel({ canWrite }: { canWrite: boolean }) {
  const { data, error, loading, refresh } = usePolling(fetchRegistryClients, 3000, true);
  const clients: RegistryClient[] = data ?? [];
  const [clientId, setClientId] = useState("");
  const [fingerprint, setFingerprint] = useState("");
  const [expires, setExpires] = useState("");
  const [allowText, setAllowText] = useState("");
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [oneTime, setOneTime] = useState<{ clientId: string; token: string } | null>(null);
  const [bindingId, setBindingId] = useState<string | null>(null);
  const [bindFp, setBindFp] = useState("");

  const onCreate = async () => {
    setActionError(null);
    setOneTime(null);
    if (!clientId.trim()) {
      setActionError("请填写 client_id");
      return;
    }
    let allow_tunnels: TunnelAclRule[] = [];
    try {
      allow_tunnels = parseAllowRules(allowText);
    } catch (e) {
      setActionError(e instanceof Error ? e.message : String(e));
      return;
    }
    let expires_at: number | null | undefined = undefined;
    if (expires.trim()) {
      if (/^\d+$/.test(expires.trim())) expires_at = Number(expires.trim());
      else {
        const ms = Date.parse(expires.trim());
        if (Number.isNaN(ms)) {
          setActionError("expires 需为 Unix 秒或可解析日期");
          return;
        }
        expires_at = Math.floor(ms / 1000);
      }
    }
    setBusy(true);
    try {
      const out = await createRegistryClient({
        client_id: clientId.trim(),
        fingerprint: fingerprint.trim() || undefined,
        expires_at,
        allow_tunnels,
      });
      setOneTime({ clientId: out.client.client_id, token: out.token });
      setClientId("");
      setFingerprint("");
      setExpires("");
      setAllowText("");
      refresh();
    } catch (e) {
      setActionError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const runAction = async (fn: () => Promise<void>) => {
    setActionError(null);
    setBusy(true);
    try {
      await fn();
      refresh();
    } catch (e) {
      setActionError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  if (loading && !data) return <Empty title="加载客户端凭据…" />;
  if (error && !data) {
    if (error.includes("registry auth not enabled")) {
      return (
        <Empty
          title="未启用客户端凭据注册表"
          hint='在 server.toml 配置 [auth] mode = "registry" 与 registry_file 并重启服务端。'
        />
      );
    }
    return <ErrorState message={error} />;
  }

  return (
    <div className="flex flex-col gap-3">
      {oneTime ? (
        <Alert>
          <AlertDescription className="flex flex-col gap-2">
            <span>{oneTime.clientId} 的一次性 token（仅显示本次，请立即保存）：</span>
            <div className="flex flex-wrap items-center gap-2">
              <code className="rounded bg-muted px-2 py-1 font-mono text-xs break-all">
                {oneTime.token}
              </code>
              <Button
                variant="outline"
                size="sm"
                onClick={() => void navigator.clipboard?.writeText(oneTime.token)}
              >
                复制
              </Button>
              <Button variant="ghost" size="sm" onClick={() => setOneTime(null)}>
                关闭
              </Button>
            </div>
          </AlertDescription>
        </Alert>
      ) : null}
      {actionError ? (
        <Alert variant="destructive">
          <AlertDescription>{actionError}</AlertDescription>
        </Alert>
      ) : null}
      {error ? (
        <div className="text-xs text-amber-600 dark:text-amber-400">
          刷新失败（显示陈旧数据）：{error}
        </div>
      ) : null}
      <Card>
        <CardHeader>
          <CardTitle className="text-sm">创建客户端凭据</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          <div className="flex flex-wrap gap-2">
            <Input
              className="w-48"
              placeholder="client_id（如 office-nas）"
              aria-label="client id"
              value={clientId}
              onChange={(e) => setClientId(e.target.value)}
              disabled={!canWrite}
            />
            <Input
              className="w-64"
              placeholder="证书指纹（可选，64 位 hex）"
              aria-label="fingerprint"
              value={fingerprint}
              onChange={(e) => setFingerprint(e.target.value)}
              disabled={!canWrite}
            />
            <Input
              className="w-48"
              placeholder="过期时间（可选 Unix/日期）"
              aria-label="expires"
              value={expires}
              onChange={(e) => setExpires(e.target.value)}
              disabled={!canWrite}
            />
            <Input
              className="w-64"
              placeholder="允许隧道（可选，分号分隔 tcp:2222; https:.example.com）"
              aria-label="allow tunnels"
              value={allowText}
              onChange={(e) => setAllowText(e.target.value)}
              disabled={!canWrite}
            />
            <Button onClick={() => void onCreate()} disabled={busy || !canWrite}>
              创建
            </Button>
          </div>
          {!canWrite ? (
            <div className="text-xs text-muted-foreground">当前角色为 viewer，仅可查看</div>
          ) : null}
        </CardContent>
      </Card>
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant="outline">{clients.length} registered</Badge>
        <Button variant="outline" size="sm" onClick={refresh}>
          刷新
        </Button>
      </div>
      {clients.length === 0 ? (
        <Empty title="暂无客户端凭据" />
      ) : (
        <Card>
          <CardContent className="p-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>client_id</TableHead>
                  <TableHead>状态</TableHead>
                  <TableHead>fingerprint</TableHead>
                  <TableHead>expires</TableHead>
                  <TableHead>allow_tunnels</TableHead>
                  <TableHead>actions</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {clients.map((c) => {
                  const revoked = Boolean(c.revoked_at);
                  return (
                    <TableRow key={c.client_id}>
                      <TableCell className="font-mono">{c.client_id}</TableCell>
                      <TableCell>
                        <div className="flex flex-wrap gap-1">
                          {c.online ? <Badge variant="outline">online</Badge> : null}
                          {revoked ? (
                            <Badge variant="destructive">revoked</Badge>
                          ) : c.enabled ? (
                            <Badge variant="secondary">enabled</Badge>
                          ) : (
                            <Badge variant="outline">disabled</Badge>
                          )}
                        </div>
                      </TableCell>
                      <TableCell className="font-mono text-xs" title={c.fingerprint_sha256 ?? ""}>
                        {c.fingerprint_sha256
                          ? `${c.fingerprint_sha256.slice(0, 12)}…`
                          : "TOFU（首次绑定）"}
                      </TableCell>
                      <TableCell className="font-mono text-xs">
                        {c.expires_at ? new Date(c.expires_at * 1000).toLocaleString() : "—"}
                      </TableCell>
                      <TableCell className="text-xs">
                        {c.allow_tunnels.length === 0
                          ? "*"
                          : c.allow_tunnels.map(formatAllowRule).join("; ")}
                      </TableCell>
                      <TableCell>
                        <div className="flex flex-wrap gap-1">
                          <Button
                            variant="outline"
                            size="sm"
                            disabled={!canWrite || busy || revoked}
                            onClick={() =>
                              void runAction(async () => {
                                await revokeRegistryClient(c.client_id);
                              })
                            }
                          >
                            吊销
                          </Button>
                          <Button
                            variant="outline"
                            size="sm"
                            disabled={!canWrite || busy}
                            onClick={() =>
                              void runAction(async () => {
                                const out = await rotateRegistryToken(c.client_id);
                                setOneTime({ clientId: out.client_id, token: out.token });
                              })
                            }
                          >
                            轮换 token
                          </Button>
                          <Button
                            variant="outline"
                            size="sm"
                            disabled={!canWrite || busy}
                            onClick={() => {
                              setBindingId(bindingId === c.client_id ? null : c.client_id);
                              setBindFp(c.fingerprint_sha256 ?? "");
                            }}
                          >
                            绑定指纹
                          </Button>
                        </div>
                        {bindingId === c.client_id ? (
                          <div className="mt-2 flex items-center gap-1">
                            <Input
                              className="h-8 w-56 font-mono text-xs"
                              placeholder="64 位 SHA-256 hex"
                              aria-label="bind fingerprint"
                              value={bindFp}
                              onChange={(e) => setBindFp(e.target.value)}
                            />
                            <Button
                              size="sm"
                              disabled={!canWrite || busy || !bindFp.trim()}
                              onClick={() =>
                                void runAction(async () => {
                                  await bindRegistryCert(c.client_id, bindFp.trim());
                                  setBindingId(null);
                                })
                              }
                            >
                              保存
                            </Button>
                          </div>
                        ) : null}
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
