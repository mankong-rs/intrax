import { useMemo, useState } from "react";
import { VersionSkewBadge } from "@/components/version-badge";
import { Empty } from "@/components/Empty";
import { ErrorState } from "@/components/ErrorState";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { disconnectSession, fetchSessions, type SessionInfo } from "@/lib/api";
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
    <div className="flex flex-col gap-3">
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
                          <span className="text-muted-foreground">legacy（未配置 client_id）</span>
                        )}
                        <div className="font-mono text-xs text-muted-foreground">{s.owner}</div>
                      </TableCell>
                      <TableCell>
                        <div className="flex flex-col gap-1">
                          <span className="font-mono text-xs">{s.client_version ?? "unknown"}</span>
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
    </div>
  );
}
