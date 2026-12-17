import { useEffect, useState } from "react";
import { Empty } from "@/components/Empty";
import { ErrorState } from "@/components/ErrorState";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { disconnectSession, fetchSessions, type SessionInfo } from "@/lib/api";
import { formatDuration } from "@/lib/format";

export function Clients() {
  const [sessions, setSessions] = useState<SessionInfo[]>([]);
  const [error, setError] = useState<string | null>(null);

  const refresh = () =>
    fetchSessions()
      .then((s) => {
        setSessions(s);
        setError(null);
      })
      .catch((e: unknown) => setError(String(e)));

  useEffect(() => {
    refresh();
    const h = setInterval(refresh, 2000);
    return () => clearInterval(h);
  }, []);

  const onDisconnect = async (owner: string) => {
    await disconnectSession(owner).catch(() => {});
    refresh();
  };

  if (error) return <ErrorState message={error} />;
  if (sessions.length === 0) return <Empty title="暂无在线会话" />;

  const now = Math.floor(Date.now() / 1000);
  return (
    <Card>
      <CardContent className="p-0">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>client</TableHead>
              <TableHead>session</TableHead>
              <TableHead>connected</TableHead>
              <TableHead>tunnels</TableHead>
              <TableHead>actions</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {sessions.map((s) => (
              <TableRow key={s.owner}>
                <TableCell className="font-medium">
                  {s.client_id ?? (
                    <span className="text-muted-foreground">legacy（未配置 client_id）</span>
                  )}
                </TableCell>
                <TableCell>{s.owner}</TableCell>
                <TableCell>{formatDuration(now - s.connected_since)}</TableCell>
                <TableCell>{s.tunnels.length === 0 ? "—" : s.tunnels.join(", ")}</TableCell>
                <TableCell>
                  <Button variant="destructive" size="sm" onClick={() => onDisconnect(s.owner)}>
                    断开
                  </Button>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </CardContent>
    </Card>
  );
}
