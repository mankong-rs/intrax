import { useEffect, useState } from "react";
import { Empty } from "@/components/Empty";
import { ErrorState } from "@/components/ErrorState";
import { Button } from "@/components/ui/button";
import { Table, TBody, TD, TH, THead, TR } from "@/components/ui/table";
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
    <Table>
      <THead>
        <TR>
          <TH>session</TH>
          <TH>connected</TH>
          <TH>tunnels</TH>
          <TH>actions</TH>
        </TR>
      </THead>
      <TBody>
        {sessions.map((s) => (
          <TR key={s.owner}>
            <TD className="font-medium">{s.owner}</TD>
            <TD>{formatDuration(now - s.connected_since)}</TD>
            <TD>{s.tunnels.length === 0 ? "—" : s.tunnels.join(", ")}</TD>
            <TD>
              <Button onClick={() => onDisconnect(s.owner)}>断开</Button>
            </TD>
          </TR>
        ))}
      </TBody>
    </Table>
  );
}
