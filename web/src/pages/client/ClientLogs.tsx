import { useEffect, useState } from "react";
import { Empty } from "@/components/Empty";
import { Badge } from "@/components/ui/badge";
import { Table, TBody, TD, TH, THead, TR } from "@/components/ui/table";
import { fetchClientLogs, type LogEntry } from "@/lib/api";

const LEVELS = ["", "warn", "error"];

function levelVariant(level: string) {
  if (level === "ERROR") return "danger" as const;
  if (level === "WARN") return "warn" as const;
  return "neutral" as const;
}

function fmtTime(ts: number) {
  return new Date(ts * 1000).toLocaleTimeString();
}

export function ClientLogs() {
  const [level, setLevel] = useState("");
  const [logs, setLogs] = useState<LogEntry[]>([]);

  useEffect(() => {
    let alive = true;
    const tick = () =>
      fetchClientLogs(level || undefined, 200)
        .then((l) => {
          if (alive) setLogs(l);
        })
        .catch(() => {});
    tick();
    const h = setInterval(tick, 2000);
    return () => {
      alive = false;
      clearInterval(h);
    };
  }, [level]);

  return (
    <div className="flex flex-col gap-3">
      <select
        className="w-40 rounded-lg border border-[var(--border)] bg-white px-2 py-1.5 text-sm"
        value={level}
        onChange={(e) => setLevel(e.target.value)}
      >
        {LEVELS.map((l) => (
          <option key={l} value={l}>
            {l === "" ? "all" : l}
          </option>
        ))}
      </select>
      {logs.length === 0 ? (
        <Empty title="暂无日志" hint="仅记录 WARN/ERROR 级事件。" />
      ) : (
        <Table>
          <THead>
            <TR>
              <TH>time</TH>
              <TH>level</TH>
              <TH>target</TH>
              <TH>message</TH>
            </TR>
          </THead>
          <TBody>
            {logs.map((e, idx) => (
              <TR key={`${e.ts}-${idx}`}>
                <TD className="whitespace-nowrap text-[var(--muted)]">{fmtTime(e.ts)}</TD>
                <TD>
                  <Badge variant={levelVariant(e.level)}>{e.level.toLowerCase()}</Badge>
                </TD>
                <TD className="text-[var(--muted)]">{e.target}</TD>
                <TD>{e.message}</TD>
              </TR>
            ))}
          </TBody>
        </Table>
      )}
    </div>
  );
}
