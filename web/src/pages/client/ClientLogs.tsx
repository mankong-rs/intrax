import { useEffect, useState } from "react";
import { Empty } from "@/components/Empty";
import { Badge } from "@/components/ui/badge";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { fetchClientLogs, type LogEntry } from "@/lib/api";

const LEVELS = ["all", "warn", "error"];

const WARN_BADGE =
  "border-amber-200 bg-amber-50 text-amber-800 dark:border-amber-500/30 dark:bg-amber-500/15 dark:text-amber-300";

function levelBadge(level: string) {
  const text = level.toLowerCase();
  if (level === "ERROR") return <Badge variant="destructive">{text}</Badge>;
  if (level === "WARN") {
    return (
      <Badge variant="outline" className={WARN_BADGE}>
        {text}
      </Badge>
    );
  }
  return <Badge variant="secondary">{text}</Badge>;
}

function fmtTime(ts: number) {
  return new Date(ts * 1000).toLocaleTimeString();
}

export function ClientLogs() {
  const [level, setLevel] = useState("all");
  const [logs, setLogs] = useState<LogEntry[]>([]);

  useEffect(() => {
    let alive = true;
    const tick = () =>
      fetchClientLogs(level === "all" ? undefined : level, 200)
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
      <Select value={level} onValueChange={setLevel}>
        <SelectTrigger className="w-40" aria-label="level filter">
          <SelectValue placeholder="all" />
        </SelectTrigger>
        <SelectContent>
          {LEVELS.map((l) => (
            <SelectItem key={l} value={l}>
              {l === "all" ? "all" : l}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      {logs.length === 0 ? (
        <Empty title="暂无日志" hint="仅记录 WARN/ERROR 级事件。" />
      ) : (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>time</TableHead>
              <TableHead>level</TableHead>
              <TableHead>target</TableHead>
              <TableHead>message</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {logs.map((e, idx) => (
              <TableRow key={`${e.ts}-${idx}`}>
                <TableCell className="whitespace-nowrap text-muted-foreground">
                  {fmtTime(e.ts)}
                </TableCell>
                <TableCell>{levelBadge(e.level)}</TableCell>
                <TableCell className="text-muted-foreground">{e.target}</TableCell>
                <TableCell>{e.message}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
    </div>
  );
}
