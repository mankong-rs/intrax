import { useMemo, useState } from "react";
import { Empty } from "@/components/Empty";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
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
import { fetchClientLogs } from "@/lib/api";
import { usePolling } from "@/lib/hooks";

const LEVELS = ["all", "info", "warn", "error"];

const WARN_BADGE =
  "border-amber-200 bg-amber-50 text-amber-800 dark:border-amber-500/30 dark:bg-amber-500/15 dark:text-amber-300";

function levelBadge(level: string) {
  const text = level.toLowerCase();
  if (text === "error") return <Badge variant="destructive">{text}</Badge>;
  if (text === "warn") {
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
  const [query, setQuery] = useState("");
  const [limit, setLimit] = useState("200");
  const [paused, setPaused] = useState(false);

  const { data, updatedAt, refresh } = usePolling(
    () => fetchClientLogs(level === "all" ? undefined : level, Number(limit)),
    paused ? 60_000 : 2000,
    true,
  );
  const logs = data ?? [];
  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return logs;
    return logs.filter((e) => `${e.level} ${e.target} ${e.message}`.toLowerCase().includes(q));
  }, [logs, query]);

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center gap-2">
        <Select value={level} onValueChange={setLevel}>
          <SelectTrigger className="w-40" aria-label="level filter">
            <SelectValue placeholder="all" />
          </SelectTrigger>
          <SelectContent>
            {LEVELS.map((l) => (
              <SelectItem key={l} value={l}>
                {l}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Select value={limit} onValueChange={setLimit}>
          <SelectTrigger className="w-32" aria-label="limit filter">
            <SelectValue placeholder="200" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="100">100 lines</SelectItem>
            <SelectItem value="200">200 lines</SelectItem>
            <SelectItem value="500">500 lines</SelectItem>
          </SelectContent>
        </Select>
        <Input
          className="w-64"
          placeholder="搜索 target / message…"
          aria-label="搜索日志"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
        <Badge variant="outline">{visible.length} shown</Badge>
        <Button variant="outline" size="sm" onClick={() => setPaused((p) => !p)}>
          {paused ? "继续刷新" : "暂停刷新"}
        </Button>
        <Button variant="outline" size="sm" onClick={refresh}>
          刷新
        </Button>
        <span className="ml-auto text-xs text-muted-foreground">
          {paused
            ? "已暂停"
            : updatedAt
              ? `更新于 ${new Date(updatedAt).toLocaleTimeString()}`
              : "加载中…"}
        </span>
      </div>
      {visible.length === 0 ? (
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
            {visible.map((e, idx) => (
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
