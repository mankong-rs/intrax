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
import { useI18n } from "@/i18n";
import { fetchClientLogs } from "@/lib/api";
import { usePolling } from "@/lib/hooks";

const LEVELS = ["all", "info", "warn", "error"];
const LIMITS = [100, 200, 500];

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
  const { t } = useI18n();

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
          <SelectTrigger className="w-40" aria-label={t("clientLogs.levelAria")}>
            <SelectValue placeholder={t("clientLogs.levelAll")} />
          </SelectTrigger>
          <SelectContent>
            {LEVELS.map((l) => (
              <SelectItem key={l} value={l}>
                {l === "all" ? t("clientLogs.levelAll") : l}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Select value={limit} onValueChange={setLimit}>
          <SelectTrigger className="w-32" aria-label={t("clientLogs.limitAria")}>
            <SelectValue placeholder="200" />
          </SelectTrigger>
          <SelectContent>
            {LIMITS.map((n) => (
              <SelectItem key={n} value={String(n)}>
                {t("clientLogs.lines", { count: n })}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Input
          className="w-64"
          placeholder={t("clientLogs.searchPlaceholder")}
          aria-label={t("clientLogs.searchAria")}
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
        <Badge variant="outline">{t("clientLogs.shown", { count: visible.length })}</Badge>
        <Button variant="outline" size="sm" onClick={() => setPaused((p) => !p)}>
          {paused ? t("clientLogs.resume") : t("clientLogs.pause")}
        </Button>
        <Button variant="outline" size="sm" onClick={refresh}>
          {t("common.refresh")}
        </Button>
        <span className="ml-auto text-xs text-muted-foreground">
          {paused
            ? t("clientLogs.paused")
            : updatedAt
              ? t("clientLogs.updatedAt", {
                  time: new Date(updatedAt).toLocaleTimeString(),
                })
              : t("clientLogs.loading")}
        </span>
      </div>
      {visible.length === 0 ? (
        <Empty title={t("clientLogs.emptyTitle")} hint={t("clientLogs.emptyHint")} />
      ) : (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t("clientLogs.colTime")}</TableHead>
              <TableHead>{t("clientLogs.colLevel")}</TableHead>
              <TableHead>{t("clientLogs.colTarget")}</TableHead>
              <TableHead>{t("clientLogs.colMessage")}</TableHead>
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
