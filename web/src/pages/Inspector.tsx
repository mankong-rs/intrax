import { useEffect, useState } from "react";
import { toast } from "sonner";
import { Empty } from "@/components/Empty";
import { ErrorState } from "@/components/ErrorState";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  authHeaders,
  clearInspectorEvents,
  fetchInspectorEvents,
  type InspectorEvent,
  type InspectorEventsResult,
  type InspectorQuery,
} from "@/lib/api";
import { useAppStore } from "@/store/app";

const ALL = "all";

const DECISIONS = [
  "allow",
  "oidc_redirect",
  "deny_ip",
  "deny_method",
  "deny_rate_limit",
  "deny_basic_auth",
  "deny_share",
  "deny_oidc",
  "deny_admission",
  "route_not_found",
  "bad_request",
  "forward_error",
];

const METHOD_OPTIONS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];
const STATUS_CLASS_OPTIONS = ["1xx", "2xx", "3xx", "4xx", "5xx", "other"];

const OK_BADGE =
  "border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-500/30 dark:bg-emerald-500/15 dark:text-emerald-300";
const DENY_BADGE =
  "border-destructive/30 bg-destructive/10 text-destructive dark:border-destructive/40";
const WARN_BADGE =
  "border-amber-200 bg-amber-50 text-amber-800 dark:border-amber-500/30 dark:bg-amber-500/15 dark:text-amber-300";

function statusBadgeClass(statusClass?: string | null) {
  switch (statusClass) {
    case "2xx":
    case "3xx":
      return OK_BADGE;
    case "4xx":
      return WARN_BADGE;
    case "5xx":
      return DENY_BADGE;
    default:
      return undefined;
  }
}

function decisionBadgeClass(decision: string) {
  if (decision === "allow") return OK_BADGE;
  if (decision.startsWith("deny_")) return DENY_BADGE;
  return WARN_BADGE;
}

function formatTs(ts: number) {
  if (!ts) return "—";
  return new Date(ts * 1000).toLocaleString();
}

function DetailField({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <div className="flex flex-col gap-0.5">
      <span className="text-xs text-muted-foreground">{label}</span>
      <span className="break-all font-mono text-sm">{value ?? "—"}</span>
    </div>
  );
}

function downloadDataUri(filename: string, mime: string, content: string) {
  const anchor = document.createElement("a");
  anchor.href = `data:${mime};charset=utf-8,${encodeURIComponent(content)}`;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
}

function exportEventsJson(events: InspectorEvent[]) {
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  downloadDataUri(
    `intrax-inspector-${stamp}.json`,
    "application/json",
    JSON.stringify(events, null, 2),
  );
}

function csvCell(value: unknown) {
  const text = value === null || value === undefined ? "" : String(value);
  return /[",\n\r]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

function exportEventsCsv(events: InspectorEvent[]) {
  const columns = [
    "id",
    "ts",
    "request_id",
    "tunnel",
    "scheme",
    "method",
    "host",
    "path",
    "status",
    "status_class",
    "decision",
    "client_ip",
    "latency_ms",
    "request_bytes",
    "response_bytes",
    "user_agent",
    "protocol",
    "trace_id",
    "error",
  ];
  const lines = [
    columns.join(","),
    ...events.map((ev) => {
      const record = ev as unknown as Record<string, unknown>;
      return columns.map((col) => csvCell(record[col])).join(",");
    }),
  ];
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  downloadDataUri(`intrax-inspector-${stamp}.csv`, "text/csv", lines.join("\n"));
}

function HeadersView({ headers }: { headers?: Record<string, string> | null }) {
  if (!headers)
    return <span className="text-sm text-muted-foreground">未捕获（capture_headers=false）</span>;
  const entries = Object.entries(headers);
  if (entries.length === 0) return <span className="text-sm text-muted-foreground">—</span>;
  return (
    <div className="flex flex-col gap-1 rounded-md border p-2 font-mono text-xs">
      {entries.map(([k, v]) => (
        <div key={k} className="break-all">
          <span className="text-muted-foreground">{k}: </span>
          <span>{v}</span>
        </div>
      ))}
    </div>
  );
}

export function Inspector() {
  const canWrite = useAppStore((s) => (s.principal?.role ?? "admin") === "admin");
  const [tunnel, setTunnel] = useState("");
  const [method, setMethod] = useState(ALL);
  const [statusClass, setStatusClass] = useState(ALL);
  const [statusCode, setStatusCode] = useState("");
  const [decision, setDecision] = useState(ALL);
  const [search, setSearch] = useState("");
  const [traceId, setTraceId] = useState("");
  const [live, setLive] = useState(false);
  const [paused, setPaused] = useState(false);
  const [refreshTick, setRefreshTick] = useState(0);
  const [data, setData] = useState<InspectorEventsResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [clearing, setClearing] = useState(false);
  const [selected, setSelected] = useState<InspectorEvent | null>(null);

  const currentQuery = (): InspectorQuery => ({
    limit: 100,
    tunnel: tunnel.trim() || undefined,
    method: method === ALL ? undefined : method,
    status_class: statusClass === ALL ? undefined : statusClass,
    status: /^\d{3}$/.test(statusCode.trim()) ? Number(statusCode.trim()) : undefined,
    decision: decision === ALL ? undefined : decision,
    search: search.trim() || undefined,
    trace_id: traceId.trim() || undefined,
  });

  const refreshNow = async () => {
    try {
      const result = await fetchInspectorEvents(currentQuery());
      setData(result);
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  useEffect(() => {
    if (live) {
      return;
    }
    let cancelled = false;
    const run = async () => {
      try {
        const result = await fetchInspectorEvents(currentQuery());
        if (!cancelled) {
          setData(result);
          setError(null);
        }
      } catch (e) {
        if (!cancelled) setError(e instanceof Error ? e.message : String(e));
      } finally {
        if (!cancelled) setLoading(false);
      }
    };
    void run();
    if (paused) {
      return () => {
        cancelled = true;
      };
    }
    const timer = window.setInterval(() => {
      if (typeof document === "undefined" || !document.hidden) void run();
    }, 2000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [
    tunnel,
    method,
    statusClass,
    statusCode,
    decision,
    search,
    traceId,
    paused,
    live,
    refreshTick,
  ]);

  useEffect(() => {
    if (!live || paused) return;
    const controller = new AbortController();
    let closed = false;
    const params = new URLSearchParams();
    for (const [key, value] of Object.entries(currentQuery())) {
      if (value !== undefined && value !== null && value !== "") params.set(key, String(value));
    }
    const run = async () => {
      try {
        await refreshNow();
        const res = await fetch(`/api/v1/inspector/stream?${params.toString()}`, {
          headers: { ...authHeaders(), Accept: "text/event-stream" },
          signal: controller.signal,
        });
        if (res.status === 501) throw new Error("inspector not enabled");
        if (!res.ok) throw new Error(`GET /api/v1/inspector/stream -> ${res.status}`);
        if (!res.body) throw new Error("streaming not supported");
        const reader = res.body.getReader();
        const decoder = new TextDecoder();
        let buffer = "";
        while (!closed) {
          const { value, done } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          const frames = buffer.split(/\r?\n\r?\n/);
          buffer = frames.pop() ?? "";
          for (const frame of frames) {
            let event = "message";
            let payload = "";
            for (const line of frame.split(/\r?\n/)) {
              if (line.startsWith("event:")) event = line.slice(6).trim();
              else if (line.startsWith("data:"))
                payload += (payload ? "\n" : "") + line.slice(5).trimStart();
            }
            if (event === "resync") {
              await refreshNow();
              continue;
            }
            if (event !== "request" || !payload) continue;
            try {
              const ev = JSON.parse(payload) as InspectorEvent;
              setData((prev) => {
                const base =
                  prev ??
                  ({
                    enabled: true,
                    max_events: 0,
                    stored_events: 0,
                    evicted_total: 0,
                    events: [],
                  } satisfies InspectorEventsResult);
                const rest = base.events.filter((x) => x.id !== ev.id);
                return {
                  ...base,
                  stored_events: Math.max(base.stored_events, rest.length + 1),
                  events: [ev, ...rest].sort((a, b) => b.id - a.id).slice(0, 100),
                };
              });
              setError(null);
            } catch {
              // ignore malformed frame
            }
          }
        }
      } catch (e) {
        if (!closed && (e as Error).name !== "AbortError") {
          setError(e instanceof Error ? e.message : String(e));
        }
      }
    };
    void run();
    return () => {
      closed = true;
      controller.abort();
    };
  }, [
    live,
    paused,
    tunnel,
    method,
    statusClass,
    statusCode,
    decision,
    search,
    traceId,
    refreshTick,
  ]);

  const downloadServerExport = async (format: "csv" | "jsonl") => {
    const params = new URLSearchParams({ format, limit: "1000" });
    for (const [key, value] of Object.entries(currentQuery())) {
      if (key === "limit") continue;
      if (value !== undefined && value !== null && value !== "") params.set(key, String(value));
    }
    try {
      const res = await fetch(`/api/v1/inspector/export?${params.toString()}`, {
        headers: authHeaders(),
      });
      if (!res.ok) throw new Error(`export -> ${res.status}`);
      const text = await res.text();
      const stamp = new Date().toISOString().replace(/[:.]/g, "-");
      downloadDataUri(
        `intrax-inspector-${stamp}.${format}`,
        format === "csv" ? "text/csv" : "application/x-ndjson",
        text,
      );
    } catch (e) {
      toast.error(`导出失败: ${e instanceof Error ? e.message : String(e)}`);
    }
  };

  const clearEvents = async () => {
    if (clearing || !canWrite) return;
    setClearing(true);
    try {
      const res = await clearInspectorEvents();
      toast.success(`已清空 ${res.cleared} 条事件`);
      setRefreshTick((n) => n + 1);
    } catch (e) {
      toast.error(`清空失败: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setClearing(false);
    }
  };

  if (loading && !data) return <Empty title="加载请求观测…" />;
  if (error && !data) {
    if (error.includes("404") || error.includes("not found")) {
      return <Empty title="当前后端不支持请求观测" hint="请升级服务端到 v0.9.0+。" />;
    }
    return <ErrorState message={error} />;
  }

  const events = data?.events ?? [];

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2 space-y-0">
          <div className="flex flex-col gap-1">
            <CardTitle>请求观测 Inspector</CardTitle>
            <CardDescription>
              HTTP / HTTPS 终结请求元数据（有界内存环形缓冲，不捕获正文；默认剥离 query 与
              Header）。
            </CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Badge variant="outline" className={data?.enabled ? OK_BADGE : undefined}>
              {data?.enabled ? "enabled" : "disabled"}
            </Badge>
            <Badge variant="outline" className="font-mono">
              buffer {data?.stored_events ?? 0}/{data?.max_events ?? 0}
            </Badge>
            <Badge variant="outline" className="font-mono">
              evicted {data?.evicted_total ?? 0}
            </Badge>
          </div>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          <div className="flex flex-wrap items-end gap-3">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="inspector-tunnel" className="text-xs">
                tunnel
              </Label>
              <Input
                id="inspector-tunnel"
                className="w-44"
                placeholder="https:app.example.com"
                value={tunnel}
                onChange={(e) => setTunnel(e.target.value)}
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="inspector-method" className="text-xs">
                method
              </Label>
              <Select value={method} onValueChange={setMethod}>
                <SelectTrigger id="inspector-method" className="w-32" aria-label="method filter">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value={ALL}>全部</SelectItem>
                  {METHOD_OPTIONS.map((m) => (
                    <SelectItem key={m} value={m}>
                      {m}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="inspector-status" className="text-xs">
                status class
              </Label>
              <Select value={statusClass} onValueChange={setStatusClass}>
                <SelectTrigger id="inspector-status" className="w-32" aria-label="status filter">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value={ALL}>全部</SelectItem>
                  {STATUS_CLASS_OPTIONS.map((c) => (
                    <SelectItem key={c} value={c}>
                      {c}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="inspector-status-code" className="text-xs">
                status code
              </Label>
              <Input
                id="inspector-status-code"
                className="w-24"
                placeholder="200"
                inputMode="numeric"
                value={statusCode}
                onChange={(e) => setStatusCode(e.target.value.replace(/[^0-9]/g, "").slice(0, 3))}
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="inspector-decision" className="text-xs">
                decision
              </Label>
              <Select value={decision} onValueChange={setDecision}>
                <SelectTrigger
                  id="inspector-decision"
                  className="w-44"
                  aria-label="decision filter"
                >
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value={ALL}>全部</SelectItem>
                  {DECISIONS.map((d) => (
                    <SelectItem key={d} value={d}>
                      {d}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="inspector-search" className="text-xs">
                search
              </Label>
              <Input
                id="inspector-search"
                className="w-48"
                placeholder="path / host"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="inspector-trace" className="text-xs">
                trace_id
              </Label>
              <Input
                id="inspector-trace"
                className="w-64 font-mono"
                placeholder="32 hex trace id"
                value={traceId}
                onChange={(e) => setTraceId(e.target.value)}
              />
            </div>
            <div className="flex items-center gap-2 pb-1">
              <Checkbox
                id="inspector-live"
                checked={live}
                onCheckedChange={(checked) => setLive(checked === true)}
              />
              <Label htmlFor="inspector-live" className="text-xs">
                实时流
              </Label>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button variant="outline" size="sm" onClick={() => setRefreshTick((n) => n + 1)}>
                刷新
              </Button>
              <Button variant="outline" size="sm" onClick={() => setPaused((p) => !p)}>
                {paused ? "继续刷新" : "暂停刷新"}
              </Button>
              <Button
                variant="outline"
                size="sm"
                disabled={events.length === 0}
                onClick={() => exportEventsJson(events)}
              >
                导出 JSON
              </Button>
              <Button
                variant="outline"
                size="sm"
                disabled={events.length === 0}
                onClick={() => exportEventsCsv(events)}
              >
                导出 CSV
              </Button>
              <Button variant="outline" size="sm" onClick={() => void downloadServerExport("csv")}>
                服务端导出 CSV
              </Button>
              <Button
                variant="outline"
                size="sm"
                onClick={() => void downloadServerExport("jsonl")}
              >
                服务端导出 JSONL
              </Button>
              <Button
                variant="destructive"
                size="sm"
                disabled={!canWrite || clearing || !data?.enabled}
                onClick={() => void clearEvents()}
              >
                {clearing ? "清空中…" : "清空事件"}
              </Button>
            </div>
          </div>
          {error && data ? (
            <div className="rounded-md border border-amber-500/40 bg-amber-50/60 px-3 py-2 text-xs text-amber-800 dark:bg-amber-950/20 dark:text-amber-300">
              刷新失败（显示上次数据）：{error}
            </div>
          ) : null}
          {data && !data.enabled ? (
            <Empty
              title="请求观测未启用"
              hint="在 server.toml 配置 [inspector] enabled=true 后重启服务；默认不捕获正文、query 与 Header。"
            />
          ) : events.length === 0 ? (
            <Empty
              title="暂无请求事件"
              hint="访问已注册的 HTTP/HTTPS 终结隧道后，事件会出现在这里。"
            />
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>time</TableHead>
                  <TableHead>method</TableHead>
                  <TableHead>host / path</TableHead>
                  <TableHead>status</TableHead>
                  <TableHead>decision</TableHead>
                  <TableHead>latency</TableHead>
                  <TableHead>client ip</TableHead>
                  <TableHead>tunnel</TableHead>
                  <TableHead>request id</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {events.map((ev) => (
                  <TableRow key={ev.id} className="cursor-pointer" onClick={() => setSelected(ev)}>
                    <TableCell className="whitespace-nowrap text-xs">{formatTs(ev.ts)}</TableCell>
                    <TableCell className="font-mono text-xs">{ev.method}</TableCell>
                    <TableCell className="max-w-64 truncate font-mono text-xs">
                      {ev.host}
                      {ev.path}
                    </TableCell>
                    <TableCell>
                      <Badge variant="outline" className={statusBadgeClass(ev.status_class)}>
                        {ev.status ?? "—"}
                      </Badge>
                    </TableCell>
                    <TableCell>
                      <Badge variant="outline" className={decisionBadgeClass(ev.decision)}>
                        {ev.decision}
                      </Badge>
                    </TableCell>
                    <TableCell className="font-mono text-xs">
                      {ev.latency_ms != null ? `${ev.latency_ms} ms` : "—"}
                    </TableCell>
                    <TableCell className="font-mono text-xs">{ev.client_ip}</TableCell>
                    <TableCell className="font-mono text-xs">{ev.tunnel}</TableCell>
                    <TableCell className="font-mono text-xs">{ev.request_id || "—"}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      <Sheet open={!!selected} onOpenChange={(open) => (!open ? setSelected(null) : undefined)}>
        <SheetContent className="w-full overflow-y-auto sm:max-w-2xl">
          <SheetHeader>
            <SheetTitle>请求详情</SheetTitle>
            <SheetDescription>
              {selected ? `${selected.method} ${selected.host}${selected.path}` : ""}
            </SheetDescription>
          </SheetHeader>
          {selected ? (
            <div className="flex flex-col gap-4 p-4">
              <div className="grid grid-cols-2 gap-4 md:grid-cols-3">
                <DetailField label="request_id" value={selected.request_id} />
                <DetailField label="status" value={selected.status ?? "—"} />
                <DetailField label="decision" value={selected.decision} />
                <DetailField label="tunnel" value={selected.tunnel} />
                <DetailField label="scheme" value={selected.scheme} />
                <DetailField label="method" value={selected.method} />
                <DetailField label="host" value={selected.host} />
                <DetailField label="path" value={selected.path} />
                <DetailField
                  label="query stripped"
                  value={selected.query_stripped ? "yes" : "no"}
                />
                <DetailField label="client_ip" value={selected.client_ip} />
                <DetailField
                  label="latency"
                  value={selected.latency_ms != null ? `${selected.latency_ms} ms` : "—"}
                />
                <DetailField label="request_bytes" value={selected.request_bytes} />
                <DetailField label="response_bytes" value={selected.response_bytes} />
                <DetailField label="time" value={formatTs(selected.ts)} />
                <DetailField label="user_agent" value={selected.user_agent ?? "—"} />
                <DetailField label="protocol" value={selected.protocol ?? "—"} />
                <DetailField label="trace_id" value={selected.trace_id ?? "—"} />
                <DetailField
                  label="upstream_reused"
                  value={selected.upstream_reused ? "true" : "false"}
                />
                <DetailField label="upgrade" value={selected.upgrade ?? "—"} />
              </div>
              {selected.error ? (
                <div className="rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 font-mono text-xs text-destructive">
                  {selected.error}
                </div>
              ) : null}
              <div className="flex flex-col gap-2">
                <span className="text-sm font-medium">request headers</span>
                <HeadersView headers={selected.request_headers} />
              </div>
              <div className="flex flex-col gap-2">
                <span className="text-sm font-medium">response headers</span>
                <HeadersView headers={selected.response_headers} />
              </div>
            </div>
          ) : null}
        </SheetContent>
      </Sheet>
    </div>
  );
}
