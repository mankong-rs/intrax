import { useEffect, useState } from "react";
import { Bar, BarChart, CartesianGrid, XAxis, YAxis } from "recharts";
import { Empty } from "@/components/Empty";
import { ErrorState } from "@/components/ErrorState";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  ChartContainer,
  ChartTooltip,
  ChartTooltipContent,
  type ChartConfig,
} from "@/components/ui/chart";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { fetchReport, type Report } from "@/lib/api";
import { formatBytes } from "@/lib/format";

const trafficChartConfig = {
  egress: {
    label: "Egress",
    color: "var(--chart-1)",
  },
  ingress: {
    label: "Ingress",
    color: "var(--chart-2)",
  },
} satisfies ChartConfig;

function todayStart(): number {
  const now = Math.floor(Date.now() / 1000);
  return now - (now % 86400);
}

function downloadCsv(report: Report) {
  const lines = ["scope,id,egress,ingress,flows,errors"];
  for (const [id, a] of Object.entries(report.tunnels)) {
    lines.push(`tunnel,${JSON.stringify(id)},${a.egress},${a.ingress},${a.flows},${a.errors}`);
  }
  for (const [id, a] of Object.entries(report.clients)) {
    lines.push(`client,${JSON.stringify(id)},${a.egress},${a.ingress},${a.flows},${a.errors}`);
  }
  const blob = new Blob([lines.join("\n")], { type: "text/csv;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `intrax-report-${report.from}-${report.to}.csv`;
  a.click();
  URL.revokeObjectURL(url);
}

export function Traffic() {
  const [from, setFrom] = useState<number>(todayStart());
  const [to, setTo] = useState<number>(Math.floor(Date.now() / 1000));
  const [report, setReport] = useState<Report | null>(null);
  const [enabled, setEnabled] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let alive = true;
    fetchReport(from, to)
      .then((r) => {
        if (!alive) return;
        setEnabled(r !== null);
        setReport(r);
        setError(null);
      })
      .catch((e: unknown) => alive && setError(String(e)));
    return () => {
      alive = false;
    };
  }, [from, to]);

  const setPreset = (days: number) => {
    const now = Math.floor(Date.now() / 1000);
    setTo(now);
    setFrom(days === 1 ? todayStart() : now - days * 86400);
  };

  if (!enabled) {
    return (
      <Empty title="未启用流量账本" hint="在 server.toml 配置 ledger_dir 后可查看区间报表。" />
    );
  }
  if (error) return <ErrorState message={error} />;

  const rows = Object.entries(report?.tunnels ?? {}).sort((a, b) => b[1].egress - a[1].egress);
  const clientRows = Object.entries(report?.clients ?? {}).sort(
    (a, b) => b[1].egress - a[1].egress,
  );
  const totals = rows.reduce(
    (a, [, r]) => ({
      egress: a.egress + r.egress,
      ingress: a.ingress + r.ingress,
      flows: a.flows + r.flows,
      errors: a.errors + r.errors,
    }),
    { egress: 0, ingress: 0, flows: 0, errors: 0 },
  );
  const chart = rows
    .slice(0, 10)
    .map(([id, acc]) => ({ id, egress: acc.egress, ingress: acc.ingress }));

  const summary = [
    { title: "Total egress", value: formatBytes(totals.egress), hint: `${rows.length} tunnels` },
    {
      title: "Total ingress",
      value: formatBytes(totals.ingress),
      hint: `${clientRows.length} clients`,
    },
    { title: "Total flows", value: String(totals.flows), hint: "ledger interval" },
    { title: "Errors", value: String(totals.errors), hint: "failed flows" },
  ];

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardContent className="flex flex-wrap items-end gap-3 text-sm">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="traffic-from">From</Label>
            <Input
              id="traffic-from"
              type="date"
              className="w-40"
              defaultValue={new Date(from * 1000).toISOString().slice(0, 10)}
              onChange={(e) =>
                e.target.value && setFrom(Date.parse(`${e.target.value}T00:00:00Z`) / 1000)
              }
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="traffic-to">To</Label>
            <Input
              id="traffic-to"
              type="date"
              className="w-40"
              defaultValue={new Date(to * 1000).toISOString().slice(0, 10)}
              onChange={(e) =>
                e.target.value && setTo(Date.parse(`${e.target.value}T00:00:00Z`) / 1000 + 86400)
              }
            />
          </div>
          <Button variant="outline" onClick={() => setPreset(1)}>
            今日
          </Button>
          <Button variant="outline" onClick={() => setPreset(7)}>
            近 7 天
          </Button>
          <Button variant="outline" onClick={() => setPreset(30)}>
            近 30 天
          </Button>
          <Button variant="outline" onClick={() => setPreset(0)}>
            重置结束到当前
          </Button>
          {report ? (
            <Button variant="outline" className="ml-auto" onClick={() => downloadCsv(report)}>
              导出 CSV
            </Button>
          ) : null}
        </CardContent>
      </Card>

      <div className="grid grid-cols-1 gap-4 md:grid-cols-4">
        {summary.map((s) => (
          <Card key={s.title}>
            <CardHeader>
              <CardDescription>{s.title}</CardDescription>
              <CardTitle className="text-2xl font-semibold tabular-nums">{s.value}</CardTitle>
            </CardHeader>
            <CardContent className="text-xs text-muted-foreground">{s.hint}</CardContent>
          </Card>
        ))}
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Egress / Ingress by tunnel (top 10)</CardTitle>
        </CardHeader>
        <CardContent>
          {chart.length > 0 ? (
            <ChartContainer config={trafficChartConfig} className="aspect-auto h-[240px] w-full">
              <BarChart
                data={chart}
                barCategoryGap="20%"
                barGap={4}
                margin={{ top: 8, right: 8, bottom: 0, left: 0 }}
              >
                <CartesianGrid vertical={false} />
                <XAxis dataKey="id" tickLine={false} axisLine={false} tickMargin={8} />
                <YAxis
                  width={64}
                  tickFormatter={(v) => formatBytes(Number(v))}
                  tickLine={false}
                  axisLine={false}
                />
                <ChartTooltip
                  cursor={false}
                  content={
                    <ChartTooltipContent
                      indicator="dot"
                      formatter={(value) => formatBytes(Number(value))}
                    />
                  }
                />
                <Bar dataKey="egress" fill="var(--color-egress)" radius={4} maxBarSize={48} />
                <Bar dataKey="ingress" fill="var(--color-ingress)" radius={4} maxBarSize={48} />
              </BarChart>
            </ChartContainer>
          ) : (
            <Empty title="该区间无流量" />
          )}
        </CardContent>
      </Card>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Tunnels</CardTitle>
          </CardHeader>
          <CardContent>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>id</TableHead>
                  <TableHead>egress</TableHead>
                  <TableHead>ingress</TableHead>
                  <TableHead>flows</TableHead>
                  <TableHead>errors</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {rows.map(([id, a]) => (
                  <TableRow key={id}>
                    <TableCell>{id}</TableCell>
                    <TableCell>{formatBytes(a.egress)}</TableCell>
                    <TableCell>{formatBytes(a.ingress)}</TableCell>
                    <TableCell>{a.flows}</TableCell>
                    <TableCell>{a.errors}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Clients</CardTitle>
          </CardHeader>
          <CardContent>
            {clientRows.length === 0 ? (
              <Empty title="该区间无客户端记录" />
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>client</TableHead>
                    <TableHead>egress</TableHead>
                    <TableHead>ingress</TableHead>
                    <TableHead>flows</TableHead>
                    <TableHead>errors</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {clientRows.map(([id, a]) => (
                    <TableRow key={id}>
                      <TableCell>{id}</TableCell>
                      <TableCell>{formatBytes(a.egress)}</TableCell>
                      <TableCell>{formatBytes(a.ingress)}</TableCell>
                      <TableCell>{a.flows}</TableCell>
                      <TableCell>{a.errors}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
