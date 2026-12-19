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
import { useI18n } from "@/i18n";
import { fetchReport, type Report } from "@/lib/api";
import { formatBytes } from "@/lib/format";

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
  const { t } = useI18n();
  const [from, setFrom] = useState<number>(todayStart());
  const [to, setTo] = useState<number>(Math.floor(Date.now() / 1000));
  const [report, setReport] = useState<Report | null>(null);
  const [enabled, setEnabled] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const trafficChartConfig = {
    egress: {
      label: t("traffic.chartEgress"),
      color: "var(--chart-1)",
    },
    ingress: {
      label: t("traffic.chartIngress"),
      color: "var(--chart-2)",
    },
  } satisfies ChartConfig;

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
    return <Empty title={t("traffic.disabledTitle")} hint={t("traffic.disabledHint")} />;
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
    {
      title: t("traffic.totalEgress"),
      value: formatBytes(totals.egress),
      hint: t("traffic.tunnelsHint", { count: rows.length }),
    },
    {
      title: t("traffic.totalIngress"),
      value: formatBytes(totals.ingress),
      hint: t("traffic.clientsHint", { count: clientRows.length }),
    },
    {
      title: t("traffic.totalFlows"),
      value: String(totals.flows),
      hint: t("traffic.ledgerInterval"),
    },
    {
      title: t("traffic.errors"),
      value: String(totals.errors),
      hint: t("traffic.failedFlows"),
    },
  ];

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardContent className="flex flex-wrap items-end gap-3 text-sm">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="traffic-from">{t("traffic.from")}</Label>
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
            <Label htmlFor="traffic-to">{t("traffic.to")}</Label>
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
            {t("traffic.today")}
          </Button>
          <Button variant="outline" onClick={() => setPreset(7)}>
            {t("traffic.last7")}
          </Button>
          <Button variant="outline" onClick={() => setPreset(30)}>
            {t("traffic.last30")}
          </Button>
          <Button variant="outline" onClick={() => setPreset(0)}>
            {t("traffic.resetEnd")}
          </Button>
          {report ? (
            <Button variant="outline" className="ml-auto" onClick={() => downloadCsv(report)}>
              {t("traffic.exportCsv")}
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
          <CardTitle>{t("traffic.chartTitle")}</CardTitle>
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
            <Empty title={t("traffic.emptyRange")} />
          )}
        </CardContent>
      </Card>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>{t("traffic.tunnelsTitle")}</CardTitle>
          </CardHeader>
          <CardContent>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t("traffic.colId")}</TableHead>
                  <TableHead>{t("traffic.colEgress")}</TableHead>
                  <TableHead>{t("traffic.colIngress")}</TableHead>
                  <TableHead>{t("traffic.colFlows")}</TableHead>
                  <TableHead>{t("traffic.colErrors")}</TableHead>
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
            <CardTitle>{t("traffic.clientsTitle")}</CardTitle>
          </CardHeader>
          <CardContent>
            {clientRows.length === 0 ? (
              <Empty title={t("traffic.emptyClients")} />
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("traffic.colClient")}</TableHead>
                    <TableHead>{t("traffic.colEgress")}</TableHead>
                    <TableHead>{t("traffic.colIngress")}</TableHead>
                    <TableHead>{t("traffic.colFlows")}</TableHead>
                    <TableHead>{t("traffic.colErrors")}</TableHead>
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
