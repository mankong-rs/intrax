import { useEffect, useState } from "react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Empty } from "@/components/Empty";
import { ErrorState } from "@/components/ErrorState";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardTitle } from "@/components/ui/card";
import { Table, TBody, TD, TH, THead, TR } from "@/components/ui/table";
import { fetchReport, type Report } from "@/lib/api";
import { formatBytes } from "@/lib/format";

function todayStart(): number {
  const now = Math.floor(Date.now() / 1000);
  return now - (now % 86400);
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

  if (!enabled) {
    return (
      <Empty title="未启用流量账本" hint="在 server.toml 配置 ledger_dir 后可查看区间报表。" />
    );
  }
  if (error) return <ErrorState message={error} />;

  const rows = Object.entries(report?.tunnels ?? {}).sort((a, b) => b[1].egress - a[1].egress);
  const chart = rows
    .slice(0, 10)
    .map(([id, acc]) => ({ id, egress: acc.egress, ingress: acc.ingress }));

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <label>From</label>
        <input
          type="date"
          className="rounded-lg border border-[var(--border)] bg-white px-2 py-1"
          onChange={(e) =>
            e.target.value && setFrom(Date.parse(`${e.target.value}T00:00:00Z`) / 1000)
          }
        />
        <label>To</label>
        <input
          type="date"
          className="rounded-lg border border-[var(--border)] bg-white px-2 py-1"
          onChange={(e) =>
            e.target.value && setTo(Date.parse(`${e.target.value}T00:00:00Z`) / 1000 + 86400)
          }
        />
        <Button
          onClick={() => {
            setFrom(todayStart());
            setTo(Math.floor(Date.now() / 1000));
          }}
        >
          今日
        </Button>
      </div>

      <Card>
        <CardContent>
          <CardTitle>Egress by tunnel (top 10)</CardTitle>
          <div className="mt-2">
            {chart.length > 0 ? (
              <ResponsiveContainer width="100%" height={240}>
                <BarChart data={chart} margin={{ top: 8, right: 8, bottom: 0, left: 0 }}>
                  <CartesianGrid stroke="#eef1f5" vertical={false} />
                  <XAxis dataKey="id" tick={{ fontSize: 11 }} />
                  <YAxis width={50} tickFormatter={(v) => formatBytes(Number(v))} />
                  <Tooltip formatter={(v) => formatBytes(Number(v))} />
                  <Bar dataKey="egress" fill="#6366f1" />
                  <Bar dataKey="ingress" fill="#22c55e" />
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <Empty title="该区间无流量" />
            )}
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardContent>
          <CardTitle>Tunnels</CardTitle>
          <Table className="mt-2">
            <THead>
              <TR>
                <TH>id</TH>
                <TH>egress</TH>
                <TH>ingress</TH>
                <TH>flows</TH>
                <TH>errors</TH>
              </TR>
            </THead>
            <TBody>
              {rows.map(([id, a]) => (
                <TR key={id}>
                  <TD>{id}</TD>
                  <TD>{formatBytes(a.egress)}</TD>
                  <TD>{formatBytes(a.ingress)}</TD>
                  <TD>{a.flows}</TD>
                  <TD>{a.errors}</TD>
                </TR>
              ))}
            </TBody>
          </Table>
        </CardContent>
      </Card>
    </div>
  );
}
