import { useCallback, useEffect, useState } from "react";
import { Empty } from "@/components/Empty";
import { ErrorState } from "@/components/ErrorState";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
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
import { fetchAudit, fetchAuditExport, type AuditEvent } from "@/lib/api";

const ALL_ACTIONS = "all";

const ACTIONS = [
  "session.connect",
  "session.disconnect",
  "session.kick",
  "session.takeover",
  "session.auth_failed",
  "client.add",
  "client.revoke",
  "client.rotate_token",
  "client.bind_cert",
  "client.cert_bound",
  "client.enroll",
  "client.cert_rotated",
  "enrollment_token.create",
  "enrollment_token.revoke",
  "registry.reload",
  "access.denied",
  "tunnel.open",
  "tunnel.close",
  "tunnel.reject",
  "limits.update",
  "config.reload",
  "dashboard.auth_failed",
];

const PAGE_SIZE = 100;

export function Audit() {
  const { t } = useI18n();
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [action, setAction] = useState(ALL_ACTIONS);
  const [outcome, setOutcome] = useState("all");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [hasMore, setHasMore] = useState(false);

  const load = useCallback(
    async (reset: boolean, before?: number) => {
      setLoading(true);
      try {
        const page = await fetchAudit({
          limit: PAGE_SIZE,
          action: action === ALL_ACTIONS ? undefined : action,
          before_ts: reset ? undefined : before,
        });
        setEvents((prev) => (reset ? page : [...prev, ...page]));
        setHasMore(page.length === PAGE_SIZE);
        setError(null);
      } catch (e) {
        setError(String(e));
      } finally {
        setLoading(false);
      }
    },
    [action],
  );

  useEffect(() => {
    void load(true);
  }, [load]);

  const exportCsv = async () => {
    setExporting(true);
    try {
      const blob = await fetchAuditExport("csv", {
        action: action === ALL_ACTIONS ? undefined : action,
        outcome: outcome === "all" ? undefined : outcome,
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "intrax-audit.csv";
      a.click();
      URL.revokeObjectURL(url);
    } catch (e) {
      setError(String(e));
    } finally {
      setExporting(false);
    }
  };

  if (error) return <ErrorState message={error} />;
  const visible = outcome === "all" ? events : events.filter((e) => e.outcome === outcome);

  return (
    <Card>
      <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2 space-y-0">
        <CardTitle>{t("audit.title")}</CardTitle>
        <div className="flex flex-wrap items-center gap-2">
          <Select value={action} onValueChange={setAction}>
            <SelectTrigger className="w-[200px]" aria-label={t("audit.actionFilter")}>
              <SelectValue placeholder={t("audit.allActions")} />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value={ALL_ACTIONS}>{t("audit.allActions")}</SelectItem>
              {ACTIONS.map((a) => (
                <SelectItem key={a} value={a}>
                  {a}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Select value={outcome} onValueChange={setOutcome}>
            <SelectTrigger className="w-[140px]" aria-label={t("audit.outcomeFilter")}>
              <SelectValue placeholder={t("audit.allOutcomes")} />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">{t("audit.allOutcomes")}</SelectItem>
              <SelectItem value="ok">ok</SelectItem>
              <SelectItem value="denied">denied</SelectItem>
              <SelectItem value="error">error</SelectItem>
            </SelectContent>
          </Select>
          <Badge variant="outline">{t("audit.eventsBadge", { count: visible.length })}</Badge>
          <Button variant="outline" onClick={() => void load(true)} disabled={loading}>
            {t("common.refresh")}
          </Button>
          <Button variant="outline" onClick={() => void exportCsv()} disabled={exporting}>
            {exporting ? t("audit.exporting") : t("audit.exportCsv")}
          </Button>
        </div>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {visible.length === 0 ? (
          <Empty title={loading ? t("common.loading") : t("audit.empty")} />
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t("audit.colTime")}</TableHead>
                <TableHead>{t("audit.colAction")}</TableHead>
                <TableHead>{t("audit.colActor")}</TableHead>
                <TableHead>{t("audit.colTarget")}</TableHead>
                <TableHead>{t("audit.colOutcome")}</TableHead>
                <TableHead>{t("audit.colDetail")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {visible.map((e, index) => (
                <TableRow key={`${e.ts}-${index}`}>
                  <TableCell className="whitespace-nowrap">
                    {new Date(e.ts * 1000).toLocaleString()}
                  </TableCell>
                  <TableCell>{e.action}</TableCell>
                  <TableCell>{e.actor}</TableCell>
                  <TableCell>{e.target}</TableCell>
                  <TableCell>{e.outcome}</TableCell>
                  <TableCell
                    className="max-w-72 truncate font-mono text-xs"
                    title={JSON.stringify(e.detail)}
                  >
                    {e.detail ? JSON.stringify(e.detail) : "—"}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
        {hasMore ? (
          <div>
            <Button
              variant="outline"
              onClick={() => void load(false, events[events.length - 1]?.ts)}
              disabled={loading}
            >
              {loading ? t("common.loading") : t("audit.loadMore")}
            </Button>
          </div>
        ) : null}
      </CardContent>
    </Card>
  );
}
