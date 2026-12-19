import { useState } from "react";
import { toast } from "sonner";
import { Empty } from "@/components/Empty";
import { ErrorState } from "@/components/ErrorState";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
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
import { useI18n } from "@/i18n";
import {
  createShare,
  fetchShares,
  revokeShare,
  type CreatedShare,
  type ShareView,
} from "@/lib/api";
import { usePolling } from "@/lib/hooks";
import { useAppStore } from "@/store/app";

const STATUS_BADGE: Record<string, string> = {
  active:
    "border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-500/30 dark:bg-emerald-500/15 dark:text-emerald-300",
  revoked: "border-destructive/30 bg-destructive/10 text-destructive dark:border-destructive/40",
  expired:
    "border-amber-200 bg-amber-50 text-amber-800 dark:border-amber-500/30 dark:bg-amber-500/15 dark:text-amber-300",
  exhausted:
    "border-amber-200 bg-amber-50 text-amber-800 dark:border-amber-500/30 dark:bg-amber-500/15 dark:text-amber-300",
};

function formatTime(ts?: number | null) {
  return ts ? new Date(ts * 1000).toLocaleString() : "—";
}

export function Shares() {
  const canWrite = useAppStore((s) => (s.principal?.role ?? "admin") === "admin");
  const { data, error, loading, refresh } = usePolling(fetchShares, 5000, true);
  const [showCreate, setShowCreate] = useState(false);
  const [tunnel, setTunnel] = useState("https:app.example.com");
  const [label, setLabel] = useState("");
  const [pathPrefix, setPathPrefix] = useState("");
  const [ttlSecs, setTtlSecs] = useState(3600);
  const [maxUses, setMaxUses] = useState("");
  const [creating, setCreating] = useState(false);
  const [revoking, setRevoking] = useState<string | null>(null);
  const [created, setCreated] = useState<CreatedShare | null>(null);
  const { t } = useI18n();

  const shares: ShareView[] = data?.shares ?? [];

  const statusLabel = (status: string) => {
    switch (status) {
      case "active":
        return t("shares.statusActive");
      case "revoked":
        return t("shares.statusRevoked");
      case "expired":
        return t("shares.statusExpired");
      case "exhausted":
        return t("shares.statusExhausted");
      default:
        return status;
    }
  };

  const submitCreate = async () => {
    if (creating) return;
    const trimmedTunnel = tunnel.trim();
    if (!trimmedTunnel) {
      toast.error(t("shares.tunnelRequired"));
      return;
    }
    if (ttlSecs <= 0) {
      toast.error(t("shares.ttlPositive"));
      return;
    }
    const parsedMax = maxUses.trim() === "" ? null : Number(maxUses);
    if (parsedMax !== null && (!Number.isInteger(parsedMax) || parsedMax <= 0)) {
      toast.error(t("shares.maxUsesInvalid"));
      return;
    }
    setCreating(true);
    try {
      const result = await createShare({
        tunnel: trimmedTunnel,
        label: label.trim() || undefined,
        path_prefix: pathPrefix.trim() || undefined,
        ttl_secs: ttlSecs,
        max_uses: parsedMax,
      });
      setCreated(result);
      setShowCreate(false);
      setLabel("");
      setPathPrefix("");
      setMaxUses("");
      refresh();
      toast.success(t("shares.createdToast"));
    } catch (e) {
      toast.error(
        t("shares.createFailed", {
          error: e instanceof Error ? e.message : String(e),
        }),
      );
    } finally {
      setCreating(false);
    }
  };

  const revoke = async (id: string) => {
    if (revoking) return;
    setRevoking(id);
    try {
      await revokeShare(id);
      refresh();
      toast.success(t("shares.revokedToast"));
    } catch (e) {
      toast.error(
        t("shares.revokeFailed", {
          error: e instanceof Error ? e.message : String(e),
        }),
      );
    } finally {
      setRevoking(null);
    }
  };

  if (loading && !data) return <Empty title={t("shares.loading")} />;
  if (error && !data) {
    if (error.includes("404") || error.includes("not found")) {
      return <Empty title={t("shares.unsupportedTitle")} hint={t("shares.unsupportedHint")} />;
    }
    return <ErrorState message={error} />;
  }

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2 space-y-0">
          <div className="flex flex-col gap-1">
            <CardTitle>{t("shares.title")}</CardTitle>
            <CardDescription>
              {t("shares.descPrefix")}
              <code>require_share=true</code>
              {t("shares.descSuffix")}
            </CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Badge
              variant="outline"
              className={data?.enabled ? undefined : "text-muted-foreground"}
            >
              {data?.enabled ? t("common.enabled") : t("common.disabled")}
            </Badge>
            <Badge variant="outline">{t("shares.linksBadge", { count: shares.length })}</Badge>
            <Button variant="outline" size="sm" onClick={refresh}>
              {t("common.refresh")}
            </Button>
            <Button
              size="sm"
              disabled={!canWrite || !data?.enabled}
              onClick={() => setShowCreate(true)}
            >
              {t("shares.new")}
            </Button>
          </div>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {data && !data.enabled ? (
            <Empty title={t("shares.disabledTitle")} hint={t("shares.disabledHint")} />
          ) : shares.length === 0 ? (
            <Empty title={t("shares.emptyTitle")} hint={t("shares.emptyHint")} />
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t("shares.colId")}</TableHead>
                  <TableHead>{t("shares.colTunnel")}</TableHead>
                  <TableHead>{t("shares.colPath")}</TableHead>
                  <TableHead>{t("shares.colLabel")}</TableHead>
                  <TableHead>{t("shares.colStatus")}</TableHead>
                  <TableHead>{t("shares.colExpires")}</TableHead>
                  <TableHead>{t("shares.colUses")}</TableHead>
                  <TableHead>{t("shares.colCreatedBy")}</TableHead>
                  <TableHead>{t("shares.colActions")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {shares.map((s) => (
                  <TableRow key={s.id}>
                    <TableCell className="font-mono text-xs">{s.id}</TableCell>
                    <TableCell className="font-mono text-xs">{s.tunnel}</TableCell>
                    <TableCell className="font-mono text-xs">{s.path_prefix ?? "/"}</TableCell>
                    <TableCell>{s.label || "—"}</TableCell>
                    <TableCell>
                      <Badge variant="outline" className={STATUS_BADGE[s.status]}>
                        {statusLabel(s.status)}
                      </Badge>
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-xs">
                      {formatTime(s.expires_at)}
                    </TableCell>
                    <TableCell className="font-mono text-xs">
                      {s.max_uses != null ? `${s.used_total}/${s.max_uses}` : s.used_total}
                    </TableCell>
                    <TableCell className="text-xs">{s.created_by}</TableCell>
                    <TableCell>
                      <Button
                        variant="destructive"
                        size="sm"
                        disabled={!canWrite || s.status !== "active" || revoking === s.id}
                        onClick={() => void revoke(s.id)}
                      >
                        {revoking === s.id ? t("shares.revoking") : t("shares.revoke")}
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      <Sheet open={showCreate} onOpenChange={setShowCreate}>
        <SheetContent className="w-full sm:max-w-md">
          <SheetHeader>
            <SheetTitle>{t("shares.createTitle")}</SheetTitle>
            <SheetDescription>
              {t("shares.createDescPrefix")}
              <code>require_share=true</code>
              {t("shares.createDescSuffix")}
            </SheetDescription>
          </SheetHeader>
          <div className="flex flex-col gap-4 p-4">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="share-tunnel">{t("shares.formTunnel")}</Label>
              <Input
                id="share-tunnel"
                placeholder="https:app.example.com"
                value={tunnel}
                onChange={(e) => setTunnel(e.target.value)}
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="share-label">{t("shares.formLabel")}</Label>
              <Input id="share-label" value={label} onChange={(e) => setLabel(e.target.value)} />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="share-path-prefix">{t("shares.formPathPrefix")}</Label>
              <Input
                id="share-path-prefix"
                placeholder="/docs"
                value={pathPrefix}
                onChange={(e) => setPathPrefix(e.target.value)}
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="share-ttl">{t("shares.formTtl")}</Label>
              <Input
                id="share-ttl"
                type="number"
                min={1}
                value={ttlSecs}
                onChange={(e) => setTtlSecs(Number(e.target.value) || 0)}
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="share-max-uses">{t("shares.formMaxUses")}</Label>
              <Input
                id="share-max-uses"
                type="number"
                min={1}
                placeholder={t("shares.formMaxUsesPlaceholder")}
                value={maxUses}
                onChange={(e) => setMaxUses(e.target.value)}
              />
            </div>
            <div className="flex gap-2">
              <Button disabled={!canWrite || creating} onClick={() => void submitCreate()}>
                {creating ? t("shares.creating") : t("shares.create")}
              </Button>
              <Button variant="outline" onClick={() => setShowCreate(false)}>
                {t("common.cancel")}
              </Button>
            </div>
          </div>
        </SheetContent>
      </Sheet>

      <Sheet open={!!created} onOpenChange={(open) => (!open ? setCreated(null) : undefined)}>
        <SheetContent className="w-full sm:max-w-lg">
          <SheetHeader>
            <SheetTitle>{t("shares.createdTitle")}</SheetTitle>
            <SheetDescription>{t("shares.createdDesc")}</SheetDescription>
          </SheetHeader>
          {created ? (
            <div className="flex flex-col gap-4 p-4">
              <div className="rounded-md border bg-muted/40 p-3 font-mono text-xs break-all">
                {created.url}
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  onClick={() => {
                    void navigator.clipboard?.writeText(created.url);
                    toast.success(t("common.copied"));
                  }}
                >
                  {t("common.copyLink")}
                </Button>
                <Button variant="outline" onClick={() => setCreated(null)}>
                  {t("common.close")}
                </Button>
              </div>
              <div className="grid grid-cols-2 gap-3 text-sm">
                <div>
                  <div className="text-xs text-muted-foreground">id</div>
                  <div className="font-mono">{created.share.id}</div>
                </div>
                <div>
                  <div className="text-xs text-muted-foreground">{t("shares.colTunnel")}</div>
                  <div className="font-mono">{created.share.tunnel}</div>
                </div>
                <div>
                  <div className="text-xs text-muted-foreground">path_prefix</div>
                  <div className="font-mono">{created.share.path_prefix ?? "/"}</div>
                </div>
                <div>
                  <div className="text-xs text-muted-foreground">{t("shares.createdExpires")}</div>
                  <div>{formatTime(created.share.expires_at)}</div>
                </div>
                <div>
                  <div className="text-xs text-muted-foreground">{t("shares.createdMaxUses")}</div>
                  <div>{created.share.max_uses ?? t("common.unlimited")}</div>
                </div>
              </div>
            </div>
          ) : null}
        </SheetContent>
      </Sheet>
    </div>
  );
}
