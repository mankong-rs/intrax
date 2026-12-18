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

  const shares: ShareView[] = data?.shares ?? [];

  const submitCreate = async () => {
    if (creating) return;
    const trimmedTunnel = tunnel.trim();
    if (!trimmedTunnel) {
      toast.error("请填写隧道（如 https:app.example.com）");
      return;
    }
    if (ttlSecs <= 0) {
      toast.error("TTL 必须大于 0 秒");
      return;
    }
    const parsedMax = maxUses.trim() === "" ? null : Number(maxUses);
    if (parsedMax !== null && (!Number.isInteger(parsedMax) || parsedMax <= 0)) {
      toast.error("max uses 必须为正整数或留空");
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
      toast.success("分享链接已创建（链接仅显示一次）");
    } catch (e) {
      toast.error(`创建分享失败: ${e instanceof Error ? e.message : String(e)}`);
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
      toast.success("分享已撤销");
    } catch (e) {
      toast.error(`撤销失败: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setRevoking(null);
    }
  };

  if (loading && !data) return <Empty title="加载分享链接…" />;
  if (error && !data) {
    if (error.includes("404") || error.includes("not found")) {
      return <Empty title="当前后端不支持分享链接" hint="请升级服务端到 v0.9.0+。" />;
    }
    return <ErrorState message={error} />;
  }

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2 space-y-0">
          <div className="flex flex-col gap-1">
            <CardTitle>临时分享链接</CardTitle>
            <CardDescription>
              为启用 <code>require_share=true</code> 的 HTTP/HTTPS
              终结隧道生成带有效期/次数上限的访客会话链接，Token 仅创建时显示一次。
            </CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Badge
              variant="outline"
              className={data?.enabled ? undefined : "text-muted-foreground"}
            >
              {data?.enabled ? "enabled" : "disabled"}
            </Badge>
            <Badge variant="outline">{shares.length} links</Badge>
            <Button variant="outline" size="sm" onClick={refresh}>
              刷新
            </Button>
            <Button
              size="sm"
              disabled={!canWrite || !data?.enabled}
              onClick={() => setShowCreate(true)}
            >
              新建分享
            </Button>
          </div>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {data && !data.enabled ? (
            <Empty
              title="分享功能未启用"
              hint="在 server.toml 配置 [share] enabled=true，并为目标隧道的 [access.tunnels] 设置 require_share=true 后重启服务。"
            />
          ) : shares.length === 0 ? (
            <Empty
              title="暂无分享链接"
              hint="点击「新建分享」为受分享保护的隧道创建一次性访客链接。"
            />
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>id</TableHead>
                  <TableHead>tunnel</TableHead>
                  <TableHead>path</TableHead>
                  <TableHead>label</TableHead>
                  <TableHead>status</TableHead>
                  <TableHead>expires</TableHead>
                  <TableHead>uses</TableHead>
                  <TableHead>created_by</TableHead>
                  <TableHead>actions</TableHead>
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
                        {s.status}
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
                        {revoking === s.id ? "撤销中…" : "撤销"}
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
            <SheetTitle>新建分享链接</SheetTitle>
            <SheetDescription>
              目标隧道需已配置 <code>require_share=true</code>；创建后链接只显示一次。
            </SheetDescription>
          </SheetHeader>
          <div className="flex flex-col gap-4 p-4">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="share-tunnel">tunnel</Label>
              <Input
                id="share-tunnel"
                placeholder="https:app.example.com"
                value={tunnel}
                onChange={(e) => setTunnel(e.target.value)}
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="share-label">label（可选）</Label>
              <Input id="share-label" value={label} onChange={(e) => setLabel(e.target.value)} />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="share-path-prefix">path_prefix（可选，默认全路径）</Label>
              <Input
                id="share-path-prefix"
                placeholder="/docs"
                value={pathPrefix}
                onChange={(e) => setPathPrefix(e.target.value)}
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="share-ttl">ttl_secs</Label>
              <Input
                id="share-ttl"
                type="number"
                min={1}
                value={ttlSecs}
                onChange={(e) => setTtlSecs(Number(e.target.value) || 0)}
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="share-max-uses">max_uses（可选，留空不限）</Label>
              <Input
                id="share-max-uses"
                type="number"
                min={1}
                placeholder="unlimited"
                value={maxUses}
                onChange={(e) => setMaxUses(e.target.value)}
              />
            </div>
            <div className="flex gap-2">
              <Button disabled={!canWrite || creating} onClick={() => void submitCreate()}>
                {creating ? "创建中…" : "创建"}
              </Button>
              <Button variant="outline" onClick={() => setShowCreate(false)}>
                取消
              </Button>
            </div>
          </div>
        </SheetContent>
      </Sheet>

      <Sheet open={!!created} onOpenChange={(open) => (!open ? setCreated(null) : undefined)}>
        <SheetContent className="w-full sm:max-w-lg">
          <SheetHeader>
            <SheetTitle>分享链接已创建</SheetTitle>
            <SheetDescription>
              链接中的 Token 仅显示一次，请立即复制并安全发送给访客。
            </SheetDescription>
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
                    toast.success("已复制链接");
                  }}
                >
                  复制链接
                </Button>
                <Button variant="outline" onClick={() => setCreated(null)}>
                  关闭
                </Button>
              </div>
              <div className="grid grid-cols-2 gap-3 text-sm">
                <div>
                  <div className="text-xs text-muted-foreground">id</div>
                  <div className="font-mono">{created.share.id}</div>
                </div>
                <div>
                  <div className="text-xs text-muted-foreground">tunnel</div>
                  <div className="font-mono">{created.share.tunnel}</div>
                </div>
                <div>
                  <div className="text-xs text-muted-foreground">path_prefix</div>
                  <div className="font-mono">{created.share.path_prefix ?? "/"}</div>
                </div>
                <div>
                  <div className="text-xs text-muted-foreground">expires</div>
                  <div>{formatTime(created.share.expires_at)}</div>
                </div>
                <div>
                  <div className="text-xs text-muted-foreground">max_uses</div>
                  <div>{created.share.max_uses ?? "unlimited"}</div>
                </div>
              </div>
            </div>
          ) : null}
        </SheetContent>
      </Sheet>
    </div>
  );
}
