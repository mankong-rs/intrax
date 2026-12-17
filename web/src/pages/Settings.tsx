import { useState } from "react";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { reloadConfig, type ReloadReport } from "@/lib/api";
import { useAppStore } from "@/store/app";

export function Settings() {
  const role = useAppStore((s) => s.role);
  const meta = useAppStore((s) => s.meta);
  const canWrite = useAppStore((s) => (s.principal?.role ?? "admin") === "admin");
  const [token, setToken] = useState(localStorage.getItem("intrax_token") ?? "");
  const [saved, setSaved] = useState(false);
  const [reload, setReload] = useState<ReloadReport | null>(null);
  const [reloadError, setReloadError] = useState<string | null>(null);
  const [reloading, setReloading] = useState(false);

  const doReload = async () => {
    setReloading(true);
    setReloadError(null);
    setReload(null);
    try {
      const report = await reloadConfig();
      setReload(report);
    } catch (e) {
      setReloadError(
        e instanceof Error && e.message === "unauthorized" ? "未授权：请设置 token" : String(e),
      );
    } finally {
      setReloading(false);
    }
  };

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader>
          <CardTitle>版本与构建</CardTitle>
          <CardDescription>
            当前面板后端版本信息；完整主机与配置摘要见 System 页面。
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-wrap items-center gap-2 text-sm">
          <Badge variant="outline" className="font-mono">
            v{meta?.version ?? "unknown"}
          </Badge>
          <Badge variant="outline" className="font-mono">
            proto {meta?.protocol_version ?? "unknown"}
          </Badge>
          {meta?.build ? (
            <>
              <Badge variant="secondary" className="font-mono">
                {meta.build.target}
              </Badge>
              <Badge variant="secondary" className="font-mono">
                {meta.build.profile}
              </Badge>
              {meta.build.git_sha ? (
                <Badge variant="outline" className="font-mono">
                  {meta.build.git_sha}
                </Badge>
              ) : null}
            </>
          ) : null}
          <Button variant="outline" size="sm" asChild className="ml-auto">
            <a href="/system">System 详情</a>
          </Button>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Dashboard token</CardTitle>
          <CardDescription>
            面板绑定非 loopback 时需填写 `dashboard_token`；保存后刷新页面生效。
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="dashboard-token">Token</Label>
            <Input
              id="dashboard-token"
              type="password"
              className="w-80"
              placeholder="Bearer token"
              value={token}
              onChange={(e) => setToken(e.target.value)}
            />
          </div>
          <div className="flex items-center gap-3">
            <Button
              onClick={() => {
                if (token) localStorage.setItem("intrax_token", token);
                else localStorage.removeItem("intrax_token");
                setSaved(true);
              }}
            >
              保存
            </Button>
            {saved ? (
              <Badge
                variant="outline"
                className="border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-500/30 dark:bg-emerald-500/15 dark:text-emerald-300"
              >
                已保存（刷新后生效）
              </Badge>
            ) : null}
          </div>
        </CardContent>
      </Card>

      {role === "server" ? (
        <Card>
          <CardHeader>
            <CardTitle>重载配置</CardTitle>
            <CardDescription>
              重新读取 `server.toml`，热应用 `[limits]` 与
              `dashboard_token`；其余字段变更需重启服务。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex items-center gap-3">
              <Button variant="outline" onClick={doReload} disabled={reloading || !canWrite}>
                {reloading ? "重载中…" : "重载配置"}
              </Button>
              {!canWrite ? (
                <span className="text-xs text-muted-foreground">当前角色为 viewer，仅可查看</span>
              ) : null}
            </div>
            {reloadError ? (
              <Alert variant="destructive">
                <AlertDescription>{reloadError}</AlertDescription>
              </Alert>
            ) : null}
            {reload ? (
              <div className="text-sm">
                {reload.changed.length > 0 ? (
                  <div className="text-emerald-600 dark:text-emerald-400">
                    已热应用：{reload.changed.join(", ")}
                  </div>
                ) : (
                  <div className="text-muted-foreground">没有可热应用的变更</div>
                )}
                {reload.warnings.length > 0 ? (
                  <div className="mt-1 text-amber-600 dark:text-amber-400">
                    需重启后生效：{reload.warnings.join(", ")}
                  </div>
                ) : null}
              </div>
            ) : null}
          </CardContent>
        </Card>
      ) : null}
    </div>
  );
}
