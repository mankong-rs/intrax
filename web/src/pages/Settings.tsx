import { ManagementBindings } from "@/components/management-bindings";
import { ManagementTokens } from "@/components/management-tokens";
import { RuntimeFeatures } from "@/components/runtime-features";
import { authHeaders } from "@/lib/api";
import { useState } from "react";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { useI18n } from "@/i18n";
import { reloadConfig, type ReloadReport } from "@/lib/api";
import { useAppStore } from "@/store/app";

export function Settings() {
  const role = useAppStore((s) => s.role);
  const meta = useAppStore((s) => s.meta);
  const isOidcSession = useAppStore((s) => !!s.principal?.csrf_token);
  const canWrite = useAppStore((s) => (s.principal?.role ?? "admin") === "admin");
  const [token, setToken] = useState(localStorage.getItem("intrax_token") ?? "");
  const [saved, setSaved] = useState(false);
  const [reload, setReload] = useState<ReloadReport | null>(null);
  const [reloadError, setReloadError] = useState<string | null>(null);
  const [reloading, setReloading] = useState(false);
  const { t } = useI18n();

  const doReload = async () => {
    setReloading(true);
    setReloadError(null);
    setReload(null);
    try {
      const report = await reloadConfig();
      setReload(report);
    } catch (e) {
      setReloadError(
        e instanceof Error && e.message === "unauthorized" ? t("error.unauthorized") : String(e),
      );
    } finally {
      setReloading(false);
    }
  };

  return (
    <div className="flex flex-col gap-4">
      {role === "server" && canWrite ? <ManagementBindings session={isOidcSession} /> : null}
      {role === "server" && canWrite ? <ManagementTokens /> : null}
      {isOidcSession ? (
        <Button
          variant="outline"
          onClick={async () => {
            const response = await fetch("/auth/oidc/logout", {
              method: "POST",
              headers: authHeaders(),
            });
            if (response.ok) {
              localStorage.removeItem("intrax_token");
              window.location.assign("/");
            }
          }}
        >
          {t("auth.logout")}
        </Button>
      ) : null}
      <Card>
        <CardHeader>
          <CardTitle>{t("settings.versionTitle")}</CardTitle>
          <CardDescription>{t("settings.versionDesc")}</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-wrap items-center gap-2 text-sm">
          <Badge variant="outline" className="font-mono">
            v{meta?.version ?? t("common.unknown")}
          </Badge>
          <Badge variant="outline" className="font-mono">
            {t("systemPage.protoBadge", {
              version: meta?.protocol_version ?? t("common.unknown"),
            })}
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
            <a href="/system">{t("settings.systemDetails")}</a>
          </Button>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("settings.tokenTitle")}</CardTitle>
          <CardDescription>
            {t("settings.tokenDescPrefix")}
            <code>dashboard_token</code>
            {t("settings.tokenDescSuffix")}
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="dashboard-token">{t("settings.tokenLabel")}</Label>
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
              {t("common.save")}
            </Button>
            {saved ? (
              <Badge
                variant="outline"
                className="border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-500/30 dark:bg-emerald-500/15 dark:text-emerald-300"
              >
                {t("settings.saved")}
              </Badge>
            ) : null}
          </div>
        </CardContent>
      </Card>

      {role === "server" ? <RuntimeFeatures canWrite={canWrite} /> : null}

      {role === "server" ? (
        <Card>
          <CardHeader>
            <CardTitle>{t("settings.reloadTitle")}</CardTitle>
            <CardDescription>{t("settings.reloadDesc")}</CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex items-center gap-3">
              <Button variant="outline" onClick={doReload} disabled={reloading || !canWrite}>
                {reloading ? t("settings.reloading") : t("settings.reloadButton")}
              </Button>
              {!canWrite ? (
                <span className="text-xs text-muted-foreground">{t("common.viewerReadOnly")}</span>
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
                    {t("settings.hotApplied", { list: reload.changed.join(", ") })}
                  </div>
                ) : (
                  <div className="text-muted-foreground">{t("settings.noChanges")}</div>
                )}
                {reload.warnings.length > 0 ? (
                  <div className="mt-1 text-amber-600 dark:text-amber-400">
                    {t("settings.restartRequired", { list: reload.warnings.join(", ") })}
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
