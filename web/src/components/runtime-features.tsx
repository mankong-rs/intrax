import { useEffect, useState } from "react";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { useI18n } from "@/i18n";
import {
  fetchRuntimeFeatures,
  saveRuntimeFeatures,
  type RuntimeFeatures,
  type RuntimeInspectorFeatures,
  type RuntimeShareFeatures,
} from "@/lib/api";

function loadErrorMessage(error: unknown, t: ReturnType<typeof useI18n>["t"]): string {
  const message = error instanceof Error ? error.message : "";
  if (message.includes("404") || message.includes("501")) {
    return t("runtimeFeatures.unsupported");
  }
  return t("runtimeFeatures.loadFailed");
}

export function RuntimeFeatures({ canWrite }: { canWrite: boolean }) {
  const { t } = useI18n();
  const [features, setFeatures] = useState<RuntimeFeatures | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState<string | null>(null);
  const [warnings, setWarnings] = useState<string[]>([]);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    let alive = true;
    fetchRuntimeFeatures()
      .then((value) => {
        if (!alive) return;
        if (!value?.share || !value?.inspector) {
          setLoadError(t("runtimeFeatures.unsupported"));
          return;
        }
        setFeatures(value);
      })
      .catch((reason) => {
        if (alive) setLoadError(loadErrorMessage(reason, t));
      });
    return () => {
      alive = false;
    };
  }, [t]);

  if (!features && !loadError) return null;
  if (!features) {
    return (
      <Card>
        <CardHeader>
          <CardTitle>{t("runtimeFeatures.title")}</CardTitle>
          <CardDescription>{t("runtimeFeatures.description")}</CardDescription>
        </CardHeader>
        <CardContent>
          <Alert>
            <AlertDescription>{loadError}</AlertDescription>
          </Alert>
        </CardContent>
      </Card>
    );
  }

  const updateShare = (patch: Partial<RuntimeShareFeatures>) => {
    setFeatures({ ...features, share: { ...features.share, ...patch } });
    setSaved(null);
    setWarnings([]);
    setError(null);
  };

  const updateInspector = (patch: Partial<RuntimeInspectorFeatures>) => {
    setFeatures({ ...features, inspector: { ...features.inspector, ...patch } });
    setSaved(null);
    setWarnings([]);
    setError(null);
  };

  const save = async () => {
    setSaving(true);
    setError(null);
    setSaved(null);
    setWarnings([]);
    try {
      const result = await saveRuntimeFeatures(features);
      setFeatures({ share: result.share, inspector: result.inspector });
      setWarnings(result.warnings ?? []);
      setSaved(
        result.changed.length > 0
          ? t("runtimeFeatures.saved", { list: result.changed.join(", ") })
          : t("runtimeFeatures.noChanges"),
      );
    } catch (reason) {
      const message = reason instanceof Error ? reason.message : "";
      if (message === "conflict") {
        setError(t("runtimeFeatures.conflict"));
      } else if (message === "unauthorized") {
        setError(t("error.unauthorized"));
      } else {
        setError(t("runtimeFeatures.saveFailed"));
      }
    } finally {
      setSaving(false);
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("runtimeFeatures.title")}</CardTitle>
        <CardDescription>{t("runtimeFeatures.description")}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-5">
        <div className="grid gap-4 lg:grid-cols-2">
          <section className="flex min-w-0 flex-col gap-3 rounded-lg border p-4">
            <h3 className="text-sm font-medium">{t("runtimeFeatures.shareTitle")}</h3>
            <div className="flex items-center gap-2">
              <Checkbox
                id="runtime-share-enabled"
                checked={features.share.enabled}
                disabled={!canWrite || saving}
                onCheckedChange={(checked) => updateShare({ enabled: checked === true })}
              />
              <Label htmlFor="runtime-share-enabled">{t("runtimeFeatures.shareEnabled")}</Label>
            </div>
            <div className="grid gap-3 sm:grid-cols-3">
              <div className="flex min-w-0 flex-col gap-2">
                <Label htmlFor="runtime-share-max-ttl">{t("runtimeFeatures.shareMaxTtl")}</Label>
                <Input
                  id="runtime-share-max-ttl"
                  type="number"
                  min={1}
                  max={2592000}
                  disabled={!canWrite || saving}
                  value={features.share.max_ttl_secs}
                  onChange={(event) => updateShare({ max_ttl_secs: Number(event.target.value) })}
                />
              </div>
              <div className="flex min-w-0 flex-col gap-2">
                <Label htmlFor="runtime-share-session-ttl">
                  {t("runtimeFeatures.shareSessionTtl")}
                </Label>
                <Input
                  id="runtime-share-session-ttl"
                  type="number"
                  min={60}
                  max={604800}
                  disabled={!canWrite || saving}
                  value={features.share.session_ttl_secs}
                  onChange={(event) =>
                    updateShare({ session_ttl_secs: Number(event.target.value) })
                  }
                />
              </div>
              <div className="flex min-w-0 flex-col gap-2">
                <Label htmlFor="runtime-share-max-sessions">
                  {t("runtimeFeatures.shareMaxSessions")}
                </Label>
                <Input
                  id="runtime-share-max-sessions"
                  type="number"
                  min={100}
                  max={100000}
                  disabled={!canWrite || saving}
                  value={features.share.max_sessions}
                  onChange={(event) => updateShare({ max_sessions: Number(event.target.value) })}
                />
              </div>
            </div>
          </section>

          <section className="flex min-w-0 flex-col gap-3 rounded-lg border p-4">
            <h3 className="text-sm font-medium">{t("runtimeFeatures.inspectorTitle")}</h3>
            <div className="flex items-center gap-2">
              <Checkbox
                id="runtime-inspector-enabled"
                checked={features.inspector.enabled}
                disabled={!canWrite || saving}
                onCheckedChange={(checked) => updateInspector({ enabled: checked === true })}
              />
              <Label htmlFor="runtime-inspector-enabled">
                {t("runtimeFeatures.inspectorEnabled")}
              </Label>
            </div>
            <div className="flex flex-col gap-2 sm:max-w-xs">
              <Label htmlFor="runtime-inspector-max-events">
                {t("runtimeFeatures.inspectorMaxEvents")}
              </Label>
              <Input
                id="runtime-inspector-max-events"
                type="number"
                min={10}
                max={5000}
                disabled={!canWrite || saving}
                value={features.inspector.max_events}
                onChange={(event) => updateInspector({ max_events: Number(event.target.value) })}
              />
            </div>
            <div className="flex items-center gap-2">
              <Checkbox
                id="runtime-inspector-capture-headers"
                checked={features.inspector.capture_headers}
                disabled={!canWrite || saving}
                onCheckedChange={(checked) =>
                  updateInspector({ capture_headers: checked === true })
                }
              />
              <Label htmlFor="runtime-inspector-capture-headers">
                {t("runtimeFeatures.inspectorCaptureHeaders")}
              </Label>
            </div>
            <div className="flex items-center gap-2">
              <Checkbox
                id="runtime-inspector-strip-query"
                checked={features.inspector.strip_query}
                disabled={!canWrite || saving}
                onCheckedChange={(checked) => updateInspector({ strip_query: checked === true })}
              />
              <Label htmlFor="runtime-inspector-strip-query">
                {t("runtimeFeatures.inspectorStripQuery")}
              </Label>
            </div>
            <p className="text-xs text-muted-foreground">
              {t("runtimeFeatures.inspectorDisableHint")}
            </p>
          </section>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <Button onClick={() => void save()} disabled={!canWrite || saving}>
            {saving ? t("runtimeFeatures.saving") : t("runtimeFeatures.save")}
          </Button>
          {!canWrite ? (
            <span className="text-xs text-muted-foreground">{t("common.viewerReadOnly")}</span>
          ) : null}
        </div>
        {error ? (
          <Alert variant="destructive">
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        ) : null}
        {saved ? (
          <div className="text-sm text-emerald-600 dark:text-emerald-400">{saved}</div>
        ) : null}
        {warnings.length > 0 ? (
          <div className="text-sm text-amber-600 dark:text-amber-400">
            {t("settings.restartRequired", { list: warnings.join(", ") })}
          </div>
        ) : null}
      </CardContent>
    </Card>
  );
}
