import { useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardTitle } from "@/components/ui/card";
import { fetchLimitsConfig, saveLimitsConfig, type LimitSpec, type LimitsConfig } from "@/lib/api";

const FIELDS: (keyof LimitSpec)[] = ["daily_egress_bytes", "egress_bps", "burst_bytes"];

const LABELS: Record<keyof LimitSpec, string> = {
  daily_egress_bytes: "daily egress bytes",
  egress_bps: "egress bps",
  burst_bytes: "burst bytes",
};

function LimitRow({
  title,
  spec,
  onChange,
}: {
  title: string;
  spec: LimitSpec;
  onChange: (patch: Partial<LimitSpec>) => void;
}) {
  return (
    <div className="flex flex-wrap items-center gap-3">
      <span className="w-56 truncate font-medium">{title}</span>
      {FIELDS.map((f) => (
        <label key={f} className="flex items-center gap-1 text-xs text-[var(--muted)]">
          {LABELS[f]}
          <input
            type="number"
            min={0}
            className="w-32 rounded-lg border border-[var(--border)] bg-white px-2 py-1 text-sm text-[var(--foreground)]"
            value={spec[f]}
            onChange={(e) => onChange({ [f]: Math.max(0, Number(e.target.value) || 0) })}
          />
        </label>
      ))}
    </div>
  );
}

export function Limits() {
  const [cfg, setCfg] = useState<LimitsConfig | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    fetchLimitsConfig()
      .then(setCfg)
      .catch((e: unknown) => setError(String(e)));
  }, []);

  if (error) return <div className="text-sm text-red-700">{error}</div>;
  if (!cfg) return <div className="text-[var(--muted)]">加载中…</div>;

  const save = async () => {
    setError(null);
    setSaved(false);
    try {
      const next = await saveLimitsConfig(cfg);
      setCfg(next);
      setSaved(true);
    } catch (e) {
      setError(
        e instanceof Error && e.message === "unauthorized" ? "未授权：请设置 token" : String(e),
      );
    }
  };

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardContent className="flex flex-col gap-3">
          <CardTitle>Default limits</CardTitle>
          <LimitRow
            title="[limits.default]"
            spec={cfg.default}
            onChange={(patch) => setCfg({ ...cfg, default: { ...cfg.default, ...patch } })}
          />
        </CardContent>
      </Card>

      <Card>
        <CardContent className="flex flex-col gap-3">
          <CardTitle>Per-tunnel overrides</CardTitle>
          {Object.entries(cfg.tunnels).length === 0 ? (
            <div className="text-sm text-[var(--muted)]">
              暂无覆盖项。在 <code>server.toml</code> 的 <code>[limits.tunnels]</code>{" "}
              中新增后在此编辑。
            </div>
          ) : (
            Object.entries(cfg.tunnels).map(([id, spec]) => (
              <LimitRow
                key={id}
                title={id}
                spec={spec}
                onChange={(patch) =>
                  setCfg({
                    ...cfg,
                    tunnels: { ...cfg.tunnels, [id]: { ...spec, ...patch } },
                  })
                }
              />
            ))
          )}
        </CardContent>
      </Card>

      <div className="flex items-center gap-3">
        <Button onClick={save}>保存</Button>
        {saved ? <span className="text-sm text-green-700">已保存并热应用</span> : null}
      </div>
    </div>
  );
}
