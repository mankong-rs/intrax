export function QuotaBar({ quota, used }: { quota: number; used: number }) {
  if (quota <= 0) return <span className="text-muted-foreground">∞</span>;
  const pct = Math.min(100, Math.round((used / quota) * 100));
  return (
    <div className="flex items-center gap-2">
      <div className="h-1.5 w-24 overflow-hidden rounded-full bg-muted">
        <div
          className={pct >= 100 ? "h-full bg-destructive" : "h-full bg-primary"}
          style={{ width: `${pct}%` }}
        />
      </div>
      <span className="text-xs text-muted-foreground">{pct}%</span>
    </div>
  );
}
