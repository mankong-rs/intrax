export function QuotaBar({ quota, used }: { quota: number; used: number }) {
  if (quota <= 0) return <span className="text-[var(--muted)]">∞</span>;
  const pct = Math.min(100, Math.round((used / quota) * 100));
  return (
    <div className="flex items-center gap-2">
      <div className="h-1.5 w-24 overflow-hidden rounded-full bg-slate-100">
        <div
          className={pct >= 100 ? "h-full bg-[var(--danger)]" : "h-full bg-[var(--primary)]"}
          style={{ width: `${pct}%` }}
        />
      </div>
      <span className="text-xs text-[var(--muted)]">{pct}%</span>
    </div>
  );
}
