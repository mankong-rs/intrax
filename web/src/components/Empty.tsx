export function Empty({ title, hint }: { title: string; hint?: string }) {
  return (
    <div className="flex flex-col items-center justify-center gap-1 rounded-xl border border-dashed border-[var(--border)] p-10 text-center">
      <div className="text-sm font-medium">{title}</div>
      {hint ? <div className="text-xs text-[var(--muted)]">{hint}</div> : null}
    </div>
  );
}
