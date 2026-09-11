export function TopBar({ title }: { title: string }) {
  return (
    <header className="flex h-14 items-center justify-between border-b border-[var(--border)] bg-[var(--surface)] px-6">
      <h1 className="text-base font-semibold">{title}</h1>
      <a className="text-sm text-[var(--muted)] hover:text-[var(--foreground)]" href="/metrics">
        /metrics
      </a>
    </header>
  );
}
