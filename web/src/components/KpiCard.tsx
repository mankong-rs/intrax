import { Card, CardContent, CardTitle, CardValue } from "@/components/ui/card";

export function KpiCard({ title, value, hint }: { title: string; value: string; hint?: string }) {
  return (
    <Card>
      <CardContent>
        <CardTitle>{title}</CardTitle>
        <CardValue>{value}</CardValue>
        {hint ? <div className="mt-1 text-xs text-[var(--muted)]">{hint}</div> : null}
      </CardContent>
    </Card>
  );
}
