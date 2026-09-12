import {
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { SeriesPoint } from "@/store/live";

export function ThroughputChart({ data }: { data: SeriesPoint[] }) {
  return (
    <div role="img" aria-label="吞吐（egress/ingress）">
      <ResponsiveContainer width="100%" height={220}>
        <LineChart data={data} margin={{ top: 8, right: 8, bottom: 0, left: 0 }}>
          <CartesianGrid stroke="#eef1f5" vertical={false} />
          <XAxis dataKey="ts" hide />
          <YAxis width={40} tickFormatter={(v) => `${Math.round(Number(v) / 1024)}K`} />
          <Tooltip labelFormatter={() => ""} />
          <Line
            type="monotone"
            dataKey="egress_bps"
            name="egress"
            stroke="#6366f1"
            dot={false}
            isAnimationActive={false}
          />
          <Line
            type="monotone"
            dataKey="ingress_bps"
            name="ingress"
            stroke="#22c55e"
            dot={false}
            isAnimationActive={false}
          />
        </LineChart>
      </ResponsiveContainer>
    </div>
  );
}
