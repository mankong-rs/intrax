import * as React from "react";
import { Area, AreaChart, CartesianGrid, XAxis } from "recharts";

import { useIsMobile } from "@/hooks/use-mobile";
import {
  Card,
  CardAction,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  ChartContainer,
  ChartTooltip,
  ChartTooltipContent,
  type ChartConfig,
} from "@/components/ui/chart";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { useI18n } from "@/i18n";
import { formatBps } from "@/lib/format";
import type { SeriesPoint } from "@/store/live";

export function ChartAreaInteractive({ data }: { data: SeriesPoint[] }) {
  const isMobile = useIsMobile();
  const { t } = useI18n();
  const [timeRange, setTimeRange] = React.useState("5m");

  const chartConfig = {
    egress: {
      label: t("chart.egress"),
      color: "var(--chart-1)",
    },
    ingress: {
      label: t("chart.ingress"),
      color: "var(--chart-2)",
    },
  } satisfies ChartConfig;

  React.useEffect(() => {
    if (isMobile) {
      setTimeRange("1m");
    }
  }, [isMobile]);

  const chartData = React.useMemo(() => {
    const rangeMs = timeRange === "30s" ? 30_000 : timeRange === "1m" ? 60_000 : 300_000;
    const latest = data[data.length - 1]?.ts ?? Date.now();
    return data
      .filter((item) => item.ts >= latest - rangeMs)
      .map((item) => ({
        time: item.ts,
        egress: item.egress_bps,
        ingress: item.ingress_bps,
      }));
  }, [data, timeRange]);

  return (
    <Card className="@container/card">
      <CardHeader>
        <CardTitle>{t("chart.title")}</CardTitle>
        <CardDescription>
          <span className="hidden @[540px]/card:block">{t("chart.description")}</span>
          <span className="@[540px]/card:hidden">{t("chart.descriptionShort")}</span>
        </CardDescription>
        <CardAction>
          <ToggleGroup
            type="single"
            value={timeRange}
            onValueChange={setTimeRange}
            variant="outline"
            className="hidden *:data-[slot=toggle-group-item]:px-4! @[767px]/card:flex"
          >
            <ToggleGroupItem value="5m">{t("chart.range5m")}</ToggleGroupItem>
            <ToggleGroupItem value="1m">{t("chart.range1m")}</ToggleGroupItem>
            <ToggleGroupItem value="30s">{t("chart.range30s")}</ToggleGroupItem>
          </ToggleGroup>
          <Select value={timeRange} onValueChange={setTimeRange}>
            <SelectTrigger
              className="flex w-40 **:data-[slot=select-value]:block **:data-[slot=select-value]:truncate @[767px]/card:hidden"
              size="sm"
              aria-label={t("chart.selectRange")}
            >
              <SelectValue placeholder={t("chart.range5m")} />
            </SelectTrigger>
            <SelectContent className="rounded-xl">
              <SelectItem value="5m" className="rounded-lg">
                {t("chart.range5m")}
              </SelectItem>
              <SelectItem value="1m" className="rounded-lg">
                {t("chart.range1m")}
              </SelectItem>
              <SelectItem value="30s" className="rounded-lg">
                {t("chart.range30s")}
              </SelectItem>
            </SelectContent>
          </Select>
        </CardAction>
      </CardHeader>
      <CardContent className="px-2 pt-4 sm:px-6 sm:pt-6">
        {chartData.length > 1 ? (
          <ChartContainer config={chartConfig} className="aspect-auto h-[250px] w-full">
            <AreaChart data={chartData}>
              <defs>
                <linearGradient id="fillEgress" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="var(--color-egress)" stopOpacity={1.0} />
                  <stop offset="95%" stopColor="var(--color-egress)" stopOpacity={0.1} />
                </linearGradient>
                <linearGradient id="fillIngress" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="var(--color-ingress)" stopOpacity={0.8} />
                  <stop offset="95%" stopColor="var(--color-ingress)" stopOpacity={0.1} />
                </linearGradient>
              </defs>
              <CartesianGrid vertical={false} />
              <XAxis
                dataKey="time"
                tickLine={false}
                axisLine={false}
                tickMargin={8}
                minTickGap={32}
                tickFormatter={(value) =>
                  new Date(Number(value)).toLocaleTimeString([], {
                    hour: "2-digit",
                    minute: "2-digit",
                    second: "2-digit",
                  })
                }
              />
              <ChartTooltip
                cursor={false}
                content={
                  <ChartTooltipContent
                    indicator="dot"
                    labelFormatter={(value) =>
                      new Date(Number(value)).toLocaleTimeString([], {
                        hour: "2-digit",
                        minute: "2-digit",
                        second: "2-digit",
                      })
                    }
                    formatter={(value) => formatBps(Number(value))}
                  />
                }
              />
              <Area
                dataKey="egress"
                type="natural"
                fill="url(#fillEgress)"
                stroke="var(--color-egress)"
                stackId="a"
              />
              <Area
                dataKey="ingress"
                type="natural"
                fill="url(#fillIngress)"
                stroke="var(--color-ingress)"
                stackId="a"
              />
            </AreaChart>
          </ChartContainer>
        ) : (
          <div className="flex h-[250px] items-center justify-center rounded-md border border-dashed text-sm text-muted-foreground">
            {t("chart.waiting")}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
