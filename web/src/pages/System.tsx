import { useState } from "react";
import { toast } from "sonner";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  AcmeCard,
  BuildInfoCard,
  CapacityCard,
  CertificateCard,
  ConfigSummaryCard,
  EnrollmentCard,
  FastpathCard,
  HostProcessCard,
  Http3Card,
  InspectorCard,
  MuxCard,
  OidcCard,
  PeerCard,
  RotationCard,
  ServersCard,
  StorageCard,
  TelemetryCard,
} from "@/components/system-panels";
import { Empty } from "@/components/Empty";
import { ErrorState } from "@/components/ErrorState";
import { useI18n } from "@/i18n";
import { fetchSystem, renewAcme } from "@/lib/api";
import { usePolling } from "@/lib/hooks";
import { useAppStore } from "@/store/app";

export function System() {
  const meta = useAppStore((s) => s.meta);
  const role = useAppStore((s) => s.role);
  const canWrite = useAppStore((s) => (s.principal?.role ?? "admin") === "admin");
  const [renewing, setRenewing] = useState(false);
  const { data, error, loading, updatedAt } = usePolling(fetchSystem, 5000, true);
  const { t } = useI18n();

  const requestAcmeRenew = async () => {
    if (renewing) return;
    setRenewing(true);
    try {
      await renewAcme();
      toast.success(t("systemPage.renewRequested"));
    } catch (e) {
      toast.error(
        t("systemPage.renewFailed", {
          error: e instanceof Error ? e.message : String(e),
        }),
      );
    } finally {
      setRenewing(false);
    }
  };

  if (loading && !data) {
    return <Empty title={t("systemPage.loading")} />;
  }
  if (error && !data) {
    const unsupported = error.includes("404") || error.includes("501");
    return unsupported ? (
      <Empty title={t("systemPage.unsupportedTitle")} hint={t("systemPage.unsupportedHint")} />
    ) : (
      <ErrorState message={error} />
    );
  }
  if (!data) {
    return <Empty title={t("systemPage.empty")} />;
  }

  return (
    <div className="flex flex-col gap-4">
      {error ? (
        <Card className="border-amber-500/40 bg-amber-50/60 dark:bg-amber-950/20">
          <CardHeader className="flex flex-row items-center gap-2 space-y-0">
            <CardTitle className="text-sm">{t("systemPage.stale")}</CardTitle>
            <Badge variant="outline">{t("systemPage.staleBadge")}</Badge>
            <span className="text-xs text-muted-foreground">{error}</span>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">
            {t("systemPage.lastUpdated", {
              time: updatedAt ? new Date(updatedAt).toLocaleTimeString() : "—",
            })}
          </CardContent>
        </Card>
      ) : null}
      <div className="flex flex-wrap items-center gap-2 text-sm text-muted-foreground">
        <span>
          {role === "client" ? t("common.client") : t("common.server")} · v
          {meta?.version ?? data.build?.version ?? t("common.unknown")}
        </span>
        {data.build ? (
          <>
            <Badge variant="outline" className="font-mono">
              {t("systemPage.protoBadge", { version: data.build.protocol_version })}
            </Badge>
            <Button
              variant="outline"
              size="sm"
              onClick={() => void navigator.clipboard?.writeText(data.build?.version ?? "")}
              title={t("systemPage.copyVersionTitle")}
            >
              {t("systemPage.copyVersion", { version: data.build.version })}
            </Button>
          </>
        ) : null}
      </div>
      <BuildInfoCard build={data.build} />
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <HostProcessCard host={data.host} process={data.process} />
        <ConfigSummaryCard config={data.config} />
      </div>
      {role === "server" ? (
        <CapacityCard
          observedEgress={data.observed_egress_bps ?? 0}
          observedIngress={data.observed_ingress_bps ?? 0}
          publicEgress={data.public_egress_bps ?? 0}
          utilization={data.egress_utilization_percent ?? 0}
        />
      ) : null}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <FastpathCard
          probe={data.fastpath?.probe}
          flows={data.fastpath?.flows}
          fallbacks={data.fastpath?.fallbacks}
        />
        <PeerCard peers={data.peers} peer={data.peer} />
      </div>
      <ServersCard servers={data.servers} failover={data.failover} />
      <MuxCard
        config={{
          mode: data.config?.data_mux,
          connections: data.config?.data_mux_connections,
          streams: data.config?.data_mux_streams,
        }}
        status={
          role === "client"
            ? data.mux
              ? {
                  enabled: data.mux.enabled,
                  connections: data.mux.connections,
                  streams_opened: data.mux.streams_opened,
                  fallback_total: data.mux.fallback_total,
                  open_timeouts_total: data.mux.open_timeouts_total,
                  ping_timeouts_total: data.mux.ping_timeouts_total,
                  connections_evicted_total: data.mux.connections_evicted_total,
                  queued_frames: data.mux.queued_frames,
                  queued_bytes: data.mux.queued_bytes,
                  control_frames_total: data.mux.control_frames_total,
                  flow_control_stalls_total: data.mux.flow_control_stalls_total,
                }
              : null
            : {
                enabled:
                  (data.runtime?.mux_connections_active ?? 0) > 0 ||
                  (data.runtime?.mux_connections_total ?? 0) > 0,
                connections: data.runtime?.mux_connections_active ?? 0,
                total_connections: data.runtime?.mux_connections_total ?? 0,
                streams_opened: data.runtime?.mux_streams_total ?? 0,
                auth_failures: data.runtime?.mux_auth_failures_total ?? 0,
                queued_frames: data.mux_queue_frames,
                queued_bytes: data.mux_queue_bytes,
                control_frames_total: data.mux_control_frames_total,
                flow_control_stalls_total: data.mux_flow_control_stalls_total,
                ping_timeouts_total: data.mux_ping_timeout_total,
                connections_evicted_total: data.mux_connections_evicted_total,
              }
        }
      />
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Http3Card http3={data.http3} />
        <AcmeCard
          acme={data.acme}
          onRenew={role === "server" ? requestAcmeRenew : undefined}
          canRenew={canWrite}
          renewing={renewing}
        />
        <TelemetryCard telemetry={data.telemetry} />
        <InspectorCard inspector={data.inspector} />
        <OidcCard oidc={data.oidc} />
        {role === "server" ? <EnrollmentCard enrollment={data.enrollment} /> : null}
      </div>
      <RotationCard rotation={data.rotation} />
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <CertificateCard certificates={data.certificates} />
        <StorageCard storage={data.storage} />
      </div>
    </div>
  );
}
