import { useState } from "react";
import { toast } from "sonner";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  AcmeCard,
  BuildInfoCard,
  CertificateCard,
  ConfigSummaryCard,
  FastpathCard,
  HostProcessCard,
  Http3Card,
  InspectorCard,
  MuxCard,
  OidcCard,
  PeerCard,
  ServersCard,
  StorageCard,
  TelemetryCard,
} from "@/components/system-panels";
import { Empty } from "@/components/Empty";
import { ErrorState } from "@/components/ErrorState";
import { fetchSystem, renewAcme } from "@/lib/api";
import { usePolling } from "@/lib/hooks";
import { useAppStore } from "@/store/app";

export function System() {
  const meta = useAppStore((s) => s.meta);
  const role = useAppStore((s) => s.role);
  const canWrite = useAppStore((s) => (s.principal?.role ?? "admin") === "admin");
  const [renewing, setRenewing] = useState(false);
  const { data, error, loading, updatedAt } = usePolling(fetchSystem, 5000, true);

  const requestAcmeRenew = async () => {
    if (renewing) return;
    setRenewing(true);
    try {
      await renewAcme();
      toast.success("已请求 ACME 检查/续期");
    } catch (e) {
      toast.error(`ACME 续期请求失败: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setRenewing(false);
    }
  };

  if (loading && !data) {
    return <Empty title="加载系统信息…" />;
  }
  if (error && !data) {
    const unsupported = error.includes("404") || error.includes("501");
    return unsupported ? (
      <Empty title="当前后端不支持系统信息" hint="请升级服务端/客户端到 v0.4.0+。" />
    ) : (
      <ErrorState message={error} />
    );
  }
  if (!data) {
    return <Empty title="暂无系统信息" />;
  }

  return (
    <div className="flex flex-col gap-4">
      {error ? (
        <Card className="border-amber-500/40 bg-amber-50/60 dark:bg-amber-950/20">
          <CardHeader className="flex flex-row items-center gap-2 space-y-0">
            <CardTitle className="text-sm">数据陈旧</CardTitle>
            <Badge variant="outline">stale</Badge>
            <span className="text-xs text-muted-foreground">{error}</span>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">
            最近成功更新：{updatedAt ? new Date(updatedAt).toLocaleTimeString() : "—"}
          </CardContent>
        </Card>
      ) : null}
      <div className="flex flex-wrap items-center gap-2 text-sm text-muted-foreground">
        <span>
          {role === "client" ? "Client" : "Server"} · v
          {meta?.version ?? data.build?.version ?? "unknown"}
        </span>
        {data.build ? (
          <>
            <Badge variant="outline" className="font-mono">
              proto {data.build.protocol_version}
            </Badge>
            <Button
              variant="outline"
              size="sm"
              onClick={() => void navigator.clipboard?.writeText(data.build?.version ?? "")}
              title="复制版本号"
            >
              复制 v{data.build.version}
            </Button>
          </>
        ) : null}
      </div>
      <BuildInfoCard build={data.build} />
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <HostProcessCard host={data.host} process={data.process} />
        <ConfigSummaryCard config={data.config} />
      </div>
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
      </div>
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <CertificateCard certificates={data.certificates} />
        <StorageCard storage={data.storage} />
      </div>
    </div>
  );
}
