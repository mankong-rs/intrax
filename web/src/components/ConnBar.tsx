import { Alert, AlertDescription } from "@/components/ui/alert";
import { useI18n } from "@/i18n";
import { useAppStore } from "@/store/app";
import { useConnectionStore } from "@/store/connection";

export function ConnBar() {
  const role = useAppStore((s) => s.role);
  const connected = useConnectionStore((s) => s.connected);
  const retryIn = useConnectionStore((s) => s.retryIn);
  const { t } = useI18n();
  // 仅服务端面板使用 /ws 实时连接；客户端面板走 REST 轮询，避免与客户端状态矛盾。
  if (role !== "server" || connected) return null;
  return (
    <Alert
      role="status"
      aria-live="polite"
      className="rounded-none border-x-0 border-t-0 border-amber-500/50 bg-amber-50 px-6 py-2 text-amber-900 dark:border-amber-500/30 dark:bg-amber-950/30 dark:text-amber-200"
    >
      <AlertDescription>
        {retryIn > 0
          ? t("conn.disconnectedRetry", { seconds: retryIn })
          : t("conn.disconnectedReconnecting")}
      </AlertDescription>
    </Alert>
  );
}
