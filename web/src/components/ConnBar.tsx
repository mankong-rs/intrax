import { useConnectionStore } from "@/store/connection";

export function ConnBar() {
  const connected = useConnectionStore((s) => s.connected);
  const retryIn = useConnectionStore((s) => s.retryIn);
  if (connected) return null;
  return (
    <div
      role="status"
      aria-live="polite"
      className="border-b border-amber-200 bg-amber-50 px-6 py-1.5 text-sm text-amber-800"
    >
      已断开，{retryIn > 0 ? `${retryIn}s 后重连…` : "重连中…"}
    </div>
  );
}
