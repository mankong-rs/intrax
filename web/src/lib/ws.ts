import type { LiveView } from "./api";
import { useConnectionStore } from "@/store/connection";
import { useLiveStore } from "@/store/live";

const MAX_BACKOFF_MS = 15_000;

export function connectLive(): () => void {
  let closed = false;
  let backoff = 1_000;
  let timer: number | undefined;
  let socket: WebSocket | undefined;

  const open = () => {
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    const token = localStorage.getItem("intrax_token");
    const qs = token ? `?token=${encodeURIComponent(token)}` : "";
    socket = new WebSocket(`${proto}//${location.host}/ws${qs}`);
    socket.onopen = () => {
      backoff = 1_000;
      useConnectionStore.getState().setConnected(true);
      useConnectionStore.getState().setError(null);
      useConnectionStore.getState().setRetryIn(0);
    };
    socket.onmessage = (ev) => {
      try {
        const view = JSON.parse(ev.data as string) as LiveView;
        useLiveStore.getState().apply(view, Date.now());
      } catch {
        /* ignore malformed frame */
      }
    };
    socket.onclose = () => {
      useConnectionStore.getState().setConnected(false);
      if (closed) return;
      useConnectionStore.getState().setRetryIn(Math.round(backoff / 1000));
      timer = window.setTimeout(open, backoff);
      backoff = Math.min(backoff * 2, MAX_BACKOFF_MS);
    };
    socket.onerror = () => useConnectionStore.getState().setError("websocket error");
  };

  open();
  return () => {
    closed = true;
    if (timer) window.clearTimeout(timer);
    socket?.close();
  };
}
