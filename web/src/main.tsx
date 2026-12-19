import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { initI18n } from "./i18n";
import { fetchAuth, fetchMeta } from "./lib/api";
import { connectLive } from "./lib/ws";
import { useAppStore } from "./store/app";
import { initTheme } from "./store/theme";
import "./styles/index.css";

initTheme();
initI18n();

fetchMeta()
  .then((m) => {
    useAppStore.getState().setMeta(m);
    fetchAuth()
      .then((principal) => useAppStore.getState().setPrincipal(principal))
      .catch(() => useAppStore.getState().setPrincipal(null));
    // 实时 WS 只服务服务端角色；客户端页面走 REST 轮询。
    if (m.role === "server") connectLive();
  })
  .catch(() => {
    // 无法确定角色：明确提示，不误判为 server。
    useAppStore.getState().setRole("unknown");
  });

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <ErrorBoundary>
      <App />
    </ErrorBoundary>
  </StrictMode>,
);
