import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { fetchMeta } from "./lib/api";
import { connectLive } from "./lib/ws";
import { useAppStore } from "./store/app";
import "./styles/index.css";

fetchMeta()
  .then((m) => {
    useAppStore.getState().setRole(m.role);
    // 实时 WS 只服务服务端角色；客户端页面走 REST 轮询。
    if (m.role === "server") connectLive();
  })
  .catch(() => {
    useAppStore.getState().setRole("server");
    connectLive();
  });

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
