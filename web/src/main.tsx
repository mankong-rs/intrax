import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { initI18n } from "./i18n";
import { bootstrapApp } from "./lib/bootstrap";
import { initTheme } from "./store/theme";
import "./styles/index.css";

initTheme();
initI18n();

void bootstrapApp();

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <ErrorBoundary>
      <App />
    </ErrorBoundary>
  </StrictMode>,
);
