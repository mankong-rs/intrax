# Dashboard 前端重设计 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 用 React 19 + Vite+ + Zustand + React Router + Tailwind v4/shadcn + Recharts 重做 intrax dashboard 前端，并由 `rust-embed` 嵌入 `intrax-dashboard` 二进制、axum 提供 SPA。

**Architecture:** `web/` 独立 SPA（pnpm + `vp`）；数据经 REST（报表）+ WebSocket（实时）进入 Zustand；生产用 `rust-embed` 把 `web/dist` 打进二进制并做 SPA fallback；`build.rs` 在需要时自动构建前端。

**Tech Stack:** React 19, TypeScript, Vite+ (`vp`/`vite-plus`), pnpm, Zustand 5, React Router 7, Tailwind CSS v4, shadcn 风格 UI, Recharts, Vitest + Testing Library, rust-embed + mime_guess。

**Spec:** `docs/superpowers/specs/2026-09-11-dashboard-frontend-redesign-design.md`

---

## 前置说明（执行者必读）

- 全部前端命令在 `web/` 下执行；`vp` 为 Vite+ 全局 CLI（Task 1 安装）。
- 后端字段名以现有 JSON 为准：`bytes_egress`/`bytes_ingress`/`total_bytes_egress`/`total_bytes_ingress`/`egress_bps`/`ingress_bps`/`daily_quota`/`used_today`/`remaining`/`limited`。
- 组件采用 shadcn 风格（复制式、cva + cn），不使用 shadcn CLI。
- 若 `vp` 安装失败：停止并询问，不要改用其他工具链（这是用户明确选择）。

## File Structure

```
web/
  index.html  vite.config.ts  package.json  tsconfig.json  tsconfig.node.json
  components.json  .gitignore
  src/
    main.tsx  App.tsx  styles/index.css  lib/utils.ts
    lib/format.ts  lib/api.ts  lib/ws.ts
    store/live.ts  store/connection.ts
    components/ui/{card,button,badge,table}.tsx
    components/{KpiCard,ThroughputChart,DataTable,QuotaBar,Empty,ErrorState,ConnBar}.tsx
    app/{Layout,Sidebar,TopBar}.tsx
    pages/{Overview,Tunnels,Clients,Traffic}.tsx
    test/setup.ts
crates/intrax-dashboard/
  Cargo.toml  build.rs  src/lib.rs  src/assets.rs
```
**删除**：`crates/intrax-dashboard/src/page.rs`。

---

### Task 1: 安装 vp 并初始化 web 工程

**Files:**
- Create: `web/package.json`, `web/vite.config.ts`, `web/tsconfig.json`, `web/tsconfig.node.json`, `web/index.html`, `web/.gitignore`, `web/src/main.tsx`, `web/src/App.tsx`, `web/src/styles/index.css`, `web/src/lib/utils.ts`

- [ ] **Step 1: 安装 Vite+ CLI**

Run:
```bash
curl -fsSL https://vite.plus | bash
export PATH="$HOME/.vite-plus/bin:$PATH"
vp --version
```
Expected: 打印版本号。若失败，停止并询问（不要改用其他工具链）。

- [ ] **Step 2: 写 `web/package.json`**

```json
{
  "name": "intrax-dashboard-web",
  "private": true,
  "type": "module",
  "scripts": {
    "dev": "vp dev",
    "build": "vp build",
    "check": "vp check",
    "test": "vp test run"
  },
  "dependencies": {
    "class-variance-authority": "^0.7.1",
    "clsx": "^2.1.1",
    "lucide-react": "^0.460.0",
    "react": "^19.0.0",
    "react-dom": "^19.0.0",
    "react-router-dom": "^7.1.0",
    "recharts": "^2.15.0",
    "tailwind-merge": "^2.6.0",
    "zustand": "^5.0.0"
  },
  "devDependencies": {
    "@tailwindcss/vite": "^4.0.0",
    "@testing-library/jest-dom": "^6.6.0",
    "@testing-library/react": "^16.1.0",
    "@types/react": "^19.0.0",
    "@types/react-dom": "^19.0.0",
    "@vitejs/plugin-react": "^4.3.0",
    "jsdom": "^25.0.0",
    "tailwindcss": "^4.0.0",
    "typescript": "^5.7.0",
    "vite-plus": "latest"
  },
  "overrides": {
    "vite": "npm:@voidzero-dev/vite-plus-core@latest",
    "vitest": "4.1.11"
  }
}
```

> `overrides` 让 `@vitejs/plugin-react`、`@tailwindcss/vite`、`vitest` 共用 Vite+ 的 `vite` 内核（见 Vite+ 官方迁移指引）。`vitest` 版本在 `vp toolchain vitest` 输出后按需对齐。

- [ ] **Step 3: 写 Vite / TS / 入口配置**

`web/vite.config.ts`：
```ts
/// <reference types="vitest/config" />
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  test: {
    environment: "jsdom",
    globals: true,
    setupFiles: ["./src/test/setup.ts"],
  },
  server: {
    proxy: {
      "/api": "http://localhost:7500",
      "/ws": { target: "ws://localhost:7500", ws: true },
      "/metrics": "http://localhost:7500",
    },
  },
});
```

`web/tsconfig.json`：
```json
{
  "compilerOptions": {
    "target": "ES2022",
    "lib": ["ES2022", "DOM", "DOM.Iterable"],
    "module": "ESNext",
    "moduleResolution": "bundler",
    "jsx": "react-jsx",
    "strict": true,
    "noUnusedLocals": true,
    "noUnusedParameters": true,
    "noEmit": true,
    "skipLibCheck": true,
    "types": ["vitest/globals", "@testing-library/jest-dom"],
    "baseUrl": ".",
    "paths": { "@/*": ["src/*"] }
  },
  "include": ["src"]
}
```

`web/tsconfig.node.json`：
```json
{
  "compilerOptions": {
    "target": "ES2022",
    "module": "ESNext",
    "moduleResolution": "bundler",
    "strict": true,
    "skipLibCheck": true,
    "types": ["node"]
  },
  "include": ["vite.config.ts"]
}
```

`web/index.html`：
```html
<!doctype html>
<html lang="zh-CN">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>intrax dashboard</title>
  </head>
  <body>
    <div id="root"></div>
    <script type="module" src="/src/main.tsx"></script>
  </body>
</html>
```

`web/.gitignore`：
```
node_modules/
dist/
*.local
```

- [ ] **Step 4: 写样式与工具**

`web/src/styles/index.css`：
```css
@import "tailwindcss";

:root {
  --background: #f6f7f9;
  --surface: #ffffff;
  --border: #e5e7eb;
  --foreground: #0f172a;
  --muted: #64748b;
  --primary: #4f46e5;
  --egress: #6366f1;
  --ingress: #22c55e;
  --ok: #16a34a;
  --warn: #d97706;
  --danger: #dc2626;
}

html,
body,
#root {
  height: 100%;
}
body {
  margin: 0;
  background: var(--background);
  color: var(--foreground);
  font-family: Inter, system-ui, -apple-system, sans-serif;
  font-variant-numeric: tabular-nums;
}
```

`web/src/lib/utils.ts`：
```ts
import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}
```

`web/src/test/setup.ts`：
```ts
import "@testing-library/jest-dom";
```

`web/src/main.tsx`：
```tsx
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import "./styles/index.css";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
```

`web/src/App.tsx`（Task 1 占位，Task 3 替换为路由）：
```tsx
export function App() {
  return <div style={{ padding: 24 }}>intrax dashboard</div>;
}
```

- [ ] **Step 5: 安装依赖并验证构建**

Run:
```bash
cd web && vp install && vp build && ls dist/index.html
```
Expected: 生成 `web/dist/index.html`。

- [ ] **Step 6: Commit**

```bash
git add web
git commit -m "feat(web): 初始化 Vite+ React 工程"
```

---

### Task 2: Tailwind 设计令牌 + 基础 UI 组件

**Files:**
- Create: `web/src/components/ui/card.tsx`, `button.tsx`, `badge.tsx`, `table.tsx`
- Create: `web/components.json`

- [ ] **Step 1: 写 shadcn 风格基础组件**

`web/src/components/ui/card.tsx`：
```tsx
import * as React from "react";
import { cn } from "@/lib/utils";

export function Card({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return (
    <div
      className={cn("rounded-xl border border-[var(--border)] bg-[var(--surface)] shadow-sm", className)}
      {...props}
    />
  );
}
export function CardHeader({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return <div className={cn("px-4 pt-4", className)} {...props} />;
}
export function CardTitle({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return <div className={cn("text-sm font-medium text-[var(--muted)]", className)} {...props} />;
}
export function CardValue({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return <div className={cn("text-2xl font-semibold tracking-tight", className)} {...props} />;
}
export function CardContent({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return <div className={cn("p-4", className)} {...props} />;
}
```

`web/src/components/ui/badge.tsx`：
```tsx
import { cva, type VariantProps } from "class-variance-authority";
import * as React from "react";
import { cn } from "@/lib/utils";

const badge = cva(
  "inline-flex items-center rounded-full px-2 py-0.5 text-xs font-medium",
  {
    variants: {
      variant: {
        neutral: "bg-slate-100 text-slate-600",
        ok: "bg-green-100 text-green-700",
        warn: "bg-amber-100 text-amber-700",
        danger: "bg-red-100 text-red-700",
      },
    },
    defaultVariants: { variant: "neutral" },
  },
);

export interface BadgeProps
  extends React.HTMLAttributes<HTMLSpanElement>,
    VariantProps<typeof badge> {}

export function Badge({ className, variant, ...props }: BadgeProps) {
  return <span className={cn(badge({ variant }), className)} {...props} />;
}
```

`web/src/components/ui/button.tsx`：
```tsx
import * as React from "react";
import { cn } from "@/lib/utils";

export function Button({ className, ...props }: React.ButtonHTMLAttributes<HTMLButtonElement>) {
  return (
    <button
      className={cn(
        "inline-flex items-center gap-1 rounded-lg border border-[var(--border)] bg-white px-3 py-1.5 text-sm",
        "hover:bg-slate-50 disabled:opacity-50",
        className,
      )}
      {...props}
    />
  );
}
```

`web/src/components/ui/table.tsx`：
```tsx
import * as React from "react";
import { cn } from "@/lib/utils";

export function Table({ className, ...props }: React.TableHTMLAttributes<HTMLTableElement>) {
  return <table className={cn("w-full border-collapse text-sm", className)} {...props} />;
}
export function THead({ className, ...props }: React.HTMLAttributes<HTMLTableSectionElement>) {
  return <thead className={cn("text-left text-xs uppercase text-[var(--muted)]", className)} {...props} />;
}
export function TR({ className, ...props }: React.HTMLAttributes<HTMLTableRowElement>) {
  return <tr className={cn("border-b border-[var(--border)]", className)} {...props} />;
}
export function TH({ className, ...props }: React.ThHTMLAttributes<HTMLTableCellElement>) {
  return <th className={cn("px-3 py-2 font-medium", className)} {...props} />;
}
export function TD({ className, ...props }: React.TdHTMLAttributes<HTMLTableCellElement>) {
  return <td className={cn("px-3 py-2", className)} {...props} />;
}
```

`web/components.json`：
```json
{
  "$schema": "https://ui.shadcn.com/schema.json",
  "style": "new-york",
  "rsc": false,
  "tsx": true,
  "tailwind": { "css": "src/styles/index.css", "baseColor": "slate", "cssVariables": true },
  "aliases": { "components": "@/components", "utils": "@/lib/utils" }
}
```

- [ ] **Step 2: 类型检查通过**

Run: `cd web && vp check`
Expected: 无类型/lint 错误。

- [ ] **Step 3: Commit**

```bash
git add web
git commit -m "feat(web): 基础 UI 组件与设计令牌"
```

---

### Task 3: App Shell 与路由

**Files:**
- Create: `web/src/app/Layout.tsx`, `Sidebar.tsx`, `TopBar.tsx`
- Create: `web/src/components/ConnBar.tsx`
- Create: `web/src/pages/{Overview,Tunnels,Clients,Traffic}.tsx`
- Modify: `web/src/App.tsx`

- [ ] **Step 1: 写 ConnBar（先静态，Task 6 接 store）**

`web/src/components/ConnBar.tsx`：
```tsx
export function ConnBar() {
  return null;
}
```

- [ ] **Step 2: 写 Shell 与占位页**

`web/src/app/Sidebar.tsx`：
```tsx
import { Activity, Boxes, Network, Server } from "lucide-react";
import { NavLink } from "react-router-dom";
import { cn } from "@/lib/utils";

const items = [
  { to: "/", label: "Overview", icon: Activity, end: true },
  { to: "/tunnels", label: "Tunnels", icon: Boxes, end: false },
  { to: "/clients", label: "Clients", icon: Server, end: false },
  { to: "/traffic", label: "Traffic", icon: Network, end: false },
];

export function Sidebar() {
  return (
    <aside className="w-56 shrink-0 border-r border-[var(--border)] bg-[var(--surface)] px-3 py-4">
      <div className="px-2 pb-4 text-lg font-bold tracking-tight">intrax</div>
      <nav className="flex flex-col gap-1">
        {items.map(({ to, label, icon: Icon, end }) => (
          <NavLink
            key={to}
            to={to}
            end={end}
            className={({ isActive }) =>
              cn(
                "flex items-center gap-2 rounded-lg px-3 py-2 text-sm",
                isActive
                  ? "bg-indigo-50 font-medium text-[var(--primary)]"
                  : "text-[var(--muted)] hover:bg-slate-50",
              )
            }
          >
            <Icon size={16} />
            {label}
          </NavLink>
        ))}
      </nav>
    </aside>
  );
}
```

`web/src/app/TopBar.tsx`：
```tsx
export function TopBar({ title }: { title: string }) {
  return (
    <header className="flex h-14 items-center justify-between border-b border-[var(--border)] bg-[var(--surface)] px-6">
      <h1 className="text-base font-semibold">{title}</h1>
      <a className="text-sm text-[var(--muted)] hover:text-[var(--foreground)]" href="/metrics">
        /metrics
      </a>
    </header>
  );
}
```

`web/src/app/Layout.tsx`：
```tsx
import { Outlet, useLocation } from "react-router-dom";
import { ConnBar } from "@/components/ConnBar";
import { Sidebar } from "./Sidebar";
import { TopBar } from "./TopBar";

const titles: Record<string, string> = {
  "/": "Overview",
  "/tunnels": "Tunnels",
  "/clients": "Clients",
  "/traffic": "Traffic",
};

export function Layout() {
  const { pathname } = useLocation();
  return (
    <div className="flex h-full">
      <Sidebar />
      <div className="flex min-w-0 flex-1 flex-col">
        <TopBar title={titles[pathname] ?? "intrax"} />
        <ConnBar />
        <main className="min-h-0 flex-1 overflow-auto p-6">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
```

`web/src/pages/Overview.tsx`（占位，Task 7 实现）：
```tsx
export function Overview() {
  return <div className="text-[var(--muted)]">Overview</div>;
}
```

`web/src/pages/Tunnels.tsx`（占位，Task 8 实现）：
```tsx
export function Tunnels() {
  return <div className="text-[var(--muted)]">Tunnels</div>;
}
```

`web/src/pages/Clients.tsx`（占位，Task 9 实现）：
```tsx
export function Clients() {
  return <div className="text-[var(--muted)]">Clients</div>;
}
```

`web/src/pages/Traffic.tsx`（占位，Task 10 实现）：
```tsx
export function Traffic() {
  return <div className="text-[var(--muted)]">Traffic</div>;
}
```

`web/src/App.tsx`：
```tsx
import { BrowserRouter, Route, Routes } from "react-router-dom";
import { Layout } from "@/app/Layout";
import { Clients } from "@/pages/Clients";
import { Overview } from "@/pages/Overview";
import { Traffic } from "@/pages/Traffic";
import { Tunnels } from "@/pages/Tunnels";

export function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route element={<Layout />}>
          <Route index element={<Overview />} />
          <Route path="tunnels" element={<Tunnels />} />
          <Route path="clients" element={<Clients />} />
          <Route path="traffic" element={<Traffic />} />
        </Route>
      </Routes>
    </BrowserRouter>
  );
}
```

- [ ] **Step 3: 验证**

Run: `cd web && vp check && vp build`
Expected: 通过；`dist/index.html` 更新。

- [ ] **Step 4: Commit**

```bash
git add web
git commit -m "feat(web): app shell 与路由"
```

---

### Task 4: 格式化工具（TDD）

**Files:**
- Create: `web/src/lib/format.ts`, `web/src/lib/format.test.ts`

- [ ] **Step 1: 写失败测试**

`web/src/lib/format.test.ts`：
```ts
import { describe, expect, it } from "vitest";
import { formatBps, formatBytes, formatDuration } from "./format";

describe("formatBytes", () => {
  it("scales to units", () => {
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(1536)).toBe("1.5 KB");
    expect(formatBytes(1073741824)).toBe("1.0 GB");
  });
});

describe("formatBps", () => {
  it("appends /s", () => {
    expect(formatBps(0)).toBe("0 B/s");
    expect(formatBps(2048)).toBe("2.0 KB/s");
  });
});

describe("formatDuration", () => {
  it("renders d/h/m/s", () => {
    expect(formatDuration(45)).toBe("45s");
    expect(formatDuration(3725)).toBe("1h 2m");
    expect(formatDuration(90000)).toBe("1d 1h");
  });
});
```

- [ ] **Step 2: 运行确认失败**

Run: `cd web && vp test run src/lib/format.test.ts`
Expected: FAIL（模块不存在）。

- [ ] **Step 3: 实现**

`web/src/lib/format.ts`：
```ts
const UNITS = ["B", "KB", "MB", "GB", "TB", "PB"];

export function formatBytes(n: number): string {
  if (!Number.isFinite(n) || n <= 0) return "0 B";
  let v = n;
  let i = 0;
  while (v >= 1024 && i < UNITS.length - 1) {
    v /= 1024;
    i += 1;
  }
  return `${i === 0 ? v.toFixed(0) : v.toFixed(1)} ${UNITS[i]}`;
}

export function formatBps(n: number): string {
  return `${formatBytes(n)}/s`;
}

export function formatDuration(secs: number): string {
  const s = Math.max(0, Math.floor(secs));
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m`;
  return `${s}s`;
}
```

- [ ] **Step 4: 运行通过**

Run: `cd web && vp test run src/lib/format.test.ts`
Expected: PASS。

- [ ] **Step 5: Commit**

```bash
git add web/src/lib/format.ts web/src/lib/format.test.ts
git commit -m "feat(web): 格式化工具"
```

---

### Task 5: API 客户端与类型（TDD）

**Files:**
- Create: `web/src/lib/api.ts`, `web/src/lib/api.test.ts`

- [ ] **Step 1: 写失败测试**

`web/src/lib/api.test.ts`：
```ts
import { afterEach, describe, expect, it, vi } from "vitest";
import { fetchLimits, fetchReport, type LiveView } from "./api";

afterEach(() => vi.restoreAllMocks());

describe("fetchLimits", () => {
  it("parses limit rows", async () => {
    const payload: [string, unknown][] = [
      ["tcp:2222", { daily_quota: 100, used_today: 40, remaining: 60, egress_bps: 0, limited: false }],
    ];
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify(payload), { status: 200 }),
    );
    const rows = await fetchLimits();
    expect(rows[0][0]).toBe("tcp:2222");
    expect(rows[0][1].remaining).toBe(60);
  });
});

describe("fetchReport", () => {
  it("returns null on 501", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("", { status: 501 }));
    expect(await fetchReport(0, 1)).toBeNull();
  });
});

describe("LiveView type", () => {
  it("accepts egress/ingress bps fields", () => {
    const v: LiveView = {
      total_active_flows: 1,
      total_bytes_egress: 2,
      total_bytes_ingress: 3,
      tunnels: [
        {
          id: "tcp:1",
          active_flows: 1,
          total_flows: 1,
          bytes_egress: 2,
          bytes_ingress: 3,
          errors: 0,
          egress_bps: 10,
          ingress_bps: 5,
          daily_quota: 0,
          used_today: 0,
          remaining: 0,
          limited: false,
        },
      ],
      clients: [],
    };
    expect(v.tunnels[0].egress_bps).toBe(10);
  });
});
```

- [ ] **Step 2: 运行确认失败**

Run: `cd web && vp test run src/lib/api.test.ts`
Expected: FAIL。

- [ ] **Step 3: 实现**

`web/src/lib/api.ts`：
```ts
export interface TunnelView {
  id: string;
  active_flows: number;
  total_flows: number;
  bytes_egress: number;
  bytes_ingress: number;
  errors: number;
  egress_bps: number;
  ingress_bps: number;
  daily_quota: number;
  used_today: number;
  remaining: number;
  limited: boolean;
}

export interface ClientView {
  id: string;
  active_flows: number;
  total_flows: number;
  bytes_egress: number;
  bytes_ingress: number;
  errors: number;
  egress_bps: number;
  ingress_bps: number;
}

export interface LiveView {
  total_active_flows: number;
  total_bytes_egress: number;
  total_bytes_ingress: number;
  tunnels: TunnelView[];
  clients: ClientView[];
}

export interface LimitStatus {
  daily_quota: number;
  used_today: number;
  remaining: number;
  egress_bps: number;
  limited: boolean;
}

export interface Acc {
  egress: number;
  ingress: number;
  flows: number;
  errors: number;
}

export interface Report {
  from: number;
  to: number;
  tunnels: Record<string, Acc>;
  clients: Record<string, Acc>;
}

async function getJson<T>(path: string): Promise<T> {
  const res = await fetch(path);
  if (!res.ok) throw new Error(`GET ${path} -> ${res.status}`);
  return (await res.json()) as T;
}

export function fetchLimits(): Promise<[string, LimitStatus][]> {
  return getJson("/api/v1/limits");
}

export async function fetchReport(from: number, to: number): Promise<Report | null> {
  const res = await fetch(`/api/v1/ledger/report?from=${from}&to=${to}`);
  if (res.status === 501) return null;
  if (!res.ok) throw new Error(`report -> ${res.status}`);
  return (await res.json()) as Report;
}
```

- [ ] **Step 4: 运行通过**

Run: `cd web && vp test run src/lib/api.test.ts`
Expected: PASS。

- [ ] **Step 5: Commit**

```bash
git add web/src/lib/api.ts web/src/lib/api.test.ts
git commit -m "feat(web): API 客户端与类型"
```

---

### Task 6: WS 客户端与 Zustand store（TDD）

**Files:**
- Create: `web/src/store/connection.ts`, `web/src/store/live.ts`, `web/src/store/live.test.ts`
- Modify: `web/src/components/ConnBar.tsx`

- [ ] **Step 1: 写失败测试（store 逻辑）**

`web/src/store/live.test.ts`：
```ts
import { beforeEach, describe, expect, it } from "vitest";
import { SERIES_MAX, useLiveStore } from "./live";
import type { LiveView } from "@/lib/api";

function view(bps: number): LiveView {
  return {
    total_active_flows: 1,
    total_bytes_egress: 100,
    total_bytes_ingress: 50,
    tunnels: [
      {
        id: "tcp:1",
        active_flows: 1,
        total_flows: 1,
        bytes_egress: 100,
        bytes_ingress: 50,
        errors: 0,
        egress_bps: bps,
        ingress_bps: 0,
        daily_quota: 0,
        used_today: 0,
        remaining: 0,
        limited: false,
      },
    ],
    clients: [],
  };
}

describe("useLiveStore", () => {
  beforeEach(() => useLiveStore.getState().reset());

  it("stores latest view and appends a series point", () => {
    useLiveStore.getState().apply(view(10), 1000);
    useLiveStore.getState().apply(view(20), 1001);
    const s = useLiveStore.getState();
    expect(s.totals.egress_bps).toBe(20);
    expect(s.series).toHaveLength(2);
    expect(s.series[1].ts).toBe(1001);
  });

  it("truncates series to SERIES_MAX", () => {
    for (let i = 0; i < SERIES_MAX + 10; i++) {
      useLiveStore.getState().apply(view(i), 1000 + i);
    }
    expect(useLiveStore.getState().series.length).toBe(SERIES_MAX);
  });
});
```

- [ ] **Step 2: 运行确认失败**

Run: `cd web && vp test run src/store/live.test.ts`
Expected: FAIL。

- [ ] **Step 3: 实现 store**

`web/src/store/connection.ts`：
```ts
import { create } from "zustand";

interface ConnectionState {
  connected: boolean;
  retryIn: number;
  lastError: string | null;
  setConnected: (v: boolean) => void;
  setRetryIn: (n: number) => void;
  setError: (e: string | null) => void;
}

export const useConnectionStore = create<ConnectionState>((set) => ({
  connected: false,
  retryIn: 0,
  lastError: null,
  setConnected: (connected) => set({ connected }),
  setRetryIn: (retryIn) => set({ retryIn }),
  setError: (lastError) => set({ lastError }),
}));
```

`web/src/store/live.ts`：
```ts
import { create } from "zustand";
import type { LiveView, TunnelView, ClientView } from "@/lib/api";

export const SERIES_MAX = 300;

export interface SeriesPoint {
  ts: number;
  egress_bps: number;
  ingress_bps: number;
}

interface Totals {
  active_flows: number;
  bytes_egress: number;
  bytes_ingress: number;
  egress_bps: number;
  ingress_bps: number;
}

interface LiveState {
  tunnels: TunnelView[];
  clients: ClientView[];
  totals: Totals;
  series: SeriesPoint[];
  lastUpdated: number;
  apply: (view: LiveView, ts: number) => void;
  reset: () => void;
}

function sumBps<T extends { egress_bps: number; ingress_bps: number }>(rows: T[]) {
  return rows.reduce(
    (a, r) => ({ e: a.e + r.egress_bps, i: a.i + r.ingress_bps }),
    { e: 0, i: 0 },
  );
}

const emptyTotals: Totals = {
  active_flows: 0,
  bytes_egress: 0,
  bytes_ingress: 0,
  egress_bps: 0,
  ingress_bps: 0,
};

export const useLiveStore = create<LiveState>((set) => ({
  tunnels: [],
  clients: [],
  totals: emptyTotals,
  series: [],
  lastUpdated: 0,
  apply: (view, ts) =>
    set((s) => {
      const bps = sumBps(view.tunnels);
      const point: SeriesPoint = { ts, egress_bps: bps.e, ingress_bps: bps.i };
      const series = [...s.series, point].slice(-SERIES_MAX);
      return {
        tunnels: view.tunnels,
        clients: view.clients,
        totals: {
          active_flows: view.total_active_flows,
          bytes_egress: view.total_bytes_egress,
          bytes_ingress: view.total_bytes_ingress,
          egress_bps: bps.e,
          ingress_bps: bps.i,
        },
        series,
        lastUpdated: ts,
      };
    }),
  reset: () =>
    set({ tunnels: [], clients: [], totals: emptyTotals, series: [], lastUpdated: 0 }),
}));
```

- [ ] **Step 4: 实现 WS 客户端**

`web/src/lib/ws.ts`：
```ts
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
    socket = new WebSocket(`${proto}//${location.host}/ws`);
    socket.onopen = () => {
      backoff = 1_000;
      useConnectionStore.getState().setConnected(true);
      useConnectionStore.getState().setError(null);
      useConnectionStore.getState().setRetryIn(0);
    };
    socket.onmessage = (ev) => {
      try {
        const view = JSON.parse(ev.data) as LiveView;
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
```

- [ ] **Step 5: 接入 ConnBar**

`web/src/components/ConnBar.tsx`：
```tsx
import { useConnectionStore } from "@/store/connection";

export function ConnBar() {
  const connected = useConnectionStore((s) => s.connected);
  const retryIn = useConnectionStore((s) => s.retryIn);
  if (connected) return null;
  return (
    <div className="border-b border-amber-200 bg-amber-50 px-6 py-1.5 text-sm text-amber-800">
      已断开，{retryIn > 0 ? `${retryIn}s 后重连…` : "重连中…"}
    </div>
  );
}
```

- [ ] **Step 6: 启动时连接（临时入口）**

`web/src/main.tsx` 在 render 前调用：
```tsx
import { connectLive } from "./lib/ws";
connectLive();
```
（`main.tsx` 其余保持不变。）

- [ ] **Step 7: 验证**

Run: `cd web && vp test run && vp check && vp build`
Expected: PASS。

- [ ] **Step 8: Commit**

```bash
git add web
git commit -m "feat(web): WS 客户端与 Zustand store"
```

---

### Task 7: Overview 页

**Files:**
- Create: `web/src/components/KpiCard.tsx`, `web/src/components/ThroughputChart.tsx`, `web/src/components/Empty.tsx`
- Modify: `web/src/pages/Overview.tsx`

- [ ] **Step 1: 组件**

`web/src/components/KpiCard.tsx`：
```tsx
import { Card, CardContent, CardTitle, CardValue } from "@/components/ui/card";

export function KpiCard({ title, value, hint }: { title: string; value: string; hint?: string }) {
  return (
    <Card>
      <CardContent>
        <CardTitle>{title}</CardTitle>
        <CardValue>{value}</CardValue>
        {hint ? <div className="mt-1 text-xs text-[var(--muted)]">{hint}</div> : null}
      </CardContent>
    </Card>
  );
}
```

`web/src/components/Empty.tsx`：
```tsx
export function Empty({ title, hint }: { title: string; hint?: string }) {
  return (
    <div className="flex flex-col items-center justify-center gap-1 rounded-xl border border-dashed border-[var(--border)] p-10 text-center">
      <div className="text-sm font-medium">{title}</div>
      {hint ? <div className="text-xs text-[var(--muted)]">{hint}</div> : null}
    </div>
  );
}
```

`web/src/components/ThroughputChart.tsx`：
```tsx
import { CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import type { SeriesPoint } from "@/store/live";

export function ThroughputChart({ data }: { data: SeriesPoint[] }) {
  return (
    <ResponsiveContainer width="100%" height={220}>
      <LineChart data={data} margin={{ top: 8, right: 8, bottom: 0, left: 0 }}>
        <CartesianGrid stroke="#eef1f5" vertical={false} />
        <XAxis dataKey="ts" hide />
        <YAxis width={40} tickFormatter={(v) => `${Math.round(Number(v) / 1024)}K`} />
        <Tooltip labelFormatter={() => ""} />
        <Line type="monotone" dataKey="egress_bps" name="egress" stroke="#6366f1" dot={false} isAnimationActive={false} />
        <Line type="monotone" dataKey="ingress_bps" name="ingress" stroke="#22c55e" dot={false} isAnimationActive={false} />
      </LineChart>
    </ResponsiveContainer>
  );
}
```

- [ ] **Step 2: Overview 页**

`web/src/pages/Overview.tsx`：
```tsx
import { useLiveStore } from "@/store/live";
import { formatBps, formatBytes, formatDuration } from "@/lib/format";
import { KpiCard } from "@/components/KpiCard";
import { ThroughputChart } from "@/components/ThroughputChart";
import { Empty } from "@/components/Empty";
import { Card, CardContent, CardTitle } from "@/components/ui/card";
import { Table, TBody, TD, TH, THead, TR } from "@/components/ui/table";

export function Overview() {
  const totals = useLiveStore((s) => s.totals);
  const tunnels = useLiveStore((s) => s.tunnels);
  const clients = useLiveStore((s) => s.clients);
  const series = useLiveStore((s) => s.series);
  const uptime = Math.floor((Date.now() - (series[0]?.ts ?? Date.now())) / 1000);

  const top = [...tunnels].sort((a, b) => b.bytes_egress - a.bytes_egress).slice(0, 5);

  return (
    <div className="flex flex-col gap-4">
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <KpiCard title="Egress / s" value={formatBps(totals.egress_bps)} />
        <KpiCard title="Ingress / s" value={formatBps(totals.ingress_bps)} />
        <KpiCard title="Active flows" value={String(totals.active_flows)} />
        <KpiCard title="Uptime (buffer)" value={formatDuration(uptime)} hint={`${tunnels.length} tunnels · ${clients.length} clients`} />
      </div>

      <Card>
        <CardContent>
          <CardTitle>Throughput (live)</CardTitle>
          <div className="mt-2">
            {series.length > 1 ? <ThroughputChart data={series} /> : <Empty title="等待数据…" />}
          </div>
        </CardContent>
      </Card>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card>
          <CardContent>
            <CardTitle>Top tunnels by egress</CardTitle>
            <Table className="mt-2">
              <THead>
                <TR>
                  <TH>id</TH>
                  <TH>egress/s</TH>
                  <TH>total egress</TH>
                </TR>
              </THead>
              <TBody>
                {top.map((t) => (
                  <TR key={t.id}>
                    <TD>{t.id}</TD>
                    <TD>{formatBps(t.egress_bps)}</TD>
                    <TD>{formatBytes(t.bytes_egress)}</TD>
                  </TR>
                ))}
              </TBody>
            </Table>
            {top.length === 0 ? <Empty title="暂无隧道" /> : null}
          </CardContent>
        </Card>

        <Card>
          <CardContent>
            <CardTitle>Clients</CardTitle>
            <Table className="mt-2">
              <THead>
                <TR>
                  <TH>id</TH>
                  <TH>flows</TH>
                  <TH>egress</TH>
                </TR>
              </THead>
              <TBody>
                {clients.slice(0, 5).map((c) => (
                  <TR key={c.id}>
                    <TD>{c.id}</TD>
                    <TD>{c.active_flows}</TD>
                    <TD>{formatBytes(c.bytes_egress)}</TD>
                  </TR>
                ))}
              </TBody>
            </Table>
            {clients.length === 0 ? <Empty title="暂无客户端" /> : null}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
```

> `web/src/components/ui/table.tsx` 需补 `TBody` 导出：
```tsx
export function TBody({ className, ...props }: React.HTMLAttributes<HTMLTableSectionElement>) {
  return <tbody className={className} {...props} />;
}
```

- [ ] **Step 3: 验证**

Run: `cd web && vp check && vp build`
Expected: 通过。

- [ ] **Step 4: Commit**

```bash
git add web
git commit -m "feat(web): Overview 页"
```

---

### Task 8: Tunnels 页（表 + 排序/筛选 + QuotaBar）

**Files:**
- Create: `web/src/components/QuotaBar.tsx`, `web/src/components/DataTable.tsx`, `web/src/components/QuotaBar.test.tsx`
- Modify: `web/src/pages/Tunnels.tsx`

- [ ] **Step 1: 写 QuotaBar 失败测试**

`web/src/components/QuotaBar.test.tsx`：
```tsx
import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { QuotaBar } from "@/components/QuotaBar";

describe("QuotaBar", () => {
  it("shows unlimited when quota is 0", () => {
    render(<QuotaBar quota={0} used={10} />);
    expect(screen.getByText("∞")).toBeInTheDocument();
  });
  it("shows percentage when quota set", () => {
    render(<QuotaBar quota={100} used={40} />);
    expect(screen.getByText("40%")).toBeInTheDocument();
  });
});
```

- [ ] **Step 2: 运行确认失败**

Run: `cd web && vp test run src/components/ui/table.test.tsx`
Expected: FAIL。

- [ ] **Step 3: 实现 QuotaBar 与 DataTable**

`web/src/components/QuotaBar.tsx`：
```tsx
export function QuotaBar({ quota, used }: { quota: number; used: number }) {
  if (quota <= 0) return <span className="text-[var(--muted)]">∞</span>;
  const pct = Math.min(100, Math.round((used / quota) * 100));
  return (
    <div className="flex items-center gap-2">
      <div className="h-1.5 w-24 overflow-hidden rounded-full bg-slate-100">
        <div
          className={pct >= 100 ? "h-full bg-[var(--danger)]" : "h-full bg-[var(--primary)]"}
          style={{ width: `${pct}%` }}
        />
      </div>
      <span className="text-xs text-[var(--muted)]">{pct}%</span>
    </div>
  );
}
```

`web/src/components/DataTable.tsx`：
```tsx
import type { ReactNode } from "react";
import { Table, TBody, TD, TH, THead, TR } from "@/components/ui/table";
import { Empty } from "@/components/Empty";

export interface Column<T> {
  key: string;
  header: string;
  sortable?: boolean;
  render: (row: T) => ReactNode;
  sortValue?: (row: T) => number | string;
}

function compare(a: number | string, b: number | string) {
  if (typeof a === "number" && typeof b === "number") return a - b;
  return String(a).localeCompare(String(b));
}

export function DataTable<T extends { id: string }>({
  rows,
  columns,
  sort,
  onSort,
  emptyTitle,
}: {
  rows: T[];
  columns: Column<T>[];
  sort?: { key: string; dir: "asc" | "desc" };
  onSort?: (key: string) => void;
  emptyTitle?: string;
}) {
  if (rows.length === 0) return <Empty title={emptyTitle ?? "暂无数据"} />;
  return (
    <Table>
      <THead>
        <TR>
          {columns.map((c) => (
            <TH
              key={c.key}
              className={c.sortable ? "cursor-pointer select-none" : undefined}
              onClick={c.sortable ? () => onSort?.(c.key) : undefined}
            >
              {c.header}
              {sort?.key === c.key ? (sort.dir === "asc" ? " ↑" : " ↓") : null}
            </TH>
          ))}
        </TR>
      </THead>
      <TBody>
        {rows.map((row) => (
          <TR key={row.id}>
            {columns.map((c) => (
              <TD key={c.key}>{c.render(row)}</TD>
            ))}
          </TR>
        ))}
      </TBody>
    </Table>
  );
}

export { compare };
```

- [ ] **Step 4: Tunnels 页**

`web/src/pages/Tunnels.tsx`：
```tsx
import { useMemo, useState } from "react";
import { DataTable, compare, type Column } from "@/components/DataTable";
import { QuotaBar } from "@/components/QuotaBar";
import { Badge } from "@/components/ui/badge";
import { formatBps, formatBytes } from "@/lib/format";
import type { TunnelView } from "@/lib/api";
import { useLiveStore } from "@/store/live";

export function Tunnels() {
  const tunnels = useLiveStore((s) => s.tunnels);
  const [filter, setFilter] = useState("");
  const [sort, setSort] = useState<{ key: string; dir: "asc" | "desc" }>({
    key: "bytes_egress",
    dir: "desc",
  });

  const columns: Column<TunnelView>[] = [
    { key: "id", header: "id", sortable: true, render: (t) => <span className="font-medium">{t.id}</span>, sortValue: (t) => t.id },
    { key: "active_flows", header: "active", sortable: true, render: (t) => t.active_flows, sortValue: (t) => t.active_flows },
    { key: "egress_bps", header: "egress/s", sortable: true, render: (t) => formatBps(t.egress_bps), sortValue: (t) => t.egress_bps },
    { key: "ingress_bps", header: "ingress/s", sortable: true, render: (t) => formatBps(t.ingress_bps), sortValue: (t) => t.ingress_bps },
    { key: "bytes_egress", header: "egress", sortable: true, render: (t) => formatBytes(t.bytes_egress), sortValue: (t) => t.bytes_egress },
    { key: "quota", header: "quota", render: (t) => <QuotaBar quota={t.daily_quota} used={t.used_today} /> },
    {
      key: "limited",
      header: "state",
      render: (t) => (t.limited ? <Badge variant="danger">limited</Badge> : <Badge variant="ok">ok</Badge>),
    },
    { key: "errors", header: "errors", render: (t) => t.errors, sortValue: (t) => t.errors },
  ];

  const rows = useMemo(() => {
    const filtered = tunnels.filter((t) => t.id.toLowerCase().includes(filter.toLowerCase()));
    const col = columns.find((c) => c.key === sort.key);
    const get = col?.sortValue ?? ((t: TunnelView) => t.bytes_egress);
    return [...filtered].sort((a, b) => (sort.dir === "asc" ? 1 : -1) * compare(get(a), get(b)));
  }, [tunnels, filter, sort]);

  const onSort = (key: string) =>
    setSort((s) => ({ key, dir: s.key === key && s.dir === "desc" ? "asc" : "desc" }));

  return (
    <div className="flex flex-col gap-3">
      <input
        className="w-64 rounded-lg border border-[var(--border)] bg-white px-3 py-1.5 text-sm"
        placeholder="按 id 过滤…"
        value={filter}
        onChange={(e) => setFilter(e.target.value)}
      />
      <DataTable rows={rows} columns={columns} sort={sort} onSort={onSort} emptyTitle="暂无隧道" />
    </div>
  );
}
```

- [ ] **Step 5: 验证**

Run: `cd web && vp test run && vp check && vp build`
Expected: PASS。

- [ ] **Step 6: Commit**

```bash
git add web
git commit -m "feat(web): Tunnels 页与数据表"
```

---

### Task 9: Clients 页

**Files:**
- Modify: `web/src/pages/Clients.tsx`

- [ ] **Step 1: 实现**

`web/src/pages/Clients.tsx`：
```tsx
import { DataTable, type Column } from "@/components/DataTable";
import { formatBytes } from "@/lib/format";
import type { ClientView } from "@/lib/api";
import { useLiveStore } from "@/store/live";

const columns: Column<ClientView>[] = [
  { key: "id", header: "id", render: (c) => c.id },
  { key: "active_flows", header: "active", render: (c) => c.active_flows },
  { key: "total_flows", header: "total", render: (c) => c.total_flows },
  { key: "bytes_egress", header: "egress", render: (c) => formatBytes(c.bytes_egress) },
  { key: "bytes_ingress", header: "ingress", render: (c) => formatBytes(c.bytes_ingress) },
  { key: "errors", header: "errors", render: (c) => c.errors },
];

export function Clients() {
  const clients = useLiveStore((s) => s.clients);
  return <DataTable rows={clients} columns={columns} emptyTitle="暂无客户端" />;
}
```

- [ ] **Step 2: 验证**

Run: `cd web && vp check && vp build`
Expected: 通过。

- [ ] **Step 3: Commit**

```bash
git add web
git commit -m "feat(web): Clients 页"
```

---

### Task 10: Traffic 页（区间报表 + 空态）

**Files:**
- Modify: `web/src/pages/Traffic.tsx`

- [ ] **Step 1: 实现**

`web/src/pages/Traffic.tsx`：
```tsx
import { useEffect, useState } from "react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Empty } from "@/components/Empty";
import { ErrorState } from "@/components/ErrorState";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardTitle } from "@/components/ui/card";
import { Table, TBody, TD, TH, THead, TR } from "@/components/ui/table";
import { fetchReport, type Report } from "@/lib/api";
import { formatBytes } from "@/lib/format";

function todayStart(): number {
  const now = Math.floor(Date.now() / 1000);
  return now - (now % 86400);
}

export function Traffic() {
  const [from, setFrom] = useState<number>(todayStart());
  const [to, setTo] = useState<number>(Math.floor(Date.now() / 1000));
  const [report, setReport] = useState<Report | null>(null);
  const [enabled, setEnabled] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let alive = true;
    fetchReport(from, to)
      .then((r) => {
        if (!alive) return;
        setEnabled(r !== null);
        setReport(r);
        setError(null);
      })
      .catch((e: unknown) => alive && setError(String(e)));
    return () => {
      alive = false;
    };
  }, [from, to]);

  if (!enabled) {
    return <Empty title="未启用流量账本" hint="在 server.toml 配置 ledger_dir 后可查看区间报表。" />;
  }
  if (error) return <ErrorState message={error} />;

  const rows = Object.entries(report?.tunnels ?? {}).sort((a, b) => b[1].egress - a[1].egress);
  const chart = rows.slice(0, 10).map(([id, acc]) => ({ id, egress: acc.egress, ingress: acc.ingress }));

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <label>From</label>
        <input
          type="date"
          className="rounded-lg border border-[var(--border)] bg-white px-2 py-1"
          onChange={(e) => e.target.value && setFrom(Date.parse(`${e.target.value}T00:00:00Z`) / 1000)}
        />
        <label>To</label>
        <input
          type="date"
          className="rounded-lg border border-[var(--border)] bg-white px-2 py-1"
          onChange={(e) => e.target.value && setTo(Date.parse(`${e.target.value}T00:00:00Z`) / 1000 + 86400)}
        />
        <Button onClick={() => { setFrom(todayStart()); setTo(Math.floor(Date.now() / 1000)); }}>
          今日
        </Button>
      </div>

      <Card>
        <CardContent>
          <CardTitle>Egress by tunnel (top 10)</CardTitle>
          <div className="mt-2">
            {chart.length > 0 ? (
              <ResponsiveContainer width="100%" height={240}>
                <BarChart data={chart} margin={{ top: 8, right: 8, bottom: 0, left: 0 }}>
                  <CartesianGrid stroke="#eef1f5" vertical={false} />
                  <XAxis dataKey="id" tick={{ fontSize: 11 }} />
                  <YAxis width={50} tickFormatter={(v) => formatBytes(Number(v))} />
                  <Tooltip formatter={(v) => formatBytes(Number(v))} />
                  <Bar dataKey="egress" fill="#6366f1" />
                  <Bar dataKey="ingress" fill="#22c55e" />
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <Empty title="该区间无流量" />
            )}
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardContent>
          <CardTitle>Tunnels</CardTitle>
          <Table className="mt-2">
            <THead>
              <TR>
                <TH>id</TH>
                <TH>egress</TH>
                <TH>ingress</TH>
                <TH>flows</TH>
                <TH>errors</TH>
              </TR>
            </THead>
            <TBody>
              {rows.map(([id, a]) => (
                <TR key={id}>
                  <TD>{id}</TD>
                  <TD>{formatBytes(a.egress)}</TD>
                  <TD>{formatBytes(a.ingress)}</TD>
                  <TD>{a.flows}</TD>
                  <TD>{a.errors}</TD>
                </TR>
              ))}
            </TBody>
          </Table>
        </CardContent>
      </Card>
    </div>
  );
}
```

`web/src/components/ErrorState.tsx`：
```tsx
export function ErrorState({ message }: { message: string }) {
  return (
    <div className="rounded-xl border border-red-200 bg-red-50 p-4 text-sm text-red-700">
      出错了：{message}
    </div>
  );
}
```

- [ ] **Step 2: 验证**

Run: `cd web && vp check && vp build`
Expected: 通过。

- [ ] **Step 3: Commit**

```bash
git add web
git commit -m "feat(web): Traffic 页区间报表"
```

---

### Task 11: Rust 嵌入前端 + SPA fallback

**Files:**
- Modify: `crates/intrax-dashboard/Cargo.toml`
- Create: `crates/intrax-dashboard/src/assets.rs`
- Modify: `crates/intrax-dashboard/src/lib.rs`
- Delete: `crates/intrax-dashboard/src/page.rs`

- [ ] **Step 1: 加依赖**

`crates/intrax-dashboard/Cargo.toml` `[dependencies]` 增加：
```toml
rust-embed = "8"
mime_guess = "2"
```

- [ ] **Step 2: 写 assets 模块并声明**

`crates/intrax-dashboard/src/assets.rs`：
```rust
use rust_embed::RustEmbed;

#[derive(RustEmbed)]
#[folder = "$CARGO_MANIFEST_DIR/../../web/dist"]
pub struct Assets;

impl Assets {
  /// SPA 入口 HTML。
  pub fn index() -> Option<rust_embed::EmbeddedFile> {
    Self::get("index.html")
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn embedded_index_exists() {
    assert!(Assets::index().is_some(), "web/dist/index.html 未嵌入");
  }
}
```

在 `crates/intrax-dashboard/src/lib.rs` 顶部（`mod page;` 旁）加：

```rust
mod assets;
```

- [ ] **Step 3: 确认嵌入成功（先构建前端）**

Run:
```bash
cd web && vp build && cd .. && cargo test -p intrax-dashboard embedded_index_exists
```
Expected: PASS（证明 `web/dist/index.html` 已被嵌入）。

- [ ] **Step 4: 接线 lib.rs（路由 + fallback）**

`crates/intrax-dashboard/src/lib.rs`：
- 移除 `mod page;`（Step 2 已加 `mod assets;`）。
- import 增加：
```rust
use axum::body::Body;
use axum::extract::Path as AxumPath;
use axum::http::{StatusCode, header};
use assets::Assets;
```
- `Router` 中 `/` 路由改为（保留其余路由与 `.with_state`）：
```rust
    .route("/", get(index_handler))
    .route("/assets/{*path}", get(asset_handler))
    .fallback(spa_fallback)
```
- 新增 handler：
```rust
async fn index_handler() -> Response {
  serve_asset("index.html").unwrap_or_else(|| StatusCode::NOT_FOUND.into_response())
}

async fn asset_handler(AxumPath(path): AxumPath<String>) -> Response {
  serve_asset(&format!("assets/{path}")).unwrap_or_else(|| StatusCode::NOT_FOUND.into_response())
}

async fn spa_fallback(uri: axum::http::Uri) -> Response {
  let p = uri.path();
  if p.starts_with("/api") || p.starts_with("/ws") || p.starts_with("/metrics") {
    return StatusCode::NOT_FOUND.into_response();
  }
  // 其它未知路径交给前端路由
  serve_asset("index.html").unwrap_or_else(|| StatusCode::NOT_FOUND.into_response())
}

fn serve_asset(path: &str) -> Option<Response> {
  let file = Assets::get(path)?;
  let mime = mime_guess::from_path(path).first_or_octet_stream();
  let cache = if path == "index.html" {
    "no-cache"
  } else {
    "public, max-age=31536000, immutable"
  };
  Some(
    Response::builder()
      .header(header::CONTENT_TYPE, mime.as_ref())
      .header(header::CACHE_CONTROL, cache)
      .body(Body::from(file.data.into_owned()))
      .ok()?,
  )
}
```
- 删除 `crates/intrax-dashboard/src/page.rs`。

- [ ] **Step 5: 验证**

Run:
```bash
cargo build -p intrax-dashboard && cargo test -p intrax-dashboard
```
Expected: 编译通过、`embedded_index_exists` PASS，`/` 改用嵌入资源。

- [ ] **Step 6: Commit**

```bash
git add crates/intrax-dashboard && git rm crates/intrax-dashboard/src/page.rs
git commit -m "feat(dashboard): 嵌入前端产物与 SPA fallback"
```

---

### Task 12: build.rs 自动构建前端

**Files:**
- Create: `crates/intrax-dashboard/build.rs`

- [ ] **Step 1: 实现**

`crates/intrax-dashboard/build.rs`：
```rust
//! 当 web/dist 缺失或前端源变更时，自动构建前端产物。

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::SystemTime;

fn newest_mtime(dir: &Path) -> Option<SystemTime> {
  let mut newest: Option<SystemTime> = None;
  let mut stack = vec![dir.to_path_buf()];
  while let Some(d) = stack.pop() {
    let Ok(entries) = std::fs::read_dir(&d) else {
      continue;
    };
    for e in entries.flatten() {
      let p = e.path();
      if p.is_dir() {
        if p.file_name().and_then(|s| s.to_str()) == Some("node_modules") {
          continue;
        }
        stack.push(p);
      } else if let Ok(m) = e.metadata().and_then(|m| m.modified()) {
        if newest.map_or(true, |n| m > n) {
          newest = Some(m);
        }
      }
    }
  }
  newest
}

fn has(cmd: &str) -> bool {
  Command::new(cmd)
    .arg("--version")
    .output()
    .map(|o| o.status.success())
    .unwrap_or(false)
}

fn run(web: &Path, prog: &str, args: &[&str]) -> bool {
  Command::new(prog)
    .args(args)
    .current_dir(web)
    .status()
    .map(|s| s.success())
    .unwrap_or(false)
}

fn main() {
  let web = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("../../web");
  for p in [
    "src",
    "index.html",
    "package.json",
    "vite.config.ts",
    "pnpm-lock.yaml",
  ] {
    println!("cargo:rerun-if-changed={}", web.join(p).display());
  }

  let dist = web.join("dist/index.html");
  let need = match (std::fs::metadata(&dist), newest_mtime(&web.join("src"))) {
    (Err(_), _) => true,
    (Ok(dm), Some(src)) => dm.modified().map(|d| src > d).unwrap_or(true),
    _ => false,
  };
  if !need {
    return;
  }

  // 优先 Vite+ 全局 CLI，其次 pnpm/corepack/npx 回退。
  let ok = if has("vp") {
    run(&web, "vp", &["install"]) && run(&web, "vp", &["build"])
  } else if has("pnpm") {
    run(&web, "pnpm", &["install", "--frozen-lockfile"])
      && run(&web, "pnpm", &["run", "build"])
  } else if has("corepack") {
    run(&web, "corepack", &["pnpm", "install", "--frozen-lockfile"])
      && run(&web, "corepack", &["pnpm", "run", "build"])
  } else if has("npx") {
    run(&web, "npx", &["--yes", "pnpm@9", "install", "--frozen-lockfile"])
      && run(&web, "npx", &["--yes", "pnpm@9", "run", "build"])
  } else {
    panic!("构建 dashboard 前端需要 Vite+ (`vp`) 或 Node+pnpm；请安装后重试。");
  };

  if !ok {
    panic!("前端构建失败（见上方输出）");
  }
}
```

- [ ] **Step 2: 验证（删 dist 触发自动构建）**

Run:
```bash
rm -rf web/dist && cargo build -p intrax-dashboard && ls web/dist/index.html
```
Expected: build.rs 自动重建 `web/dist`，编译通过。

- [ ] **Step 3: Commit**

```bash
git add crates/intrax-dashboard/build.rs
git commit -m "build(dashboard): build.rs 按需自动构建前端"
```

---

### Task 13: CI web 作业 + README

**Files:**
- Modify: `.github/workflows/ci.yml`
- Modify: `README.md`

- [ ] **Step 1: CI 增加 web 作业**

在 `.github/workflows/ci.yml` 的 `jobs:` 下新增：
```yaml
  web:
    name: web
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
      - name: Setup Vite+
        uses: voidzero-dev/setup-vp@v1
      - name: Install
        working-directory: web
        run: vp install
      - name: Check
        working-directory: web
        run: vp check
      - name: Test
        working-directory: web
        run: vp test run
      - name: Build
        working-directory: web
        run: vp build
```
> `setup-vp` 的 action 版本以官方 README 为准（不要用已废弃的 `v1` tag 之外的旧写法）；若其输出与预期不符，按官方文档调整。

- [ ] **Step 2: README 增加前端章节**

在 README 增加：
```markdown
## Dashboard 前端

前端工程在 `web/`（React 19 + Vite+ + Tailwind v4 + Zustand + React Router + Recharts）。

- 开发：终端 A `cargo run -p intrax-server server.toml`；终端 B `cd web && vp dev`（proxy `/api`、`/ws`、`/metrics` 到 `dashboard_port`）。
- 构建：`cd web && vp build`（产物 `web/dist`，由 `intrax-dashboard` 的 `build.rs` 按需自动构建并嵌入二进制）。
- 检查/测试：`cd web && vp check`、`vp test run`。
```

- [ ] **Step 3: 全量验证**

Run:
```bash
cd web && vp check && vp test run && vp build
cd .. && cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace
```
Expected: 全绿。

- [ ] **Step 4: Commit**

```bash
git add .github/workflows/ci.yml README.md
git commit -m "ci+docs: dashboard 前端构建作业与说明"
```

---

## Self-Review Checklist

- [ ] **Spec 覆盖**：目录/技术栈（T1-T2）、数据层（T5-T6）、页面（T7-T10）、嵌入与 SPA（T11）、build.rs（T12）、CI/文档（T13）、视觉令牌（T1 §4）、测试（T4-T6/T8 + Rust 嵌入测试）。
- [ ] **占位符**：无 TBD/TODO；每个代码步骤含完整代码。
- [ ] **类型一致性**：`LiveView`/`TunnelView`/`ClientView`/`LimitStatus`/`Report`/`Acc`（T5）与 store/组件（T6-T10）字段一致；`formatBytes/formatBps/formatDuration`（T4）调用一致；`SeriesPoint`/`SERIES_MAX`（T6）一致。
- [ ] **边界**：`fetchReport` 501→null→空态；`QuotaBar` quota=0→"∞"；WS 断线指数退避。
- [ ] **Rust 边界**：`transport.rs` 不动；仅 dashboard crate 增加 assets/build。
