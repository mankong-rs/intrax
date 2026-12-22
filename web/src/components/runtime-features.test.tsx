import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { RuntimeFeatures } from "./runtime-features";
import type { RuntimeFeatures as RuntimeFeaturesData } from "@/lib/api";

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

afterEach(() => {
  vi.restoreAllMocks();
});

const INITIAL: RuntimeFeaturesData = {
  share: {
    enabled: false,
    max_ttl_secs: 2592000,
    session_ttl_secs: 86400,
    max_sessions: 10000,
  },
  inspector: {
    enabled: false,
    max_events: 500,
    capture_headers: false,
    strip_query: true,
  },
};

describe("RuntimeFeatures", () => {
  it("loads, edits and hot-applies Share and Inspector", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      if (String(input) !== "/api/v1/runtime-features") return jsonResponse({});
      if ((init?.method ?? "GET") === "GET") return jsonResponse(INITIAL);
      const body = JSON.parse(String(init?.body)) as RuntimeFeaturesData;
      expect(body.share.enabled).toBe(true);
      expect(body.share.max_sessions).toBe(20000);
      expect(body.inspector.enabled).toBe(true);
      expect(body.inspector.max_events).toBe(120);
      return jsonResponse({
        ...body,
        changed: ["share", "inspector"],
        warnings: [],
      });
    });
    const { unmount } = render(<RuntimeFeatures canWrite={true} />);
    const shareEnabled = await screen.findByLabelText("启用分享链接");
    fireEvent.click(shareEnabled);
    fireEvent.change(screen.getByLabelText("最大会话数"), {
      target: { value: "20000" },
    });
    fireEvent.click(screen.getByLabelText("启用请求观测"));
    fireEvent.change(screen.getByLabelText("最大事件数"), {
      target: { value: "120" },
    });
    fireEvent.click(screen.getByRole("button", { name: "保存运行时功能" }));
    expect(await screen.findByText("已热应用：share, inspector")).toBeInTheDocument();
    await waitFor(() =>
      expect(fetchMock.mock.calls.some(([, init]) => init?.method === "PUT")).toBe(true),
    );
    unmount();
  });

  it("is read-only when canWrite is false", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(jsonResponse(INITIAL));
    const { unmount } = render(<RuntimeFeatures canWrite={false} />);
    expect(await screen.findByLabelText("启用分享链接")).toBeDisabled();
    expect(screen.getByLabelText("最大有效期（秒）")).toBeDisabled();
    expect(screen.getByRole("button", { name: "保存运行时功能" })).toBeDisabled();
    expect(screen.getByText("当前角色为 viewer，仅可查看")).toBeInTheDocument();
    unmount();
  });

  it("shows conflict and unsupported states", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (_input, init) => {
      if (init?.method === "PUT") return new Response("conflict", { status: 409 });
      return jsonResponse(INITIAL);
    });
    const first = render(<RuntimeFeatures canWrite={true} />);
    await screen.findByLabelText("启用分享链接");
    fireEvent.click(screen.getByRole("button", { name: "保存运行时功能" }));
    expect(await screen.findByText("配置文件已被外部修改，请先重载配置")).toBeInTheDocument();
    first.unmount();

    vi.restoreAllMocks();
    vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("", { status: 404 }));
    const second = render(<RuntimeFeatures canWrite={true} />);
    expect(await screen.findByText("当前后端不支持运行时功能开关")).toBeInTheDocument();
    second.unmount();
  });
});
