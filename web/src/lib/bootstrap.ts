import { fetchAuth, fetchMeta } from "./api";
import { connectLive } from "./ws";
import { useAppStore } from "@/store/app";

/** 拉取面板角色并初始化鉴权；失败时进入可输入 token 的 unknown 引导页。 */
export async function bootstrapApp(): Promise<boolean> {
  try {
    const meta = await fetchMeta();
    useAppStore.getState().setMeta(meta);
    fetchAuth()
      .then((principal) => useAppStore.getState().setPrincipal(principal))
      .catch(() => useAppStore.getState().setPrincipal(null));
    // 实时 WS 只服务服务端角色；客户端页面走 REST 轮询。
    if (meta.role === "server") connectLive();
    return true;
  } catch {
    // 无法确定角色：明确提示，不误判为 server。
    useAppStore.setState({ role: "unknown", meta: null, principal: null });
    return false;
  }
}
