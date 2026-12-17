import { useCallback, useEffect, useRef, useState } from "react";

export interface PollingState<T> {
  data: T | null;
  error: string | null;
  loading: boolean;
  updatedAt: number;
  refresh: () => void;
}

/**
 * 递归 setTimeout 轮询，避免请求重叠；页面不可见时跳过本轮，卸载/禁用时取消。
 * 失败保留上一次成功数据，UI 可据此显示 stale。
 */
export function usePolling<T>(
  fetcher: () => Promise<T>,
  intervalMs: number,
  enabled = true,
): PollingState<T> {
  const fetcherRef = useRef(fetcher);
  fetcherRef.current = fetcher;
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [updatedAt, setUpdatedAt] = useState(0);
  const [tick, setTick] = useState(0);

  const refresh = useCallback(() => setTick((n) => n + 1), []);

  useEffect(() => {
    if (!enabled) return;
    let alive = true;
    let timer: number | undefined;

    const run = async () => {
      if (typeof document !== "undefined" && document.hidden) {
        timer = window.setTimeout(run, intervalMs);
        return;
      }
      try {
        const next = await fetcherRef.current();
        if (!alive) return;
        setData(next);
        setError(null);
        setUpdatedAt(Date.now());
      } catch (e) {
        if (alive) setError(e instanceof Error ? e.message : String(e));
      } finally {
        if (alive) {
          setLoading(false);
          timer = window.setTimeout(run, intervalMs);
        }
      }
    };

    setLoading(true);
    void run();
    return () => {
      alive = false;
      if (timer !== undefined) window.clearTimeout(timer);
    };
  }, [enabled, intervalMs, tick]);

  return { data, error, loading, updatedAt, refresh };
}
