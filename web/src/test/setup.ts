import "@testing-library/jest-dom";

// Node 26+ 暴露未配置的全局 localStorage（undefined），会遮蔽 jsdom 的实现；
// 测试环境统一替换为内存实现。
const store = new Map<string, string>();
const memoryStorage: Storage = {
  get length() {
    return store.size;
  },
  clear: () => store.clear(),
  getItem: (key) => (store.has(key) ? store.get(key)! : null),
  key: (index) => Array.from(store.keys())[index] ?? null,
  removeItem: (key) => store.delete(key),
  setItem: (key, value) => store.set(key, String(value)),
};
Object.defineProperty(globalThis, "localStorage", {
  value: memoryStorage,
  configurable: true,
  writable: true,
});

// 测试默认固定 zh-CN 以兼容既有中文界面断言；i18n 专项测试自行切换并恢复。
memoryStorage.setItem("intrax_locale", "zh-CN");
document.documentElement.lang = "zh-CN";

// Radix 弹层组件（Select 等）在 jsdom 中依赖的浏览器 API 补齐。
if (!Element.prototype.hasPointerCapture) {
  Element.prototype.hasPointerCapture = () => false;
  Element.prototype.setPointerCapture = () => {};
  Element.prototype.releasePointerCapture = () => {};
}
if (!Element.prototype.scrollIntoView) {
  Element.prototype.scrollIntoView = () => {};
}
if (!("ResizeObserver" in globalThis)) {
  class ResizeObserver {
    observe() {}
    unobserve() {}
    disconnect() {}
  }
  globalThis.ResizeObserver = ResizeObserver as unknown as typeof ResizeObserver;
}
if (!window.matchMedia) {
  window.matchMedia = (query: string) =>
    ({
      matches: false,
      media: query,
      onchange: null,
      addListener: () => {},
      removeListener: () => {},
      addEventListener: () => {},
      removeEventListener: () => {},
      dispatchEvent: () => false,
    }) as MediaQueryList;
}
