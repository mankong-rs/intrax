import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  detectLocale,
  FALLBACK_LOCALE,
  initI18n,
  LOCALE_STORAGE_KEY,
  messages,
  translate,
  useI18n,
  useI18nStore,
  type MessageKey,
} from "./index";

function setNavigatorLanguages(languages: string[]) {
  Object.defineProperty(navigator, "languages", {
    value: languages,
    configurable: true,
  });
  Object.defineProperty(navigator, "language", {
    value: languages[0] ?? "",
    configurable: true,
  });
}

function placeholders(template: string): string[] {
  return [...template.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort();
}

beforeEach(() => {
  useI18nStore.getState().setLocale("zh-CN");
});

afterEach(() => {
  delete (navigator as unknown as Record<string, unknown>).languages;
  delete (navigator as unknown as Record<string, unknown>).language;
  localStorage.clear();
  useI18nStore.getState().setLocale("zh-CN");
});

describe("i18n messages", () => {
  it("keeps zh-CN and en keys/placeholders in parity and non-empty", () => {
    const enKeys = Object.keys(messages.en) as MessageKey[];
    const zhKeys = Object.keys(messages["zh-CN"]) as MessageKey[];
    expect(zhKeys.sort()).toEqual(enKeys.sort());
    for (const key of enKeys) {
      expect(messages.en[key].trim(), key).not.toBe("");
      expect(messages["zh-CN"][key].trim(), key).not.toBe("");
      expect(placeholders(messages["zh-CN"][key]), key).toEqual(placeholders(messages.en[key]));
    }
  });

  it("translates and interpolates variables", () => {
    expect(translate("zh-CN", "nav.overview")).toBe("总览");
    expect(translate("en", "nav.overview")).toBe("Overview");
    expect(translate("zh-CN", "system.peers.desc", { total: 2, unknown: 1 })).toBe(
      "共 2 个在线会话，其中未知版本 1 个。",
    );
    expect(translate("en", "system.peers.desc", { total: 2, unknown: 1 })).toBe(
      "2 online sessions, 1 with unknown version.",
    );
    expect(translate("en", "system.peers.desc", { total: 1 })).toBe(
      "1 online sessions, {unknown} with unknown version.",
    );
  });
});

describe("locale detection and persistence", () => {
  it("prefers stored locale, then browser language, then fallback", () => {
    localStorage.clear();
    setNavigatorLanguages(["zh-CN", "en-US"]);
    expect(detectLocale()).toBe("zh-CN");

    setNavigatorLanguages(["en-GB", "zh-CN"]);
    expect(detectLocale()).toBe("en");

    setNavigatorLanguages(["fr-FR"]);
    expect(detectLocale()).toBe(FALLBACK_LOCALE);

    localStorage.setItem(LOCALE_STORAGE_KEY, "en");
    setNavigatorLanguages(["zh-CN"]);
    expect(detectLocale()).toBe("en");

    localStorage.setItem(LOCALE_STORAGE_KEY, "zh-CN");
    setNavigatorLanguages(["en-US"]);
    expect(detectLocale()).toBe("zh-CN");

    localStorage.setItem(LOCALE_STORAGE_KEY, "invalid");
    setNavigatorLanguages(["zh-TW"]);
    expect(detectLocale()).toBe("zh-CN");
  });

  it("persists locale changes and syncs <html lang>, initI18n re-detects", () => {
    localStorage.setItem(LOCALE_STORAGE_KEY, "en");
    useI18nStore.setState({ locale: "zh-CN" });
    initI18n();
    expect(useI18nStore.getState().locale).toBe("en");
    expect(document.documentElement.lang).toBe("en");

    useI18nStore.getState().setLocale("zh-CN");
    expect(localStorage.getItem(LOCALE_STORAGE_KEY)).toBe("zh-CN");
    expect(document.documentElement.lang).toBe("zh-CN");
    expect(useI18nStore.getState().locale).toBe("zh-CN");
  });

  it("updates reactive components when locale changes", async () => {
    function Probe() {
      const { locale, setLocale, t } = useI18n();
      return (
        <div>
          <span data-testid="label">{t("nav.overview")}</span>
          <span data-testid="locale">{locale}</span>
          <button type="button" onClick={() => setLocale("en")}>
            to-en
          </button>
          <button type="button" onClick={() => setLocale("zh-CN")}>
            to-zh
          </button>
        </div>
      );
    }

    render(<Probe />);
    expect(screen.getByTestId("label")).toHaveTextContent("总览");
    fireEvent.click(screen.getByRole("button", { name: "to-en" }));
    await waitFor(() => expect(screen.getByTestId("label")).toHaveTextContent("Overview"));
    expect(screen.getByTestId("locale")).toHaveTextContent("en");
    expect(document.documentElement.lang).toBe("en");
    expect(localStorage.getItem(LOCALE_STORAGE_KEY)).toBe("en");

    fireEvent.click(screen.getByRole("button", { name: "to-zh" }));
    await waitFor(() => expect(screen.getByTestId("label")).toHaveTextContent("总览"));
    expect(document.documentElement.lang).toBe("zh-CN");
    expect(localStorage.getItem(LOCALE_STORAGE_KEY)).toBe("zh-CN");
  });
});
