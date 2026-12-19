import { useCallback } from "react";
import { create } from "zustand";
import {
  FALLBACK_LOCALE,
  LOCALE_OPTIONS,
  LOCALES,
  messages,
  type Locale,
  type MessageKey,
} from "./messages";

export { FALLBACK_LOCALE, LOCALE_OPTIONS, LOCALES, messages };
export type { Locale, MessageKey };

export const LOCALE_STORAGE_KEY = "intrax_locale";

export type MessageVars = Record<string, string | number>;

function isLocale(value: unknown): value is Locale {
  return value === "zh-CN" || value === "en";
}

function readStoredLocale(): Locale | null {
  try {
    const saved = localStorage.getItem(LOCALE_STORAGE_KEY);
    return isLocale(saved) ? saved : null;
  } catch {
    return null;
  }
}

function browserLocale(): Locale | null {
  try {
    if (typeof navigator === "undefined") return null;
    const languages =
      navigator.languages && navigator.languages.length > 0
        ? navigator.languages
        : navigator.language
          ? [navigator.language]
          : [];
    for (const raw of languages) {
      const lang = String(raw).toLowerCase();
      if (lang === "zh" || lang.startsWith("zh-")) return "zh-CN";
      if (lang === "en" || lang.startsWith("en-")) return "en";
    }
  } catch {
    // 受限的 navigator 环境回退默认语言
  }
  return null;
}

export function detectLocale(): Locale {
  return readStoredLocale() ?? browserLocale() ?? FALLBACK_LOCALE;
}

export function applyLocale(locale: Locale) {
  if (typeof document !== "undefined") {
    document.documentElement.lang = locale;
  }
}

function persistLocale(locale: Locale) {
  try {
    localStorage.setItem(LOCALE_STORAGE_KEY, locale);
  } catch {
    // 忽略存储失败，仍应用当前会话语言
  }
}

export function translate(locale: Locale, key: MessageKey, vars?: MessageVars): string {
  const template = messages[locale][key] ?? messages[FALLBACK_LOCALE][key] ?? key;
  if (!vars) return template;
  return template.replace(/\{(\w+)\}/g, (match, name: string) => {
    const value = vars[name];
    return value === undefined ? match : String(value);
  });
}

interface I18nState {
  locale: Locale;
  setLocale: (locale: Locale) => void;
}

export const useI18nStore = create<I18nState>((set) => ({
  locale: detectLocale(),
  setLocale: (locale) => {
    if (!isLocale(locale)) return;
    persistLocale(locale);
    applyLocale(locale);
    set({ locale });
  },
}));

export function initI18n() {
  const locale = detectLocale();
  applyLocale(locale);
  if (locale !== useI18nStore.getState().locale) {
    useI18nStore.setState({ locale });
  }
}

export function useI18n() {
  const locale = useI18nStore((s) => s.locale);
  const setLocale = useI18nStore((s) => s.setLocale);
  const t = useCallback(
    (key: MessageKey, vars?: MessageVars) => translate(locale, key, vars),
    [locale],
  );
  return { locale, setLocale, t };
}
