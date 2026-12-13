import { create } from "zustand";
import { ar } from "./ar.js";

/**
 * Lightweight i18n: the English text IS the key. Any string without an Arabic
 * entry simply falls back to the English original, so nothing can break.
 * Placeholders use {name} and are filled from the `vars` object.
 */
const STORAGE_KEY = "streamify-lang";
export const SUPPORTED_LANGS = ["en", "ar"];

const detectInitial = () => {
  try {
    const saved = localStorage.getItem(STORAGE_KEY);
    if (SUPPORTED_LANGS.includes(saved)) return saved;
  } catch {
    /* storage can be unavailable */
  }
  return "en";
};

const applyToDocument = (lang) => {
  if (typeof document === "undefined") return;
  document.documentElement.lang = lang;
  document.documentElement.dir = lang === "ar" ? "rtl" : "ltr";
};

const initial = detectInitial();
applyToDocument(initial);

export const useLangStore = create((set) => ({
  lang: initial,
  setLang: (lang) => {
    if (!SUPPORTED_LANGS.includes(lang)) return;
    try {
      localStorage.setItem(STORAGE_KEY, lang);
    } catch {
      /* ignore */
    }
    applyToDocument(lang);
    set({ lang });
  },
}));

export function translate(lang, key, vars) {
  if (typeof key !== "string") return key;
  let text = lang === "ar" && ar[key] ? ar[key] : key;
  if (vars) {
    text = text.replace(/\{(\w+)\}/g, (m, name) =>
      vars[name] === undefined || vars[name] === null ? m : String(vars[name])
    );
  }
  return text;
}

/** React hook → `t("English text", { vars })`. Re-renders on language change. */
export function useT() {
  const lang = useLangStore((s) => s.lang);
  const t = (key, vars) => translate(lang, key, vars);
  t.lang = lang;
  return t;
}

/** Non-React helper (utils, notifications). */
export const tNow = (key, vars) => translate(useLangStore.getState().lang, key, vars);
