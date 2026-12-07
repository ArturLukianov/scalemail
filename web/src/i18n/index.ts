import i18n from "i18next"
import { initReactI18next, useTranslation } from "react-i18next"

import en from "./locales/en"
import ru from "./locales/ru"

// The console's languages. Resources are bundled: nothing is fetched (the
// gateway's CSP allows 'self' only) and interpolation is plain string
// replacement, no eval. To add a language, write locales/<code>.ts against
// Translation<its plural categories> and add one line here.
export const LANGUAGES = {
  en: { name: "English", resources: en },
  ru: { name: "Русский", resources: ru },
} as const

export type Lang = keyof typeof LANGUAGES
export const LANGS = Object.keys(LANGUAGES) as Lang[]

const STORAGE_KEY = "scalemail-lang"

const isLang = (v: unknown): v is Lang => typeof v === "string" && v in LANGUAGES

/** The stored choice, else the browser's first supported language, else English. */
export function detectLanguage(): Lang {
  try {
    const v = localStorage.getItem(STORAGE_KEY)
    if (isLang(v)) return v
  } catch {
    // storage disabled
  }
  const prefs = typeof navigator !== "undefined" ? (navigator.languages ?? [navigator.language]) : []
  for (const p of prefs) {
    const base = (p ?? "").toLowerCase().split("-")[0]
    if (isLang(base)) return base
  }
  return "en"
}

function setHtmlLang(l: string) {
  if (typeof document !== "undefined") document.documentElement.lang = l
}

void i18n.use(initReactI18next).init({
  resources: Object.fromEntries(LANGS.map((l) => [l, { translation: LANGUAGES[l].resources }])),
  lng: detectLanguage(),
  fallbackLng: "en",
  supportedLngs: LANGS,
  // React escapes text children; values are never used as markup.
  interpolation: { escapeValue: false },
  returnNull: false,
  initAsync: false,
  react: { useSuspense: false },
})
setHtmlLang(i18n.language)
i18n.on("languageChanged", setHtmlLang)

/** Switches the console's language and remembers the choice in this browser. */
export function setLanguage(l: Lang) {
  try {
    localStorage.setItem(STORAGE_KEY, l)
  } catch {
    // storage disabled
  }
  void i18n.changeLanguage(l)
}

/** The active language. */
export function currentLang(): Lang {
  const l = i18n.resolvedLanguage ?? i18n.language
  return isLang(l) ? l : "en"
}

/** The active language, re-rendering on a change, and the setter. */
export function useLanguage(): [Lang, (l: Lang) => void] {
  const { i18n: inst } = useTranslation()
  const l = inst.resolvedLanguage ?? inst.language
  return [isLang(l) ? l : "en", setLanguage]
}

export default i18n
