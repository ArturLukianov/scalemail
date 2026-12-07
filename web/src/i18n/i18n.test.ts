import i18n, { LANGS, LANGUAGES } from "@/i18n"
import en from "@/i18n/locales/en"

type Tree = { [k: string]: string | Tree }

function flatten(t: Tree, prefix = ""): Map<string, string> {
  const out = new Map<string, string>()
  for (const [k, v] of Object.entries(t)) {
    const key = prefix ? `${prefix}.${k}` : k
    if (typeof v === "string") out.set(key, v)
    else for (const [kk, vv] of flatten(v, key)) out.set(kk, vv)
  }
  return out
}

const PLURAL = /^(.*)_(zero|one|two|few|many|other)$/
const vars = (s: string) => new Set([...s.matchAll(/\{\{\s*(\w+)/g)].map((m) => m[1]))

/** The keys a language must have: English's, with each plural in the language's own forms. */
function expectedKeys(lang: string): Set<string> {
  const cats = new Intl.PluralRules(lang).resolvedOptions().pluralCategories
  const out = new Set<string>()
  for (const k of flatten(en as unknown as Tree).keys()) {
    const m = PLURAL.exec(k)
    if (!m) out.add(k)
    else for (const c of cats) out.add(`${m[1]}_${c}`)
  }
  return out
}

describe("resources", () => {
  const english = flatten(en as unknown as Tree)

  it.each(LANGS)("%s has exactly the English keys, in its own plural forms", (lang) => {
    const keys = new Set(flatten(LANGUAGES[lang].resources as unknown as Tree).keys())
    const want = expectedKeys(lang)
    expect([...want].filter((k) => !keys.has(k))).toEqual([])
    expect([...keys].filter((k) => !want.has(k))).toEqual([])
  })

  it.each(LANGS)("%s has no empty values and no long dashes", (lang) => {
    for (const [k, v] of flatten(LANGUAGES[lang].resources as unknown as Tree)) {
      expect(v.trim(), k).not.toBe("")
      expect(v, k).not.toMatch(/[\u2013\u2014]/)
    }
  })

  it.each(LANGS.filter((l) => l !== "en"))("%s uses the same interpolation values as English", (lang) => {
    for (const [k, v] of flatten(LANGUAGES[lang].resources as unknown as Tree)) {
      // Plural forms compare with English's "other": English "one" may leave out
      // the count ("the recipient"), but Russian "one" also covers 21, 31...
      const m = PLURAL.exec(k)
      const source = m ? english.get(`${m[1]}_other`) : english.get(k)
      expect([...vars(v)].sort(), k).toEqual([...vars(source ?? "")].sort())
    }
  })

  it("has about 700 keys", () => {
    expect(english.size).toBeGreaterThan(600)
  })
})

describe("Russian plurals", () => {
  const t = i18n.getFixedT("ru")

  it.each([
    [1, "1 кампания"],
    [2, "2 кампании"],
    [5, "5 кампаний"],
    [21, "21 кампания"],
  ])("%i campaigns", (n, want) => {
    expect(t("campaigns.count", { count: n })).toBe(want)
  })

  it.each([
    [1, "1 письмо"],
    [2, "2 письма"],
    [5, "5 писем"],
    [21, "21 письмо"],
  ])("%i messages", (n, want) => {
    expect(t("campaignText.messages", { count: n })).toBe(want)
  })

  it("formats numbers in the Russian way", () => {
    expect(t("campaigns.count", { count: 12000 })).toBe("12 000 кампаний")
  })
})

describe("types", () => {
  it("refuses a key English does not have", () => {
    // @ts-expect-error: a missing key is a type error
    expect(i18n.t("nav.noSuchKey")).toBe("nav.noSuchKey")
    // @ts-expect-error: so is a missing interpolation value
    expect(i18n.t("users.added")).toBe("User {{name}} added.")
  })
})
