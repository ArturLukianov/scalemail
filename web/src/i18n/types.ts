import type en from "./locales/en"

/** CLDR plural categories, as Intl.PluralRules names them. */
export type PluralCategory = "zero" | "one" | "two" | "few" | "many" | "other"

/**
 * The shape every translation must have: the English resource's keys with
 * string values, except that each plural key (English "x_one" and "x_other")
 * becomes one key per plural category of the language ("x_one", "x_few",
 * "x_many", "x_other" for Russian). A missing or extra key is a type error.
 */
export type Translation<C extends PluralCategory, T = typeof en> = {
  -readonly [K in keyof T as K extends `${string}_one`
    ? never
    : K extends `${infer B}_other`
      ? `${B}_${C}`
      : K]: T[K] extends string ? string : Translation<C, T[K]>
}
