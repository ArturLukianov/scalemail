import "i18next"

import type en from "./locales/en"

// Typed keys: t("no.such.key") and a missing {{variable}} are type errors.
declare module "i18next" {
  interface CustomTypeOptions {
    defaultNS: "translation"
    resources: { translation: typeof en }
    returnNull: false
  }
}
