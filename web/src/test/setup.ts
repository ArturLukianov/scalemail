import "@testing-library/jest-dom/vitest"

import i18n from "@/i18n"

// Tests read the English texts, whatever the machine's language.
beforeEach(async () => {
  localStorage.removeItem("scalemail-lang")
  if (i18n.language !== "en") await i18n.changeLanguage("en")
})
