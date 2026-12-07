// Applies the stored colour theme before the first paint, so a dark-theme
// user does not see a white flash. An external file and not an inline
// script because the gateway's Content-Security-Policy allows only 'self'.
// Mirrors src/components/theme.tsx.
;(function () {
  var t = "system"
  try {
    t = localStorage.getItem("scalemail-theme") || "system"
  } catch (e) {
    // storage disabled
  }
  var dark = t === "dark" || (t !== "light" && window.matchMedia("(prefers-color-scheme: dark)").matches)
  document.documentElement.classList.toggle("dark", dark)
})()
