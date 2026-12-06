// Defanging makes indicators from a message impossible to open by accident:
// no browser, mail client or chat tool turns "hxxps://evil[.]test" into a
// link. The UI never makes message content clickable in the first place;
// this is for the operator who copies text into a ticket or a chat.

const SCHEMES: Record<string, string> = {
  http: "hxxp",
  https: "hxxps",
  ftp: "fxp",
  ftps: "fxps",
  ws: "wx",
  wss: "wxs",
}

/** "evil.test" -> "evil[.]test". Already defanged dots stay as they are. */
export function defangDomain(host: string): string {
  return host.replace(/\[\.\]/g, ".").replace(/\./g, "[.]")
}

/** "https://evil.test/a.b" -> "hxxps://evil[.]test/a.b": scheme and host only. */
export function defangUrl(url: string): string {
  // No dot in the scheme, so that "www.evil.test:8080/" is read as a host.
  const m = /^([a-z][a-z0-9+-]*):(\/\/)?([^/?#\s]*)(.*)$/is.exec(url)
  if (!m) {
    // No scheme: treat what comes before the first / ? # as the host.
    const i = url.search(/[/?#]/)
    return i < 0 ? defangDomain(url) : defangDomain(url.slice(0, i)) + url.slice(i)
  }
  const [, scheme, slashes = "", authority, rest] = m
  const s = SCHEMES[scheme.toLowerCase()] ?? scheme
  if (!slashes && !SCHEMES[scheme.toLowerCase()]) {
    // mailto:, data:, javascript: ... have no authority; mark the scheme so
    // that nothing auto-links it and leave the rest readable.
    return `${scheme}[:]${defangDomain(authority)}${rest}`
  }
  return `${s}:${slashes}${defangDomain(authority)}${rest}`
}

// Scheme-qualified URLs and www. hosts inside free text.
const URL_IN_TEXT = /\b(?:(?:https?|ftps?|wss?):\/\/|www\.)[^\s<>"'`]+/gi

/** Defangs every URL found in a block of text (headers, evidence, body). */
export function defangText(text: string): string {
  return text.replace(URL_IN_TEXT, (u) => defangUrl(u))
}

/** True if text contains something defangText would change. */
export function containsUrl(text: string): boolean {
  URL_IN_TEXT.lastIndex = 0
  const r = URL_IN_TEXT.test(text)
  URL_IN_TEXT.lastIndex = 0
  return r
}
