// Finding highlights inside attacker-controlled text (headers, body).
//
// Everything here works on plain strings and returns offsets; the caller
// renders each piece as a React text child. Nothing is ever turned into
// markup, and matching uses indexOf, never a RegExp built from message data,
// so metacharacters in an artifact value mean nothing.

export interface Needle {
  /** Which finding this needle belongs to. */
  key: string
  text: string
}

export interface Occurrence {
  start: number
  end: number
  key: string
}

export interface Segment {
  start: number
  end: number
  /** Findings whose needles cover this piece, empty for plain text. */
  keys: string[]
}

/** Needles shorter than this would light up half the body. */
export const MIN_NEEDLE = 3
const MAX_PER_NEEDLE = 200

/**
 * Every occurrence of every needle, case-insensitive where lowercasing keeps
 * the string length (so that offsets stay valid), exact otherwise.
 * Overlapping occurrences, also of the same needle, are all reported.
 */
export function findOccurrences(text: string, needles: Needle[]): Occurrence[] {
  const out: Occurrence[] = []
  if (!text) return out
  const lower = text.toLowerCase()
  const folded = lower.length === text.length
  const seen = new Set<string>()
  for (const n of needles) {
    if (!n.text || n.text.length < MIN_NEEDLE) continue
    const id = `${n.key}\u0000${n.text}`
    if (seen.has(id)) continue
    seen.add(id)
    const nl = n.text.toLowerCase()
    const useFold = folded && nl.length === n.text.length
    const hay = useFold ? lower : text
    const needle = useFold ? nl : n.text
    let from = 0
    for (let count = 0; count < MAX_PER_NEEDLE; count++) {
      const i = hay.indexOf(needle, from)
      if (i < 0) break
      out.push({ start: i, end: i + needle.length, key: n.key })
      from = i + 1
    }
  }
  return out
}

/**
 * Cuts text into consecutive pieces at every occurrence boundary. Each piece
 * lists the findings covering all of it, so nested and overlapping matches
 * come out as flat, non-overlapping spans.
 */
export function segment(text: string, occ: Occurrence[]): Segment[] {
  if (!text) return []
  if (!occ.length) return [{ start: 0, end: text.length, keys: [] }]
  const cuts = new Set<number>([0, text.length])
  for (const o of occ) {
    cuts.add(o.start)
    cuts.add(o.end)
  }
  const points = [...cuts].sort((a, b) => a - b)
  const segs: Segment[] = []
  for (let i = 0; i + 1 < points.length; i++) {
    const a = points[i]
    const b = points[i + 1]
    if (a === b) continue
    const keys = [...new Set(occ.filter((o) => o.start <= a && o.end >= b).map((o) => o.key))].sort()
    const last = segs[segs.length - 1]
    if (last && last.end === a && last.keys.join("\u0000") === keys.join("\u0000")) last.end = b
    else segs.push({ start: a, end: b, keys })
  }
  return segs
}

// ---- defanging that keeps offsets ------------------------------------------

const SCHEMES: Record<string, string> = {
  http: "hxxp",
  https: "hxxps",
  ftp: "fxp",
  ftps: "fxps",
  ws: "wx",
  wss: "wxs",
}

// Must match lib/defang.ts; a test checks that both give the same text.
const URL_IN_TEXT = /\b(?:(?:https?|ftps?|wss?):\/\/|www\.)[^\s<>"'`]+/gi

function defangHostInto(out: string[], text: string, from: number, to: number) {
  for (let j = from; j < to; j++) {
    if (text[j] === "[" && text[j + 1] === "." && text[j + 2] === "]" && j + 2 < to) {
      out[j] = ""
      out[j + 1] = "[.]"
      out[j + 2] = ""
      j += 2
    } else if (text[j] === ".") {
      out[j] = "[.]"
    }
  }
}

/**
 * What each UTF-16 unit of text looks like after defangText: joining the
 * whole array gives defangText(text), joining a slice gives the defanged
 * form of that slice. This lets a highlight cut through a URL and still
 * show it defanged.
 */
export function defangChars(text: string): string[] {
  const out = text.split("")
  URL_IN_TEXT.lastIndex = 0
  for (let m = URL_IN_TEXT.exec(text); m; m = URL_IN_TEXT.exec(text)) {
    const s = m.index
    const u = m[0]
    const sm = /^([a-z][a-z0-9+-]*):(\/\/)?([^/?#\s]*)/is.exec(u)
    if (sm) {
      const scheme = sm[1]
      const repl = SCHEMES[scheme.toLowerCase()]
      if (repl) for (let j = 0; j < scheme.length; j++) out[s + j] = repl[j]
      const authStart = s + scheme.length + 1 + (sm[2] ? 2 : 0)
      defangHostInto(out, text, authStart, authStart + sm[3].length)
    } else {
      const i = u.search(/[/?#]/)
      defangHostInto(out, text, s, s + (i < 0 ? u.length : i))
    }
  }
  URL_IN_TEXT.lastIndex = 0
  return out
}
