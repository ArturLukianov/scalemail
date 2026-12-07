import * as React from "react"

// Sentences with React elements inside (a mono span, a badge, a link). The
// key is translated with a placeholder token for each element, then the
// string is cut at the tokens and the elements are put in. Values passed as
// elements are rendered as React children, so they are never parsed as
// markup, unlike <Trans>, which parses tags in the interpolated string.

const OPEN = ""
const CLOSE = ""
const TOKEN = /(\w+)/

/** The placeholder token for a slot, to pass as an interpolation value. */
export function slot(name: string): string {
  return `${OPEN}${name}${CLOSE}`
}

/** Splits a translated string at its slot tokens and puts the nodes in. */
export function rich(text: string, nodes: Record<string, React.ReactNode>): React.ReactNode {
  const parts = text.split(TOKEN)
  return parts.map((p, i) => (i % 2 ? <React.Fragment key={i}>{nodes[p]}</React.Fragment> : p))
}
