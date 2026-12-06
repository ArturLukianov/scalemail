import type { Disposition, Severity } from "@/api/client"

// One tone per status, so that a colour means the same thing on every page.
// The class names are written out in full for Tailwind's scanner.

export type Tone = "red" | "orange" | "amber" | "green" | "blue" | "purple" | "gray"

/** Chip colours: tinted background, saturated text. */
export const TONE: Record<Tone, string> = {
  red: "bg-tone-red-bg text-tone-red",
  orange: "bg-tone-orange-bg text-tone-orange",
  amber: "bg-tone-amber-bg text-tone-amber",
  green: "bg-tone-green-bg text-tone-green",
  blue: "bg-tone-blue-bg text-tone-blue",
  purple: "bg-tone-purple-bg text-tone-purple",
  gray: "bg-tone-gray-bg text-tone-gray",
}

export const TONE_TEXT: Record<Tone, string> = {
  red: "text-tone-red",
  orange: "text-tone-orange",
  amber: "text-tone-amber",
  green: "text-tone-green",
  blue: "text-tone-blue",
  purple: "text-tone-purple",
  gray: "text-tone-gray",
}

/** Solid fills: dots, bars, the edge of a highlighted row. */
export const TONE_FILL: Record<Tone, string> = {
  red: "bg-tone-red",
  orange: "bg-tone-orange",
  amber: "bg-tone-amber",
  green: "bg-tone-green",
  blue: "bg-tone-blue",
  purple: "bg-tone-purple",
  gray: "bg-tone-gray",
}

export const DISP_TONE: Record<Disposition, Tone> = {
  accept: "green",
  tag: "amber",
  quarantine: "orange",
  reject: "red",
  tempfail: "blue",
}

/** As in common severity scales: critical violet, high red, medium orange, low blue. */
export const SEV_TONE: Record<Severity, Tone> = {
  info: "gray",
  notice: "blue",
  warning: "orange",
  error: "red",
  critical: "purple",
}
