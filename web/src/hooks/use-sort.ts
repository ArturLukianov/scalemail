/** Sort state in the URL (?sort=key or ?sort=-key for descending). */
export function useSort<K extends string>(
  value: string | null,
  keys: readonly K[],
  fallback: `${"-" | ""}${K}`,
  set: (v: string) => void
) {
  const raw = value ?? fallback
  const dir = raw.startsWith("-") ? -1 : 1
  const k = raw.replace(/^-/, "")
  const fb = fallback.replace(/^-/, "") as K
  const sort: K = (keys as readonly string[]).includes(k) ? (k as K) : fb
  const by = (n: K) => set(sort === n ? (dir === 1 ? `-${n}` : n) : `-${n}`)
  return { sort, dir, by }
}
