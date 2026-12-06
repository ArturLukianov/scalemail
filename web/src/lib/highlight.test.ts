import { defangText } from "@/lib/defang"
import { defangChars, findOccurrences, segment } from "@/lib/highlight"

const pieces = (text: string, segs: ReturnType<typeof segment>) =>
  segs.map((s) => [text.slice(s.start, s.end), s.keys.join(",")])

describe("findOccurrences", () => {
  it("finds every occurrence, case-insensitive, overlapping ones too", () => {
    const occ = findOccurrences("aaaa AAA", [{ key: "f", text: "aaa" }])
    expect(occ.map((o) => o.start)).toEqual([0, 1, 5])
  })

  it("treats regex metacharacters literally", () => {
    const text = "see http://x.test/a?b=(1)+[2]*$ and http://xatest/a?b=11"
    const occ = findOccurrences(text, [{ key: "f", text: "http://x.test/a?b=(1)+[2]*$" }])
    expect(occ).toEqual([{ start: 4, end: 31, key: "f" }])
  })

  it("ignores needles that are too short or empty", () => {
    expect(findOccurrences("a.b a.b", [{ key: "f", text: "a." }, { key: "g", text: "" }])).toEqual([])
  })
})

describe("segment", () => {
  it("splits nested matches into flat pieces", () => {
    const text = "pay at evil.test/login now"
    const occ = findOccurrences(text, [
      { key: "url", text: "evil.test/login" },
      { key: "dom", text: "evil.test" },
    ])
    expect(pieces(text, segment(text, occ))).toEqual([
      ["pay at ", ""],
      ["evil.test", "dom,url"],
      ["/login", "url"],
      [" now", ""],
    ])
  })

  it("splits partly overlapping matches", () => {
    const text = "xxABCDEyy"
    const occ = findOccurrences(text, [
      { key: "a", text: "ABCD" },
      { key: "b", text: "CDE" },
    ])
    expect(pieces(text, segment(text, occ))).toEqual([
      ["xx", ""],
      ["AB", "a"],
      ["CD", "a,b"],
      ["E", "b"],
      ["yy", ""],
    ])
  })

  it("covers the whole text exactly once", () => {
    const text = "<script>alert(1)</script> <img src=x onerror=alert(1)>"
    const occ = findOccurrences(text, [
      { key: "a", text: "<script>" },
      { key: "b", text: "alert(1)" },
      { key: "c", text: "script>alert" },
    ])
    const segs = segment(text, occ)
    expect(segs.map((s) => text.slice(s.start, s.end)).join("")).toBe(text)
    for (let i = 1; i < segs.length; i++) expect(segs[i].start).toBe(segs[i - 1].end)
  })
})

describe("defangChars", () => {
  const samples = [
    "plain text without links",
    "Pay now at https://evil.test/pay?id=1.2 or HTTP://WWW.Evil.Test:8080/x.y",
    "www.evil.test/login and ftp://files.evil.test and wss://a.b.c",
    "already hxxps://evil[.]test and https://evil[.]test/a.b",
    "<script>location='https://evil.test/'</script>",
  ]
  it.each(samples)("joins to defangText: %s", (s) => {
    expect(defangChars(s).join("")).toBe(defangText(s))
    expect(defangChars(s)).toHaveLength(s.length)
  })

  it("defangs a URL that a highlight cuts in two", () => {
    const text = "go to https://evil.test/pay now"
    const chars = defangChars(text)
    const cut = text.indexOf("evil")
    expect(chars.slice(0, cut).join("")).toBe("go to hxxps://")
    expect(chars.slice(cut).join("")).toBe("evil[.]test/pay now")
  })
})
