import { addressProblem, clean, cleanLine, domainProblem, EMPTY_CONTEXT, prune, sameContext, validate } from "./org-context"

const limits = {
  max_bytes: 16384,
  name_runes: 200,
  domains: 50,
  domain_bytes: 253,
  people: 50,
  partners: 50,
  services: 30,
  entry_name_runes: 100,
  role_runes: 100,
  address_bytes: 254,
  entry_domains: 10,
  note_runes: 300,
  procedures: 20,
  topic_runes: 100,
  procedure_runes: 2000,
  notes_runes: 2000,
  trusted_domains: 50,
}

describe("org context validation (mirrors internal/orgctx)", () => {
  it("cleans text like the server", () => {
    expect(cleanLine("  Corp ‮  Test​ ")).toBe("Corp Test")
    const c = clean({ ...EMPTY_CONTEXT, notes: "a  \r\n\r\n\r\n\u0007b  ", domains: ["Corp.TEST."] })
    expect(c.notes).toBe("a\n\nb")
    expect(c.domains).toEqual(["corp.test"])
  })

  it("checks domains", () => {
    expect(domainProblem("corp.test")).toBeNull()
    expect(domainProblem("münchen.test")).toBeNull()
    expect(domainProblem("192.0.2.1")).toMatch(/IP address/)
    expect(domainProblem("localhost")).toMatch(/two labels/)
    expect(domainProblem("https://corp.test/")).toMatch(/not a domain name/)
    expect(domainProblem("a_b.test")).toMatch(/not a valid/)
    expect(domainProblem("x.123")).toMatch(/numeric/)
  })

  it("checks addresses", () => {
    expect(addressProblem("alice@corp.test")).toBeNull()
    expect(addressProblem("")).toBeNull()
    expect(addressProblem("Alice <alice@corp.test>")).toMatch(/not an e-mail address/)
    expect(addressProblem("alice@192.0.2.1")).toMatch(/domain/)
  })

  it("reports problems with the server's field paths, skipping blank rows", () => {
    const draft = {
      ...EMPTY_CONTEXT,
      people: [
        { name: "", address: "", role: "" },
        { name: "", address: "nope", role: "CEO" },
      ],
      partners: [{ name: "P", domains: [] }],
      procedures: [{ topic: "T", text: "x".repeat(2001) }],
    }
    const fields = validate(draft, limits).map((p) => p.field)
    expect(fields).toEqual(["people[1].address", "people[1].name", "partners[0].domains", "procedures[0].text"])
  })

  it("compares without blank rows and white space", () => {
    const a = { ...EMPTY_CONTEXT, name: "Corp" }
    expect(sameContext(a, { ...a, name: " Corp ", people: [{ name: "", address: "", role: "" }] })).toBe(true)
    expect(sameContext(a, { ...a, name: "Corp2" })).toBe(false)
    expect(prune({ ...a, procedures: [{ topic: "", text: "" }] }).procedures).toEqual([])
  })

  it("bounds the whole value", () => {
    const big = {
      ...EMPTY_CONTEXT,
      procedures: Array.from({ length: 10 }, () => ({ topic: "t", text: "x".repeat(1900) })),
    }
    expect(validate(big, limits).map((p) => p.field)).toEqual(["context"])
  })
})
