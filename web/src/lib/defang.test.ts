import { containsUrl, defangDomain, defangText, defangUrl } from "./defang"

describe("defangUrl", () => {
  it.each([
    ["https://evil.test", "hxxps://evil[.]test"],
    ["http://evil.test/login.php?u=1", "hxxp://evil[.]test/login.php?u=1"],
    ["HTTPS://Evil.Test:8443/a", "hxxps://Evil[.]Test:8443/a"],
    ["https://user@evil.test/", "hxxps://user@evil[.]test/"],
    ["http://10.0.0.1/x", "hxxp://10[.]0[.]0[.]1/x"],
    ["ftp://files.evil.test/a.exe", "fxp://files[.]evil[.]test/a.exe"],
    ["evil.test/path.html", "evil[.]test/path.html"],
    ["www.evil.test:8080/x", "www[.]evil[.]test:8080/x"],
    ["hxxps://evil[.]test", "hxxps://evil[.]test"],
    ["javascript:alert(1)", "javascript[:]alert(1)"],
    ["mailto:a@evil.test", "mailto[:]a@evil[.]test"],
  ])("%s", (input, want) => {
    expect(defangUrl(input)).toBe(want)
  })
})

describe("defangDomain", () => {
  it("brackets every dot once", () => {
    expect(defangDomain("a.b.evil.test")).toBe("a[.]b[.]evil[.]test")
    expect(defangDomain("evil[.]test")).toBe("evil[.]test")
  })
})

describe("defangText", () => {
  it("defangs URLs inside text and leaves the rest", () => {
    expect(defangText('click https://evil.test/a and "http://x.test"; mail me at a@b.test')).toBe(
      'click hxxps://evil[.]test/a and "hxxp://x[.]test"; mail me at a@b.test'
    )
    expect(defangText("see www.evil.test now")).toBe("see www[.]evil[.]test now")
  })

  it("reports whether there is a URL", () => {
    expect(containsUrl("nothing here")).toBe(false)
    expect(containsUrl("go to https://evil.test")).toBe(true)
    expect(containsUrl("go to https://evil.test")).toBe(true)
  })
})
