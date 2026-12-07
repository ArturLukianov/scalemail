package mailaddr

import (
	"net/mail"
	"testing"
)

func TestLegacyCharsetDisplayNames(t *testing.T) {
	cases := []struct{ header, name string }{
		{"=?koi8-r?B?8NLJ18XU?= <it@corp.test>", "Привет"},
		{"=?windows-1251?B?z/Do4uXy?= <it@corp.test>", "Привет"},
		{"=?windows-1251?Q?=CF=F0=E8=E2=E5=F2?= <it@corp.test>", "Привет"},
		{"=?gb2312?B?xOO6ww==?= <it@corp.test>", "你好"},
		{"=?gb18030?B?xOO6ww==?= <it@corp.test>", "你好"},
		{"=?utf-8?B?0J/RgNC40LLQtdGC?= <it@corp.test>", "Привет"},
	}
	for _, c := range cases {
		list, err := ParseList(c.header)
		if err != nil || len(list) != 1 {
			t.Errorf("ParseList(%q): %v %v", c.header, list, err)
			continue
		}
		if list[0].Name != c.name || list[0].Address != "it@corp.test" {
			t.Errorf("ParseList(%q) = %q <%s>", c.header, list[0].Name, list[0].Address)
		}
	}
}

func TestNetMailRefusesLegacyCharsets(t *testing.T) {
	// The reason this package exists; if the standard library learns
	// these charsets, the package can go.
	if _, err := mail.ParseAddressList("=?koi8-r?B?8NLJ18XU?= <it@corp.test>"); err == nil {
		t.Skip("net/mail decodes koi8-r now")
	}
}

func TestDecodeHeader(t *testing.T) {
	if got := DecodeHeader("=?koi8-r?B?8NLJ18XU?= =?koi8-r?B?7cnS?="); got != "ПриветМир" {
		t.Errorf("DecodeHeader = %q", got)
	}
	if got := DecodeHeader("=?x-unknown?B?AAAA?="); got != "=?x-unknown?B?AAAA?=" {
		t.Errorf("unknown charset: %q", got)
	}
	if _, err := ParseList("=?x-unknown?B?AAAA?= <it@corp.test>"); err == nil {
		t.Error("an unknown charset should still fail to parse, as before")
	}
}
