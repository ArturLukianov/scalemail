package auth

import (
	"net/mail"
	"reflect"
	"testing"
)

// TestParseFromLegacyCharsets: a display name in KOI8-R, windows-1251 or
// GB2312 is ordinary Russian or Chinese mail, not a malformed From header.
func TestParseFromLegacyCharsets(t *testing.T) {
	for _, from := range []string{
		"=?koi8-r?B?8NLJ18XU?= <it@corp.test>",
		"=?windows-1251?Q?=CF=F0=E8=E2=E5=F2?= <it@corp.test>",
		"=?gb2312?B?xOO6ww==?= <it@corp.test>",
	} {
		got := parseFrom(mail.Header{"From": {from}})
		if got.malformed != "" || !reflect.DeepEqual(got.domains, []string{"corp.test"}) {
			t.Errorf("%s: %+v", from, got)
		}
	}
	if got := parseFrom(mail.Header{"From": {"=?x-unknown?B?AAAA?= <it@corp.test>"}}); got.malformed == "" {
		t.Errorf("an unknown charset still does not parse: %+v", got)
	}
}
