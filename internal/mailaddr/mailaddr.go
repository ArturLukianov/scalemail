// Package mailaddr parses address headers and decodes RFC 2047 encoded
// words with every charset the extractor knows, not only the UTF-8,
// US-ASCII and ISO-8859-1 that net/mail and mime decode on their own.
//
// Without it, a From header such as
//
//	=?koi8-r?B?8NLJ18XU?= <it@corp.test>
//
// does not parse at all with net/mail ("charset not supported"), which made
// the auth plugin report the From header as malformed (and DMARC
// unevaluable) for ordinary Russian or Chinese mail whose client encodes
// display names in KOI8-R, windows-1251 or GB2312.
package mailaddr

import (
	"mime"
	"net/mail"

	"github.com/emersion/go-message/charset"
)

// WordDecoder decodes encoded words in any charset of the htmlindex (and
// the aliases go-message adds).
var WordDecoder = &mime.WordDecoder{CharsetReader: charset.Reader}

var parser = &mail.AddressParser{WordDecoder: WordDecoder}

// ParseList is mail.ParseAddressList with WordDecoder.
func ParseList(s string) ([]*mail.Address, error) { return parser.ParseList(s) }

// Parse is mail.ParseAddress with WordDecoder.
func Parse(s string) (*mail.Address, error) { return parser.Parse(s) }

// DecodeHeader decodes the encoded words of a header value; on an error it
// returns the value unchanged.
func DecodeHeader(s string) string {
	if d, err := WordDecoder.DecodeHeader(s); err == nil {
		return d
	}
	return s
}
