// Package extract holds the built-in extractor plugins: extract-mime,
// extract-urls and extract-qr. They take data out of the raw message once so
// that analyzers work on artifacts and never parse MIME themselves.
package extract

import (
	"fmt"

	"scalemail/internal/core"
	"scalemail/internal/plugins"
)

func init() {
	plugins.Register("extract-mime", func(decode func(any) error) (core.Plugin, error) {
		lim, err := decodeLimits(decode)
		if err != nil {
			return nil, err
		}
		return NewMIME(lim), nil
	})
	plugins.Register("extract-urls", func(decode func(any) error) (core.Plugin, error) {
		lim, err := decodeLimits(decode)
		if err != nil {
			return nil, err
		}
		return NewURLs(lim), nil
	})
	plugins.Register("extract-qr", func(decode func(any) error) (core.Plugin, error) {
		lim, err := decodeLimits(decode)
		if err != nil {
			return nil, err
		}
		return NewQR(lim), nil
	})
}

// Limits bound the work done on one message. Every value is attacker
// influenced, so each has a safe default and zero means "use the default".
// The same settings block is accepted by all extractor plugins; each uses
// the fields that apply to it.
type Limits struct {
	// MaxDepth is how deep multipart and message/rfc822 parts may nest.
	MaxDepth int `yaml:"max_depth"`
	// MaxParts is the number of MIME parts examined.
	MaxParts int `yaml:"max_parts"`
	// MaxArtifactsPerType caps the artifacts of one type a plugin returns.
	MaxArtifactsPerType int `yaml:"max_artifacts_per_type"`
	// MaxTextBytes caps the decoded text of one body part (text artifacts).
	MaxTextBytes int `yaml:"max_text_bytes"`
	// MaxHTMLBytes caps the HTML source read from one part before it is
	// reduced to text; markup makes it larger than the text it carries.
	MaxHTMLBytes int `yaml:"max_html_bytes"`
	// MaxAttachmentBytes is the largest attachment that is hashed. Larger
	// ones are still reported, with their size, but without a hash.
	MaxAttachmentBytes int64 `yaml:"max_attachment_bytes"`
	// MaxHeaderBytes caps one header block.
	MaxHeaderBytes int64 `yaml:"max_header_bytes"`
	// MaxImageBytes and MaxImagePixels bound the images extract-qr decodes.
	MaxImageBytes  int64 `yaml:"max_image_bytes"`
	MaxImagePixels int   `yaml:"max_image_pixels"`
	// MaxScanBytes is how much of one HTML, SVG, ZIP or PDF attachment is
	// kept in memory for static inspection (scripts, archive members, PDF
	// links). The rest is still hashed.
	MaxScanBytes int `yaml:"max_scan_bytes"`
}

func DefaultLimits() Limits {
	return Limits{
		MaxDepth:            10,
		MaxParts:            250,
		MaxArtifactsPerType: 200,
		MaxTextBytes:        256 << 10, // the conventions table caps text at 256 KiB
		MaxHTMLBytes:        2 << 20,
		MaxAttachmentBytes:  32 << 20,
		MaxHeaderBytes:      1 << 20,
		MaxImageBytes:       5 << 20,
		MaxImagePixels:      4 << 20, // QR decoding time grows with the pixel count
		MaxScanBytes:        8 << 20, // smuggling pages carry their payload, often megabytes, before the script
	}
}

// withDefaults replaces zero values by the defaults.
func (l Limits) withDefaults() Limits {
	d := DefaultLimits()
	if l.MaxDepth == 0 {
		l.MaxDepth = d.MaxDepth
	}
	if l.MaxParts == 0 {
		l.MaxParts = d.MaxParts
	}
	if l.MaxArtifactsPerType == 0 {
		l.MaxArtifactsPerType = d.MaxArtifactsPerType
	}
	if l.MaxTextBytes == 0 {
		l.MaxTextBytes = d.MaxTextBytes
	}
	if l.MaxHTMLBytes == 0 {
		l.MaxHTMLBytes = d.MaxHTMLBytes
	}
	if l.MaxAttachmentBytes == 0 {
		l.MaxAttachmentBytes = d.MaxAttachmentBytes
	}
	if l.MaxHeaderBytes == 0 {
		l.MaxHeaderBytes = d.MaxHeaderBytes
	}
	if l.MaxImageBytes == 0 {
		l.MaxImageBytes = d.MaxImageBytes
	}
	if l.MaxImagePixels == 0 {
		l.MaxImagePixels = d.MaxImagePixels
	}
	if l.MaxScanBytes == 0 {
		l.MaxScanBytes = d.MaxScanBytes
	}
	return l
}

func (l Limits) validate() error {
	if l.MaxDepth < 0 || l.MaxParts < 0 || l.MaxArtifactsPerType < 0 || l.MaxTextBytes < 0 ||
		l.MaxHTMLBytes < 0 || l.MaxAttachmentBytes < 0 || l.MaxHeaderBytes < 0 ||
		l.MaxImageBytes < 0 || l.MaxImagePixels < 0 || l.MaxScanBytes < 0 {
		return fmt.Errorf("extract: limits must not be negative")
	}
	return nil
}

func decodeLimits(decode func(any) error) (Limits, error) {
	var l Limits
	if err := decode(&l); err != nil {
		return Limits{}, fmt.Errorf("extract: settings: %w", err)
	}
	if err := l.validate(); err != nil {
		return Limits{}, err
	}
	return l.withDefaults(), nil
}
