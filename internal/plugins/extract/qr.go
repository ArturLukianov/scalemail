package extract

import (
	"bytes"
	"context"
	"encoding/base64"
	"image"
	_ "image/gif"  // register decoder
	_ "image/jpeg" // register decoder
	_ "image/png"  // register decoder
	"io"
	"strconv"
	"strings"

	"github.com/makiuchi-d/gozxing"
	multiqr "github.com/makiuchi-d/gozxing/multi/qrcode"
	"github.com/makiuchi-d/gozxing/qrcode"
	_ "golang.org/x/image/bmp"  // register decoder
	_ "golang.org/x/image/tiff" // register decoder
	_ "golang.org/x/image/webp" // register decoder

	"scalemail/internal/core"
)

// QR is the extract-qr plugin: QR codes in image attachments, inline images
// and data: images in HTML bodies. QR codes are used to move a phishing
// link out of the text, where filters look, onto a phone, where they do not.
type QR struct {
	lim Limits
}

func NewQR(lim Limits) *QR { return &QR{lim: lim.withDefaults()} }

func (p *QR) Info() core.PluginInfo {
	return core.PluginInfo{
		Name:        "extract-qr",
		Version:     "1.0.0",
		Description: "QR code payloads from images, with the URLs they carry",
		Rules:       rules(RuleLimitReached),
	}
}

const maxDataImages = 20

func (p *QR) Process(ctx context.Context, m *core.Message) (core.Delta, error) {
	var probs, mimeProbs problems
	c := &urlCollector{em: newEmitter(p.lim.MaxArtifactsPerType), hosts: map[string]bool{}}
	images := 0

	_, err := walk(ctx, m.Raw, p.lim, &mimeProbs, func(pt *part) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if pt.isBodyText() && pt.MediaType == "text/html" {
			src, _ := readText(pt, p.lim.MaxHTMLBytes, &mimeProbs)
			for i, data := range dataImages(src, p.lim.MaxImageBytes) {
				if err := ctx.Err(); err != nil {
					return err
				}
				images++
				p.decode(data, "body.inline", "html-image-"+pt.Path+"-"+strconv.Itoa(i+1), c, &probs)
			}
			return nil
		}
		if scanKindOf(pt, nil) == kindPDF {
			// A PDF that is only a QR code moves the link out of the
			// text twice: into a document, then into a picture.
			data, _ := readAtMost(pt.Body, p.lim.MaxScanBytes)
			if !bytes.HasPrefix(data, []byte("%PDF-")) {
				return nil
			}
			info := scanPDF(data, p.lim.MaxImageBytes, p.lim.MaxImagePixels)
			for i, jpg := range info.JPEGs {
				if err := ctx.Err(); err != nil {
					return err
				}
				images++
				p.decode(jpg, "attachment:"+pt.name(), pt.name()+"#image"+strconv.Itoa(i+1), c, &probs)
			}
			for _, img := range info.Images {
				if err := ctx.Err(); err != nil {
					return err
				}
				images++
				p.emitQR(decodeQRImage(img), "attachment:"+pt.name(), pt.name(), c)
			}
			return nil
		}
		if !strings.HasPrefix(pt.MediaType, "image/") && !imageExt(pt.Filename) {
			return nil
		}
		data, cut := readAtMost(pt.Body, int(p.lim.MaxImageBytes))
		if cut {
			probs.add(RuleLimitReached, "part %s: image larger than max_image_bytes=%d not decoded", pt.Path, p.lim.MaxImageBytes)
			return nil
		}
		images++
		loc := "attachment:" + pt.name()
		if pt.Disposition != "attachment" && pt.Filename == "" || pt.Disposition == "inline" {
			loc = "body.inline"
		}
		p.decode(data, loc, pt.name(), c, &probs)
		return nil
	})
	if err != nil {
		return core.Delta{}, err
	}
	c.em.report(&probs)
	return core.Delta{
		Artifacts: c.em.out,
		Findings:  probs.findings(),
		Metrics:   map[string]float64{"images": float64(images), "qr_codes": float64(c.em.counts[core.ArtifactQR])},
	}, nil
}

func imageExt(name string) bool {
	n := strings.ToLower(name)
	for _, ext := range []string{".png", ".jpg", ".jpeg", ".gif", ".bmp", ".tif", ".tiff", ".webp"} {
		if strings.HasSuffix(n, ext) {
			return true
		}
	}
	return false
}

func (p *QR) decode(data []byte, loc, name string, c *urlCollector, probs *problems) {
	cfg, _, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return
	}
	if cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width*cfg.Height > p.lim.MaxImagePixels ||
		cfg.Width > 1<<15 || cfg.Height > 1<<15 {
		probs.add(RuleLimitReached, "%s: %dx%d image over max_image_pixels=%d not decoded",
			sanitize(name, 80), cfg.Width, cfg.Height, p.lim.MaxImagePixels)
		return
	}
	p.emitQR(decodeQR(data), loc, name, c)
}

// emitQR turns decoded payloads into qr artifacts and the URLs they carry.
func (p *QR) emitQR(payloads []string, loc, name string, c *urlCollector) {
	for _, payload := range payloads {
		payload = sanitize(payload, maxURLLen)
		if payload == "" {
			continue
		}
		if !c.em.add(core.Artifact{Type: core.ArtifactQR, Value: payload, Location: loc}) {
			continue
		}
		u := scanText(payload, 5)
		if len(u.URLs) > 0 {
			attrs := map[string]string{}
			if u.URLs[0].Effective != "" {
				attrs["effective"] = u.URLs[0].Effective
			}
			c.url(u.URLs[0].Value, "qr:"+name, attrs)
		}
	}
}

// decodeQR returns the payloads of the QR codes in an image. The decoder is
// a large port of ZXing fed with attacker-supplied pixels; a panic in it
// must cost one image, not the gateway.
func decodeQR(data []byte) (out []string) {
	defer func() {
		if r := recover(); r != nil {
			out = nil
		}
	}()
	img, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return nil
	}
	return decodeQRImage(img)
}

// decodeQRImage is decodeQR for an image already decoded (raw PDF images).
func decodeQRImage(img image.Image) (out []string) {
	defer func() {
		if r := recover(); r != nil {
			out = nil
		}
	}()
	bmp, err := gozxing.NewBinaryBitmapFromImage(img)
	if err != nil {
		return nil
	}
	hints := map[gozxing.DecodeHintType]interface{}{gozxing.DecodeHintType_TRY_HARDER: true}
	if results, err := multiqr.NewQRCodeMultiReader().DecodeMultiple(bmp, hints); err == nil && len(results) > 0 {
		for _, r := range results {
			out = append(out, r.GetText())
		}
		return out
	}
	if r, err := qrcode.NewQRCodeReader().Decode(bmp, hints); err == nil {
		out = append(out, r.GetText())
	}
	return out
}

// dataImages finds base64 data: images in HTML img tags.
func dataImages(src string, maxBytes int64) [][]byte {
	var out [][]byte
	for _, l := range analyzeHTML(src, 1).Links {
		if len(out) >= maxDataImages {
			break
		}
		v := l.URL
		if len(v) < 11 || !strings.EqualFold(v[:11], "data:image/") {
			continue
		}
		meta, payload, ok := strings.Cut(v, ",")
		if !ok || !strings.HasSuffix(strings.ToLower(meta), ";base64") {
			continue
		}
		if int64(base64.StdEncoding.DecodedLen(len(payload))) > maxBytes {
			continue
		}
		data, err := io.ReadAll(base64.NewDecoder(base64.RawStdEncoding, &b64Filter{r: strings.NewReader(payload)}))
		if err != nil && len(data) == 0 {
			continue
		}
		out = append(out, data)
	}
	return out
}
