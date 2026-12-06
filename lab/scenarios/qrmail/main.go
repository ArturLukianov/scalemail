// Command qrmail writes a MIME message to standard output whose only link is
// inside a QR code in an attached PNG image, for the QR scenario of the lab.
package main

import (
	"bytes"
	"encoding/base64"
	"flag"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"os"
	"strings"
	"time"

	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"
)

func main() {
	from := flag.String("from", "IT Desk <it@evil.test>", "From header")
	to := flag.String("to", "alice@corp.test", "To header")
	subject := flag.String("subject", "Mailbox verification", "Subject header")
	url := flag.String("url", "", "URL to encode in the QR code")
	flag.Parse()
	if *url == "" {
		fmt.Fprintln(os.Stderr, "qrmail: -url is required")
		os.Exit(2)
	}
	img, err := qrPNG(*url)
	if err != nil {
		fmt.Fprintln(os.Stderr, "qrmail:", err)
		os.Exit(1)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMIME-Version: 1.0\r\n",
		*from, *to, *subject, time.Now().Format(time.RFC1123Z))
	b.WriteString("Content-Type: multipart/mixed; boundary=\"qrb\"\r\n\r\n")
	b.WriteString("--qrb\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n")
	b.WriteString("Your mailbox must be re-verified. Scan the attached code with your phone.\r\n\r\n")
	b.WriteString("--qrb\r\nContent-Type: image/png; name=\"verify.png\"\r\n")
	b.WriteString("Content-Disposition: attachment; filename=\"verify.png\"\r\nContent-Transfer-Encoding: base64\r\n\r\n")
	enc := base64.StdEncoding.EncodeToString(img)
	for len(enc) > 76 {
		b.WriteString(enc[:76] + "\r\n")
		enc = enc[76:]
	}
	b.WriteString(enc + "\r\n--qrb--\r\n")
	os.Stdout.WriteString(b.String())
}

// qrPNG renders text as a QR code with a quiet zone, as a PNG.
func qrPNG(text string) ([]byte, error) {
	bm, err := qrcode.NewQRCodeWriter().Encode(text, gozxing.BarcodeFormat_QR_CODE, 240, 240, nil)
	if err != nil {
		return nil, err
	}
	img := image.NewGray(image.Rect(0, 0, bm.GetWidth(), bm.GetHeight()))
	for y := range bm.GetHeight() {
		for x := range bm.GetWidth() {
			c := color.Gray{Y: 255}
			if bm.Get(x, y) {
				c = color.Gray{Y: 0}
			}
			img.SetGray(x, y, c)
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
