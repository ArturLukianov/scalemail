// Command labsend is a lab helper for the DKIM smoke checks. It runs inside
// the lab's partner container (lab/smoke.sh copies it there).
//
//	labsend sign -key K -domain D -selector S -from F -to T -subject S
//	    writes a DKIM-signed message to stdout, for "swaks --data -".
//	labsend verify -domain D < message
//	    verifies the DKIM signatures of a message with the system DNS and
//	    exits 0 only if a signature by D verifies.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"github.com/emersion/go-msgauth/dkim"

	"scalemail/internal/plugins/dkimsign"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "sign":
		err = sign(os.Args[2:])
	case "verify":
		err = verify(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "labsend:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: labsend sign -key FILE -domain D -selector S -from ADDR -to ADDR [-subject S]\n       labsend verify -domain D < message")
	os.Exit(2)
}

func sign(args []string) error {
	fs := flag.NewFlagSet("sign", flag.ExitOnError)
	keyFile := fs.String("key", "", "PEM private key")
	domain := fs.String("domain", "", "signing domain (d=)")
	selector := fs.String("selector", "lab", "selector (s=)")
	from := fs.String("from", "", "From address")
	to := fs.String("to", "", "To address")
	subject := fs.String("subject", "labsend", "Subject")
	fs.Parse(args)
	if *keyFile == "" || *domain == "" || *from == "" || *to == "" {
		return fmt.Errorf("sign: -key, -domain, -from and -to are required")
	}
	data, err := os.ReadFile(*keyFile)
	if err != nil {
		return err
	}
	key, err := dkimsign.ParseKey(data)
	if err != nil {
		return err
	}
	id := make([]byte, 8)
	rand.Read(id)
	msg := strings.Join([]string{
		"From: " + *from,
		"To: " + *to,
		"Subject: " + *subject,
		"Date: " + time.Now().Format(time.RFC1123Z),
		"Message-ID: <" + hex.EncodeToString(id) + "@" + *domain + ">",
		"MIME-Version: 1.0",
		"Content-Type: text/plain; charset=utf-8",
		"",
		"This message is signed by " + *domain + " (selector " + *selector + ").",
		"",
	}, "\r\n")
	var out bytes.Buffer
	err = dkim.Sign(&out, strings.NewReader(msg), &dkim.SignOptions{
		Domain:                 *domain,
		Selector:               *selector,
		Signer:                 key,
		HeaderCanonicalization: dkim.CanonicalizationRelaxed,
		BodyCanonicalization:   dkim.CanonicalizationRelaxed,
		HeaderKeys:             []string{"From", "To", "Subject", "Date", "Message-ID", "MIME-Version", "Content-Type"},
	})
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(out.Bytes())
	return err
}

func verify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	domain := fs.String("domain", "", "the signing domain that must verify")
	fs.Parse(args)
	if *domain == "" {
		return fmt.Errorf("verify: -domain is required")
	}
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 64<<20))
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		return fmt.Errorf("verify: empty message on stdin")
	}
	r := &net.Resolver{PreferGo: true}
	verifs, err := dkim.VerifyWithOptions(bytes.NewReader(raw), &dkim.VerifyOptions{
		LookupTXT: func(name string) ([]string, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			return r.LookupTXT(ctx, name)
		},
	})
	if err != nil {
		return fmt.Errorf("verify: %w", err)
	}
	ok := false
	for _, v := range verifs {
		res := "pass"
		if v.Err != nil {
			res = "fail: " + v.Err.Error()
		} else if strings.EqualFold(v.Domain, *domain) {
			ok = true
		}
		fmt.Printf("dkim d=%s %s\n", v.Domain, res)
	}
	if !ok {
		return fmt.Errorf("verify: no valid signature by %s among %d", *domain, len(verifs))
	}
	return nil
}
