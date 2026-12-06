package feeds

import (
	"strings"

	"golang.org/x/net/publicsuffix"
)

// sharedHosting lists domains under which unrelated people host their own
// pages. A feed entry for one page there says nothing about the others, so
// these names never match as domains, neither exactly nor as a parent. Most
// of them are also in the private section of the Public Suffix List, which
// already stops the parent walk; the list covers the ones that are not and
// hosts that serve many customers under one name (docs.google.com).
var sharedHosting = []string{
	// static sites and app platforms
	"github.io", "githubusercontent.com", "gitlab.io", "pages.dev", "workers.dev",
	"netlify.app", "vercel.app", "herokuapp.com", "glitch.me", "replit.app", "repl.co",
	"onrender.com", "fly.dev", "web.app", "firebaseapp.com", "appspot.com",
	"azurewebsites.net", "azurestaticapps.net", "cloudfront.net", "amplifyapp.com",
	"ngrok.io", "ngrok-free.app", "trycloudflare.com", "surge.sh", "codeberg.page",
	// site builders and blogs
	"blogspot.com", "wordpress.com", "wixsite.com", "weebly.com", "webflow.io",
	"square.site", "godaddysites.com", "carrd.co", "notion.site", "tilda.ws",
	"framer.website", "framer.app", "gitbook.io", "sites.google.com",
	// file and document sharing
	"docs.google.com", "drive.google.com", "forms.gle", "storage.googleapis.com",
	"googleapis.com", "s3.amazonaws.com", "amazonaws.com", "blob.core.windows.net",
	"web.core.windows.net", "dropbox.com", "dl.dropboxusercontent.com",
	"onedrive.live.com", "1drv.ms", "sharepoint.com", "box.com", "mega.nz",
	"wetransfer.com", "ipfs.io", "dweb.link", "r2.dev", "cdn.discordapp.com",
	"jotform.com", "typeform.com", "forms.office.com", "linktr.ee",
	// URL shorteners: the target differs per link
	"bit.ly", "t.co", "tinyurl.com", "is.gd", "rb.gy", "cutt.ly", "t.ly",
}

// allowList answers whether a domain is a shared hosting domain.
type allowList map[string]struct{}

func newAllowList(extra []string) allowList {
	a := allowList{}
	for _, list := range [][]string{sharedHosting, extra} {
		for _, d := range list {
			if c, ok := CanonDomain(d); ok {
				a[c] = struct{}{}
			}
		}
	}
	return a
}

func (a allowList) has(d string) bool {
	_, ok := a[d]
	return ok
}

// isPublicSuffix reports whether d is itself a public suffix ("com",
// "co.uk", "github.io"), i.e. has no registrable domain.
func isPublicSuffix(d string) bool {
	_, err := publicsuffix.EffectiveTLDPlusOne(d)
	return err != nil
}

// domainCandidates returns d and its parents down to the registrable domain,
// most specific first, skipping shared hosting domains and stopping at the
// first one. A bare public suffix yields nothing.
//
//	login.evil.example.co.uk -> login.evil.example.co.uk, evil.example.co.uk, example.co.uk
//	page.user.github.io      -> page.user.github.io, user.github.io
func (a allowList) domainCandidates(d string) []string {
	reg, err := publicsuffix.EffectiveTLDPlusOne(d)
	if err != nil {
		return nil
	}
	var out []string
	for {
		if a.has(d) {
			return out
		}
		out = append(out, d)
		if d == reg {
			return out
		}
		i := strings.IndexByte(d, '.')
		if i < 0 {
			return out
		}
		d = d[i+1:]
	}
}
