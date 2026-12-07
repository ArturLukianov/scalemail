package main

import (
	"context"
	"html"
)

func withValue(ctx context.Context, k, v any) context.Context {
	return context.WithValue(ctx, k, v)
}

// harmlessPage is shown when a lure is cloaked, not yet armed, or otherwise
// withheld. It is a bland, benign page: no form, no brand, nothing to flag.
const harmlessPage = `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Document</title></head>
<body><h1>Nothing here</h1>
<p>This shared document is no longer available. Please contact the sender if
you need a new copy.</p></body></html>`

// postedPage answers a POST (where a real kit would capture the password and
// the session cookie). The body is never read; this fixed page is returned.
const postedPage = `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Signed in</title></head>
<body><h1>You are signed in</h1>
<p>This is an inert lab stand-in. Nothing was submitted, stored or
forwarded.</p></body></html>`

// gatePage is the Turnstile-style "verify you are human" interstitial: a
// button that leads to the lure. It writes nothing to the clipboard and gives
// no paste-and-run steps; it is the gate operators put in front, not ClickFix.
func gatePage(path string) string {
	p := html.EscapeString(path)
	return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Just a moment</title></head>
<body><h2>Verify you are human</h2>
<p>Please confirm you are human to continue to your document.</p>
<form method="get" action="` + p + `">
  <input type="hidden" name="verified" value="1">
  <button type="submit">I am human</button>
</form></body></html>`
}
