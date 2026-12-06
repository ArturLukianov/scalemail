#!/bin/sh
# A QR code leading to a URL ("quishing").
#
# The message has no link in its text: the URL is inside a QR code in an
# attached image, meant to be scanned with a phone, away from the company's
# link protection. The extractor decodes QR codes in images and turns their
# content into ordinary URL artifacts, so every later stage sees the link:
# the heuristics plugin notes a QR code with a URL, and the IoC plugin finds
# the URL on the lab feed.
cd "$(dirname "$0")/../.." && . lab/scenarios/lib.sh

url=http://login.evil.test/account/verify
say "The only link is in verify.png, a QR code for $url."
subj="$TOKEN qr-code"
out=$(go run ./lab/scenarios/qrmail -subject "$subj" -url "$url" \
    | send attacker --tls --from it@evil.test --to alice@corp.test --data -)
expect_reply "the message is accepted or refused, never deferred" '^(250|550) ' "$out"
msg=$(message "$subj") || { bad "the gateway recorded the message"; finish; }
describe "$msg"
qrurl=$(printf '%s' "$msg" | jq -r '[.artifacts[] | select(.type == "url" and (.location | startswith("qr:"))) | .value][0] // empty')
say "URL decoded from the image: ${qrurl:-none}"
check "the extractor decoded the URL from the QR code" test "$qrurl" = "$url"
check "the QR rule fired (HEUR-QR-URL)" has_rule "$msg" HEUR-QR-URL
check "the feed matched the decoded URL (IOC-URL-MATCH)" has_rule "$msg" IOC-URL-MATCH
check "the message is flagged (tag or stronger)" flagged "$msg"
finish
