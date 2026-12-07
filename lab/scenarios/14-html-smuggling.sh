#!/bin/sh
# HTML smuggling: an attachment that builds a file inside the browser.
#
# "Remittance_0412.html" contains no file a scanner could unpack: a script
# decodes a base64 string (atob), puts the bytes into a Blob, makes a
# download link for it with URL.createObjectURL and clicks the link. The
# file comes into existence on the victim's computer, behind the mail
# filter. Our "payload" is a line of text. extract-mime reads the
# attachment without running it and counts these building blocks; three
# rules fire (an HTML attachment, script in it, a file assembled by script)
# and together they reach quarantine. No single rule does. With the
# domain-age plugin the sender's new domain adds enough for rejection.
cd "$(dirname "$0")/../.." && . lab/scenarios/lib.sh

say "Attachment Remittance_0412.html: atob + Uint8Array + Blob + createObjectURL + a.download + a.click()."
subj="$TOKEN html-smuggling"
out=$(attack_sample hs-1-blob-base64 "$subj" | send attacker --tls --from ap@evil.test --to alice@corp.test --data -)
expect_reply "the message is held (250) or refused (550)" '^(250 |550 5\.7\.1)' "$out"
msg=$(message "$subj") || { bad "the gateway recorded the message"; finish; }
describe "$msg"
att=$(printf '%s' "$msg" | jq -r '[.artifacts[] | select(.type == "attachment") | .attrs | to_entries[] | select(.key | test("^(scripts|js_)")) | "\(.key)=\(.value)"] | join(" ")')
say "what the extractor saw in the attachment: $att"
check "HEUR-HTML-SMUGGLING fired" has_rule "$msg" HEUR-HTML-SMUGGLING
check "HEUR-ATTACHMENT-SCRIPT fired" has_rule "$msg" HEUR-ATTACHMENT-SCRIPT
verdict=$(printf '%s' "$msg" | jq -r 'if .state == "held" then "held" else .disposition end')
check "the message is held in quarantine or rejected" test "$verdict" = held -o "$verdict" = reject
sleep 2
check "nothing reached alice" test "$(in_mailbox alice@corp.test "$subj")" = 0
finish
