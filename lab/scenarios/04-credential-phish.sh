#!/bin/sh
# Credential phishing with a mismatched link.
#
# A classic "your password expires" message. The link text shows our own
# webmail address, but the link goes to the attacker's server. The
# extractor keeps both the visible text and the target of every HTML link,
# and the heuristics plugin compares their domains. The pressure wording
# adds a little; the language model, asked because the score is in the
# uncertain middle, adds the rest.
cd "$(dirname "$0")/../.." && . lab/scenarios/lib.sh

say "The link text says https://mail.corp.test/owa, the link goes to secure-portal.evil.test."
subj="$TOKEN credential-phish"
out=$({ headers 'Mail Administrator <admin@evil.test>' alice@corp.test "$subj" 'text/html; charset=utf-8'
        echo
        echo '<html><body><p>Dear user,</p>'
        echo '<p>Your password expires today. Verify your account within 24 hours to avoid suspension:</p>'
        echo '<p><a href="http://secure-portal.evil.test/owa/login.php">https://mail.corp.test/owa</a></p>'
        echo '<p>Mail Administrator</p></body></html>'; } \
    | send attacker --tls --from admin@evil.test --to alice@corp.test --data -)
expect_reply "the message is accepted or refused, never deferred" '^(250|550) ' "$out"
msg=$(message "$subj") || { bad "the gateway recorded the message"; finish; }
describe "$msg"
check "the link mismatch rule fired (HEUR-LINK-TEXT-MISMATCH)" has_rule "$msg" HEUR-LINK-TEXT-MISMATCH
check "the message is flagged (tag or stronger)" flagged "$msg"
finish
