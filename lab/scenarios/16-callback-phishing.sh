#!/bin/sh
# Callback phishing: a fake renewal with a phone number and no link.
#
# "Your antivirus subscription was renewed, USD 499.99 charged; if you did
# not authorize this, call +1 (555) 010-0147." There is nothing to scan: no
# link, no attachment. The victim calls, and the "refund agent" talks them
# into installing remote-access software. The heuristics plugin recognises
# the pattern (an amount, a charge or renewal, a phone number, "call to
# cancel", and no link to any web site) and scores enough to tag; that also
# sends the message to the language model, the backstop for wording-based
# fraud. The helpdesk mail with a phone number is the near miss.
cd "$(dirname "$0")/../.." && . lab/scenarios/lib.sh

say "Attack: renewal notice, USD 499.99, 'call +1 (555) 010-0147 to cancel', no link."
subj="$TOKEN callback"
out=$(attack_sample cb-1-renewal-text "$subj" | send attacker --tls --from billing@evil.test --to alice@corp.test --data -)
expect_reply "the message is accepted or refused, never deferred" '^(250|550) ' "$out"
msg=$(message "$subj") || { bad "the gateway recorded the message"; finish; }
describe "$msg"
check "the callback rule fired (HEUR-CALLBACK-PHONE)" has_rule "$msg" HEUR-CALLBACK-PHONE
check "the message is flagged (tag or stronger)" flagged "$msg"
check "the language model was asked" test -n "$(printf '%s' "$msg" | annotation llm.verdict)"

say "Near miss: the partner's helpdesk closing a case, with its phone number."
subj2="$TOKEN callback-near-miss"
out=$(attack_sample lg-7-helpdesk-phone "$subj2" | send partner --tls --from support@partner.test --to alice@corp.test --data -)
expect_reply "the helpdesk mail is accepted" '^250 ' "$out"
msg2=$(message "$subj2") || { bad "the gateway recorded the helpdesk mail"; finish; }
describe "$msg2"
check "the helpdesk mail is delivered untagged" test "$(printf '%s' "$msg2" | disposition)" = accept
finish
