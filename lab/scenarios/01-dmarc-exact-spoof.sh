#!/bin/sh
# Exact-domain spoofing stopped by DMARC.
#
# The attacker's server sends mail that claims to come from our own CEO,
# ceo@corp.test. corp.test publishes SPF "mx -all" and DMARC p=reject; the
# attacker's address is not our MX, so SPF fails, there is no DKIM signature
# of corp.test, and DMARC tells us to reject. The gateway answers 550 during
# the SMTP dialogue: the message is never accepted, so nobody has to clean
# it up later, and the sender learns only a reference number.
cd "$(dirname "$0")/../.." && . lab/scenarios/lib.sh

say "The attacker (10.77.0.66) sends as ceo@corp.test, our own domain."
subj="$TOKEN dmarc-spoof"
out=$(send attacker --tls --from ceo@corp.test --to alice@corp.test \
    --header "From: CEO <ceo@corp.test>" --header "Subject: $subj" \
    --body "Alice, please buy five gift cards and send me the codes. CEO")
expect_reply "the message is refused during the SMTP dialogue" '^550 5\.7\.1 Message rejected, reference [0-9A-Z]{26}$' "$out"
msg=$(message "$subj") || { bad "the gateway recorded the message"; finish; }
describe "$msg"
say "Authentication-Results: spf=$(printf '%s' "$msg" | annotation auth.spf) dmarc=$(printf '%s' "$msg" | annotation auth.dmarc)"
check "DMARC p=reject fired (AUTH-DMARC-REJECT)" has_rule "$msg" AUTH-DMARC-REJECT
check "the verdict is reject" test "$(printf '%s' "$msg" | disposition)" = reject
check "nothing reached alice" test "$(in_mailbox alice@corp.test "$subj")" = 0
finish
