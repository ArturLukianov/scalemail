#!/bin/sh
# Display-name spoofing of a colleague.
#
# Mail clients show the display name and hide the address. The attacker
# writes as "Bob Lab" from an address at their own domain, which passes
# SPF. Bob Lab is on the list of protected names, and the address is not in
# corp.test, so the heuristics plugin flags it: the subject gets a
# [SUSPICIOUS] prefix and the API lists the rule.
cd "$(dirname "$0")/../.." && . lab/scenarios/lib.sh

say "The attacker writes as \"Bob Lab\" <bob.lab@evil.test>."
subj="$TOKEN display-name"
out=$({ headers '"Bob Lab" <bob.lab@evil.test>' alice@corp.test "$subj"
        printf '\nAlice, are you at your desk? I need a favour before my next meeting. Bob\n'; } \
    | send attacker --tls --from mallory@evil.test --to alice@corp.test --data -)
expect_reply "the message is accepted" '^250 ' "$out"
msg=$(message "$subj") || { bad "the gateway recorded the message"; finish; }
describe "$msg"
check "the display-name rule fired (HEUR-DISPLAY-NAME-SPOOF)" has_rule "$msg" HEUR-DISPLAY-NAME-SPOOF
check "the message is flagged (tag or stronger)" flagged "$msg"
if [ "$(printf '%s' "$msg" | disposition)" = tag ]; then
    check "alice sees it with a [SUSPICIOUS] subject" wait_mailbox alice@corp.test "[SUSPICIOUS] $subj" 1
fi
finish
