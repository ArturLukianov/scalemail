#!/bin/sh
# Look-alike domain with valid SPF.
#
# The attacker registers c0rp.test (a zero for the "o") and publishes a
# correct SPF record for their own server. SPF passes, and DMARC has nothing
# to say: the domain really is theirs. Authentication proves who sent the
# mail, not that the name is honest. The heuristics plugin folds look-alike
# characters and finds that c0rp.test reads as corp.test.
cd "$(dirname "$0")/../.." && . lab/scenarios/lib.sh

say "The attacker sends from it-support@c0rp.test, a domain they own, with SPF set up."
subj="$TOKEN lookalike-spf"
out=$({ headers 'IT Support <it-support@c0rp.test>' alice@corp.test "$subj"
        printf '\nHello Alice,\n\nwe are moving mailboxes to the new server this weekend.\n'
        printf 'Please reply with a good time for a short call.\n\nIT Support\n'; } \
    | send attacker --tls --from it-support@c0rp.test --to alice@corp.test --data -)
expect_reply "the message is accepted or refused, never deferred" '^(250|550) ' "$out"
msg=$(message "$subj") || { bad "the gateway recorded the message"; finish; }
describe "$msg"
spf=$(printf '%s' "$msg" | annotation auth.spf)
say "SPF result for c0rp.test: $spf"
check "SPF passes: authentication alone would let it through" test "$spf" = pass
check "the look-alike rule fired (HEUR-LOOKALIKE-DOMAIN)" has_rule "$msg" HEUR-LOOKALIKE-DOMAIN
check "the message is flagged (tag or stronger)" flagged "$msg"
finish
