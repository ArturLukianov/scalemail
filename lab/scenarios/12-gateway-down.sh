#!/bin/sh
# Failure mode: gateway down, mail deferred and delivered after a restart.
#
# Postfix asks the gateway about every message (milter). If the gateway does
# not answer, Postfix must not let mail through unfiltered, and must not
# lose it either: milter_default_action = tempfail makes it answer 451, a
# temporary error. A real sending server keeps the message in its queue and
# tries again later; here the script plays that sender and retries every
# few seconds. Once the gateway is back, the retry is accepted, filtered
# and delivered.
cd "$(dirname "$0")/../.." && . lab/scenarios/lib.sh

trap 'lab/dc start gateway >/dev/null 2>&1' EXIT
subj="$TOKEN gateway-down"
attempt() { send partner --from carol@partner.test --to alice@corp.test --header "Subject: $subj" \
    --body "Hello Alice, the agenda for Monday is attached in the shared folder. Carol"; }

say "Stopping the gateway container."
lab/dc stop gateway >/dev/null 2>&1
out=$(attempt)
expect_reply "the message is deferred with a temporary error" '^451 4\.7\.1 ' "$out"
check "nothing reached alice while the gateway was down" test "$(in_mailbox alice@corp.test "$subj")" = 0

say "Starting the gateway again; the sender retries like a mail server would."
lab/dc start gateway >/dev/null 2>&1
accepted=0
for i in $(seq 1 30); do
    sleep 2
    out=$(attempt)
    if [ "$(reply "$out" | cut -c1-3)" = 250 ]; then accepted=1; say "retry $i accepted: $(reply "$out")"; break; fi
done
check "a retry is accepted once the gateway is back" test $accepted = 1
check "the message reached alice exactly once" wait_mailbox alice@corp.test "$subj" 1
msg=$(message "$subj") && describe "$msg"
finish
