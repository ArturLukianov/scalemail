#!/bin/sh
# Smoke test of the lab: sends mail through the running stack and checks both
# what must work and what must be refused. Run after "make lab-up".
set -u
cd "$(dirname "$0")/.."

MX=mail.corp.test
TOKEN="smoke-$(date +%s)"
failed=0

# send WHO ARGS...: run swaks in the container WHO; prints the transcript.
send() {
    who=$1; shift
    lab/dc exec -T "$who" swaks --server "$MX" --tls-ca-path /certs/ca.pem --tls-verify "$@" 2>&1
}

# expect NAME PATTERN OUTPUT: pass when the SMTP transcript has PATTERN.
expect() {
    if printf '%s\n' "$3" | grep -Eq "$2"; then
        echo "ok    $1"
    else
        echo "FAIL  $1 (wanted: $2)"
        printf '%s\n' "$3" | grep -E '^(<|\*)' | tail -4 | sed 's/^/        /'
        failed=1
    fi
}

# in_mailbox USER SUBJECT: how many messages with SUBJECT are in USER's inbox.
in_mailbox() {
    lab/dc exec -T partner curl -s --cacert /certs/ca.pem \
        --connect-to "$MX:993:dovecot:993" -u "$1:labpass" \
        "imaps://$MX/INBOX" -X "SEARCH SUBJECT \"$2\"" | tr -d '\r' | awk '{print NF-2}'
}

out=$(send partner --tls --from carol@partner.test --to alice@corp.test \
    --header "Subject: $TOKEN inbound")
expect "inbound mail over STARTTLS is accepted" '^<~\*? +250 2\.0\.0 Ok: queued' "$out"

out=$(send attacker --from mallory@evil.test --to victim@partner.test)
expect "relaying for strangers is refused" '^<[~*]\* 554 5\.7\.1 .*Relay access denied' "$out"

out=$(send attacker --from mallory@evil.test --to nobody@corp.test)
expect "unknown recipient is refused" '^<[~*]\* 550 5\.1\.1 ' "$out"

out=$(send attacker --port 10025 --from mallory@evil.test --to alice@corp.test)
expect "re-injection port is closed to others" '^<[~*]\* 554 5\.7\.1 ' "$out"

out=$(send partner --port 587 --tls --auth PLAIN --auth-user alice@corp.test --auth-password labpass \
    --from alice@corp.test --to bob@corp.test --header "Subject: $TOKEN submitted")
expect "logged-in user can submit mail" '^<~\*? +250 2\.0\.0 Ok: queued' "$out"

out=$(send partner --port 587 --tls --auth PLAIN --auth-user alice@corp.test --auth-password wrong \
    --from alice@corp.test --to bob@corp.test)
expect "wrong password is refused" '^<[~*]\* 535 5\.7\.8 ' "$out"

out=$(send partner --port 587 --tls --auth PLAIN --auth-user alice@corp.test --auth-password labpass \
    --from bob@corp.test --to alice@corp.test)
expect "user cannot send as somebody else" '^<[~*]\* 553 5\.7\.1 .*not owned by user' "$out"

out=$(send partner --port 587 --from alice@corp.test --to bob@corp.test)
expect "submission without TLS is refused" '^<[~*]\* 530 5\.7\.0 Must issue a STARTTLS' "$out"

sleep 2
[ "$(in_mailbox alice@corp.test "$TOKEN inbound")" = 1 ] \
    && echo "ok    inbound mail is in alice's mailbox" \
    || { echo "FAIL  inbound mail is not in alice's mailbox"; failed=1; }
[ "$(in_mailbox bob@corp.test "$TOKEN submitted")" = 1 ] \
    && echo "ok    submitted mail is in bob's mailbox" \
    || { echo "FAIL  submitted mail is not in bob's mailbox"; failed=1; }

# --- gateway (work package 1): one check per disposition --------------------
# The lab's debug-header plugin lets the sender pick the score and action.

# fetch USER SUBJECT: the first message with SUBJECT in USER's inbox.
fetch() {
    n=$(lab/dc exec -T partner curl -s --cacert /certs/ca.pem \
        --connect-to "$MX:993:dovecot:993" -u "$1:labpass" \
        "imaps://$MX/INBOX" -X "SEARCH SUBJECT \"$2\"" | tr -d '\r' | awk '/SEARCH/ && NF > 2 {print $3}')
    [ -n "$n" ] && lab/dc exec -T partner curl -s --cacert /certs/ca.pem \
        --connect-to "$MX:993:dovecot:993" -u "$1:labpass" "imaps://$MX/INBOX;MAILINDEX=$n" | tr -d '\r'
}
# check NAME COMMAND...: pass when COMMAND succeeds.
check() {
    name=$1; shift
    if "$@"; then echo "ok    $name"; else echo "FAIL  $name"; failed=1; fi
}
gw() { send partner --tls --from carol@partner.test --to alice@corp.test "$@"; }

out=$(gw --header "Subject: $TOKEN gw-accept" --add-header "X-Mailgate-Verdict: accept" \
    --add-header "X-Mailgate-Score: 0" --add-header "X-Mailgate-Spoof: yes")
expect "gateway accepts clean mail" '^<~\*? +250 2\.0\.0 Ok: queued' "$out"
out=$(gw --header "Subject: $TOKEN gw-tag" --add-header "X-Lab-Score: 6")
expect "gateway accepts suspicious mail for tagging" '^<~\*? +250 2\.0\.0 Ok: queued' "$out"
out=$(gw --header "Subject: $TOKEN gw-quarantine" --add-header "X-Lab-Score: 12")
expect "gateway accepts mail to quarantine" '^<~\*? +250 2\.0\.0 Ok: queued' "$out"
qid=$(printf '%s\n' "$out" | sed -n 's/.*Ok: queued as \([0-9A-Za-z]*\).*/\1/p' | head -1)
out=$(gw --header "Subject: $TOKEN gw-reject" --add-header "X-Lab-Score: 25")
expect "gateway rejects with 550 and a reference only" '^<~\* +550 5\.7\.1 Message rejected, reference [0-9A-Z]{26}$' "$out"
out=$(gw --header "Subject: $TOKEN gw-tempfail" --add-header "X-Lab-Action: error")
expect "gateway defers when a tempfail plugin fails" '^<~\* +451 4\.7\.1 Temporary failure' "$out"

sleep 2
accepted=$(fetch alice@corp.test "$TOKEN gw-accept")
check "accepted mail has the verdict header" \
    sh -c 'printf "%s\n" "$1" | grep -q "^X-Mailgate-Verdict: accept$"' _ "$accepted"
check "sender's X-Mailgate-* headers are removed" sh -c '
    [ "$(printf "%s\n" "$1" | grep -ci "^X-Mailgate-")" = 3 ] &&
    ! printf "%s\n" "$1" | grep -qi "^X-Mailgate-Spoof:"' _ "$accepted"
tagged=$(fetch alice@corp.test "$TOKEN gw-tag")
check "tagged mail is delivered with [SUSPICIOUS] subject" sh -c '
    printf "%s\n" "$1" | grep -q "^Subject: \[SUSPICIOUS\] $2 gw-tag$" &&
    printf "%s\n" "$1" | grep -q "^X-Mailgate-Verdict: tag$"' _ "$tagged" "$TOKEN"
check "quarantined mail is not delivered" test "$(in_mailbox alice@corp.test "$TOKEN gw-quarantine")" = 0
# The API is published on the host's loopback. State-changing calls need the
# X-Requested-With header (cross-site request protection).
API=http://127.0.0.1:${UI_PORT:-8080}/api
held=$(curl -s "$API/messages?state=held&q=$TOKEN%20gw-quarantine" | grep -o '"id":"[^"]*"' | head -1 | cut -d'"' -f4)
check "quarantined mail is held by the gateway" test -n "$held"
check "API refuses a release without the anti-CSRF header" test \
    "$(curl -s -o /dev/null -w '%{http_code}' -X POST "$API/messages/$held/release")" = 403
check "API releases quarantined mail" test \
    "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'X-Requested-With: smoke' "$API/messages/$held/release")" = 200
sleep 2
check "released mail reaches the mailbox without a second scan" test \
    "$(in_mailbox alice@corp.test "$TOKEN gw-quarantine")" = 1
check "rejected mail is not delivered" test "$(in_mailbox alice@corp.test "$TOKEN gw-reject")" = 0

# Postfix must defer, not pass, mail while the gateway is down. Without TLS:
# with it, Postfix already refuses STARTTLS (454) when the milter is missing.
lab/dc stop gateway >/dev/null 2>&1
out=$(send partner --from carol@partner.test --to alice@corp.test --header "Subject: $TOKEN gw-down")
expect "mail is deferred (451) while the gateway is stopped" '^<\*\* +451 4\.7\.1 ' "$out"
lab/dc start gateway >/dev/null 2>&1
for _ in 1 2 3 4 5 6 7 8 9 10; do
    gw --header "Subject: $TOKEN gw-back" | grep -q 'Ok: queued' && break
    sleep 1
done

exit $failed
