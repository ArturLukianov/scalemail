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

# --- task 5: indicator feeds (ioc plugin, feed lab-evil from lab/feeds) ---
# Needs the milter and pipeline (task 1) and URL extraction (task 2). A link
# listed in lab/feeds/evil-test.txt scores at least the tag threshold, so the
# message is delivered with a tagged subject, held or rejected, never
# delivered untagged.
out=$(send attacker --tls --from mallory@evil.test --to alice@corp.test \
    --header "Subject: $TOKEN ioc" \
    --body "Please confirm your account: http://login.evil.test/account/verify")
expect "mail linking to a listed URL is accepted or rejected" '^<~\*? +(250 2\.0\.0 Ok: queued|550 5\.7\.1 )' "$out"
sleep 2
ioc_all=$(in_mailbox alice@corp.test "$TOKEN ioc")
ioc_tagged=$(in_mailbox alice@corp.test "[SUSPICIOUS] $TOKEN ioc")
if [ "${ioc_all:-0}" -gt "${ioc_tagged:-0}" ]; then
    echo "FAIL  mail linking to a listed URL was delivered untagged"; failed=1
else
    echo "ok    mail linking to a listed URL is flagged (tagged: ${ioc_tagged:-0}; 0 means held or rejected)"
fi
# --- end task 5 ---

exit $failed
