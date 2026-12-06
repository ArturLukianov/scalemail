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

# --- auth and dkim-sign (task 3) ---------------------------------------------
# labsend signs mail as partner.test and verifies our signatures; it is built
# here and copied into the partner container, whose image has no Go.
# fetch_message USER SUBJECT: the newest message with SUBJECT in USER's inbox.
fetch_message() {
    uid=$(lab/dc exec -T partner curl -s --cacert /certs/ca.pem \
        --connect-to "$MX:993:dovecot:993" -u "$1:labpass" \
        "imaps://$MX/INBOX" -X "UID SEARCH SUBJECT \"$2\"" \
        | tr -d '\r' | awk '/^\* SEARCH/ && NF > 2 {print $NF}')
    [ -n "$uid" ] || return 1
    lab/dc exec -T partner curl -s --cacert /certs/ca.pem \
        --connect-to "$MX:993:dovecot:993" -u "$1:labpass" "imaps://$MX/INBOX;UID=$uid"
}

# check NAME COMMAND...: pass when COMMAND succeeds.
check() {
    name=$1; shift
    if "$@" >/dev/null 2>&1; then echo "ok    $name"; else echo "FAIL  $name"; failed=1; fi
}

labsend=$(mktemp)
if CGO_ENABLED=0 GOOS=linux go build -o "$labsend" ./cmd/labsend && chmod 755 "$labsend" \
    && lab/dc cp "$labsend" partner:/usr/local/bin/labsend >/dev/null 2>&1; then
    out=$(lab/dc exec -T partner labsend sign -key /dkim/partner.test.lab.key \
            -domain partner.test -selector lab -from carol@partner.test -to alice@corp.test \
            -subject "$TOKEN auth-partner" \
        | send partner --tls --from carol@partner.test --to alice@corp.test --data -)
    expect "DKIM-signed mail from partner is accepted" '^<~\*? +250 2\.0\.0 Ok: queued' "$out"
else
    echo "FAIL  cannot build cmd/labsend or copy it into the partner container"
    failed=1
fi
rm -f "$labsend"

out=$(send attacker --from ceo@corp.test --to alice@corp.test --header "Subject: $TOKEN auth-ceo")
expect "spoofed ceo@corp.test is rejected by DMARC" '^<[~*]\* 550 5\.7\.1 ' "$out"

out=$(send attacker --from mallory@evil.test --to alice@corp.test \
    --header "From: CEO <ceo@corp.test>" --header "Subject: $TOKEN auth-ceo-header")
expect "ceo@corp.test in the From header only is rejected by DMARC" '^<[~*]\* 550 5\.7\.1 ' "$out"

out=$(send attacker --from carol@partner.test --to alice@corp.test --header "Subject: $TOKEN auth-carol")
expect "spoofed carol@partner.test is rejected by DMARC" '^<[~*]\* 550 5\.7\.1 ' "$out"

out=$(send attacker --from mallory@evil.test --to alice@corp.test --header "Subject: $TOKEN auth-evil")
expect "attacker's own evil.test is accepted" '^<[-~] +250 2\.0\.0 Ok: queued' "$out"

out=$(send partner --port 587 --tls --auth PLAIN --auth-user alice@corp.test --auth-password labpass \
    --from alice@corp.test --to bob@corp.test --header "Subject: $TOKEN auth-signed")
expect "alice submits mail to be signed" '^<~\*? +250 2\.0\.0 Ok: queued' "$out"

sleep 2
ar_has() { # ar_has USER SUBJECT PATTERN...: the A-R header has every PATTERN
    msg=$(fetch_message "$1" "$2" | tr -d '\r') || return 1
    ar=$(printf '%s\n' "$msg" | awk '
        /^$/ {exit}
        /^[Aa]uthentication-[Rr]esults:/ {on=1; printf "%s", $0; next}
        on && /^[ \t]/ {printf "%s", $0; next}
        {on=0}')
    printf '%s' "$ar" | grep -q 'mail\.corp\.test' || return 1
    shift 2
    for p in "$@"; do printf '%s' "$ar" | grep -Eq "$p" || return 1; done
}
check "partner mail passes SPF, DKIM and DMARC" \
    ar_has alice@corp.test "$TOKEN auth-partner" 'spf=pass' 'dkim=pass' 'dmarc=pass'
check "evil.test mail is delivered with SPF pass" \
    ar_has alice@corp.test "$TOKEN auth-evil" 'spf=pass'
[ "$(in_mailbox alice@corp.test "$TOKEN auth-c")" = 0 ] \
    && echo "ok    no spoofed mail reached alice" \
    || { echo "FAIL  spoofed mail reached alice"; failed=1; }
verify_signed() {
    fetch_message bob@corp.test "$TOKEN auth-signed" | lab/dc exec -T partner labsend verify -domain corp.test
}
check "alice's mail leaves with a DKIM signature valid in the lab DNS" verify_signed
# --- end auth and dkim-sign ---------------------------------------------------

exit $failed
