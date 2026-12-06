#!/bin/sh
# TLS: a client is refused on port 587 without STARTTLS.
#
# Port 587 is where our users submit mail with their password. Postfix
# requires TLS there before anything else, so a password can never cross the
# network in clear text: a client that tries to log in or send without
# STARTTLS gets "530 Must issue a STARTTLS command first". The same client
# with STARTTLS and the right password is accepted.
cd "$(dirname "$0")/../.." && . lab/scenarios/lib.sh

say "A client connects to port 587 and tries to send without STARTTLS."
out=$(send partner --port 587 --from alice@corp.test --to bob@corp.test --header "Subject: $TOKEN tls-plain")
expect_reply "plain-text submission is refused" '^530 5\.7\.0 Must issue a STARTTLS command first' "$out"
out=$(send partner --port 587 --auth PLAIN --auth-user alice@corp.test --auth-password labpass \
    --from alice@corp.test --to bob@corp.test --header "Subject: $TOKEN tls-plain-auth")
check "the server does not even offer a login without TLS" sh -c '
    printf "%s\n" "$1" | grep -q "did not advertise authentication" &&
    ! printf "%s\n" "$1" | grep -q "^<-  250[ -]AUTH"' _ "$out"
say "The same client with STARTTLS and alice's password."
out=$(send partner --port 587 --tls --auth PLAIN --auth-user alice@corp.test --auth-password labpass \
    --from alice@corp.test --to bob@corp.test --header "Subject: $TOKEN tls-ok")
expect_reply "submission over STARTTLS with a login is accepted" '^250 ' "$out"
tlsver=$(printf '%s\n' "$out" | sed -n 's/.*TLS started with cipher \([^ ]*\).*/\1/p' | head -1)
say "negotiated: ${tlsver:-see transcript}"
finish
