#!/bin/sh
# AiTM phishing: a reverse proxy that shows the real login page (Evilginx).
#
# An adversary-in-the-middle proxy serves the victim the genuine Corp Login
# page under an attacker host name and would capture the session after MFA.
# The lab has an inert stand-in for it (cmd/lab-aitm, 10.77.0.67): it proxies
# the real page (login.corp.test) and rewrites the host name to the phishing
# host, but captures nothing (POSTs discarded, cookies stripped, nothing
# logged). The gateway does not break TLS or see the session; it has only the
# mail. This scenario shows the best case end to end: a lure on a NEW domain
# is quarantined by domain age plus the page check, while the genuine Corp
# Login reset mail is delivered untagged. The full measurement, with the
# evasions that are missed, is make lab-aitm and eval/results/aitm.md.
#
# It starts the AiTM stand-in (the genuine login host, corp-www, is always
# on) and the page checker
# (compose profiles aitm and pagecheck) and restarts the gateway with the
# page check on, then puts everything back at the end. It restarts the
# gateway, so run.sh runs it after the others.
cd "$(dirname "$0")/../.." && . lab/scenarios/lib.sh

cfg=lab/scenarios/.gateway-aitm.yaml
restore() {
    say "Restoring the lab configuration (page check off, AiTM stand-in stopped)."
    rm -f "$cfg"
    env -u GATEWAY_CONFIG lab/dc up -d --wait --no-deps --force-recreate gateway >/dev/null 2>&1 \
        || echo "19-aitm-proxy: WARNING: restoring the gateway failed; run make lab-up" >&2
    lab/dc --profile pagecheck rm -sf plugin-pagecheck >/dev/null 2>&1 || true
    lab/dc --profile aitm rm -sf aitm >/dev/null 2>&1 || true
}
trap restore EXIT

say "Starting the inert AiTM stand-in, the genuine Corp Login host and the page checker."
lab/dc --profile aitm up -d --wait --build corp-www aitm >/dev/null 2>&1 || { bad "AiTM containers started"; finish; }
lab/dc --profile pagecheck up -d --wait --build plugin-pagecheck >/dev/null 2>&1 || { bad "plugin-pagecheck started"; finish; }

sed 's|enabled: false # lab/scenarios/18-pagecheck.sh switches it on.*|enabled: true|' lab/gateway.yaml > "$cfg"
grep -A4 'name: pagecheck' "$cfg" | grep -q 'enabled: true' || { bad "could not enable the pagecheck entry"; finish; }
GATEWAY_CONFIG=./$cfg lab/dc up -d --wait --no-deps --force-recreate gateway >/dev/null 2>&1 || { bad "gateway restarted with page check"; finish; }
sleep 3

say "The proxy serves the real Corp Login page under mail-portal.test; it rewrites login.corp.test to the phishing host and captures nothing."
proxied=$(lab/dc exec -T attacker curl -s -m 5 -A "Mozilla/5.0 Chrome/131" http://mail-portal.test/auth 2>/dev/null)
check "the proxied page carries the phishing host, not the upstream" sh -c '
    printf "%s" "$1" | grep -q "mail-portal.test" && ! printf "%s" "$1" | grep -q "login.corp.test"' _ "$proxied"
check "the proxied page still shows a password field (the real login form)" \
    sh -c 'printf "%s" "$1" | grep -q "type=.password."' _ "$proxied"

say "Lure: a 'your session expired, sign in again' mail to the AiTM proxy on a new domain (mail-portal.test)."
subj="$TOKEN aitm-new"
out=$(send attacker --tls --from it@notify-send.test --to alice@corp.test --header "Subject: $subj" \
    --body "Your Corp Login session has expired. Sign in again: http://mail-portal.test/auth")
expect_reply "the message is accepted or refused, never deferred" '^(250|550) ' "$out"
msg=$(message "$subj") || { bad "the gateway recorded the lure"; finish; }
describe "$msg"
say "page fetched: $(printf '%s' "$msg" | annotation page.fetched), final host $(printf '%s' "$msg" | annotation page.final_host)"
check "domain age flagged the new link host (DOMAIN-NEW-LINK)" has_rule "$msg" DOMAIN-NEW-LINK
check "the page check saw the proxied credential form (PAGE-CREDENTIAL-FORM)" has_rule "$msg" PAGE-CREDENTIAL-FORM
check "the lure is quarantined (not delivered)" test "$(printf '%s' "$msg" | disposition)" = quarantine

say "Control: the genuine Corp Login password reset, linking to the real login.corp.test page."
subj2="$TOKEN aitm-genuine-reset"
out=$(send partner --port 587 --tls --auth PLAIN --auth-user bob@corp.test --auth-password labpass \
    --from bob@corp.test --to alice@corp.test --header "Subject: $subj2" \
    --body "You asked to reset your Corp Login password. Finish here: https://login.corp.test/reset")
expect_reply "the genuine reset is accepted" '^250 ' "$out"
msg2=$(message "$subj2") || { bad "the gateway recorded the genuine reset"; finish; }
describe "$msg2"
check "the genuine reset is delivered untagged" test "$(printf '%s' "$msg2" | disposition)" = accept
finish
