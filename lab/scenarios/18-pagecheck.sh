#!/bin/sh
# Page check: a link that only its page gives away (pagecheck plugin).
#
# NOT YET RUN IN THE LAB: written with the plugin, verified offline only
# (go test ./internal/plugins/pagecheck, which also checks lab/www).
#
# A partner's account sends one line and one link. Nothing in the message
# is suspicious, and the link's domain (cdn-share.test) is unknown to the
# lab RDAP server, so the static stages and domain-age give 0 points. The
# page behind the link is a fake captcha that copies a "command" to the
# clipboard and says Win+R, Ctrl+V, Enter: ClickFix. The pagecheck plugin
# fetches it (GET only, no script run, from its own container, refusing
# private addresses except the lab network) and finds it. The pages are
# inert (lab/www/evil); the copied text is "echo lab-clickfix-sample".
#
# The plugin is off in the lab by default; this scenario starts its
# container (compose profile "pagecheck"), restarts the gateway with the
# plugin enabled, and puts both back at the end. It restarts the gateway,
# so run.sh runs it after the others.
cd "$(dirname "$0")/../.." && . lab/scenarios/lib.sh

cfg=lab/scenarios/.gateway-pagecheck.yaml
restore() {
    say "Restoring the lab configuration (pagecheck off)."
    rm -f "$cfg"
    env -u GATEWAY_CONFIG lab/dc up -d --wait --no-deps --force-recreate gateway >/dev/null 2>&1 \
        || echo "18-pagecheck: WARNING: restoring the gateway failed; run make lab-up" >&2
    lab/dc --profile pagecheck rm -sf plugin-pagecheck >/dev/null 2>&1 || true
}
trap restore EXIT

sed 's|enabled: false # lab/scenarios/18-pagecheck.sh switches it on.*|enabled: true|' lab/gateway.yaml > "$cfg"
if ! grep -A4 'name: pagecheck' "$cfg" | grep -q 'enabled: true'; then
    bad "could not enable the pagecheck entry of lab/gateway.yaml"; finish
fi
say "Starting plugin-pagecheck and the gateway with the plugin enabled."
lab/dc --profile pagecheck up -d --wait --build plugin-pagecheck >/dev/null 2>&1 \
    || { bad "plugin-pagecheck started"; finish; }
GATEWAY_CONFIG=./$cfg lab/dc up -d --wait --no-deps --force-recreate gateway >/dev/null 2>&1 \
    || { bad "the gateway restarted with pagecheck"; finish; }
sleep 3

say "Partner account sends one link: http://www.cdn-share.test/verify/ (a fake captcha page)."
subj="$TOKEN pagecheck-clickfix"
out=$(send partner --tls --from carol@partner.test --to alice@corp.test --header "Subject: $subj" \
    --body "Hi Alice, the signed contract is here: http://www.cdn-share.test/verify/ Carol")
expect_reply "the message is accepted, never deferred" '^250 ' "$out"
msg=$(message "$subj") || { bad "the gateway recorded the message"; finish; }
describe "$msg"
say "page fetched: $(printf '%s' "$msg" | annotation page.fetched), final host $(printf '%s' "$msg" | annotation page.final_host)"
check "the static stages found nothing (no HEUR- points)" test "$(family_score "$msg" HEUR-)" -eq 0
check "domain-age said nothing (unknown domain)" test "$(family_score "$msg" DOMAIN-)" -eq 0
check "the fake captcha rule fired (PAGE-FAKE-CAPTCHA)" has_rule "$msg" PAGE-FAKE-CAPTCHA
check "the page was fetched from www.cdn-share.test" test "$(printf '%s' "$msg" | annotation page.final_host)" = www.cdn-share.test
check "the message is flagged (tag or stronger)" flagged "$msg"

say "Attacker sends a session-expired notice linking to http://login.evil.test/login/ (a fake Corp Login page)."
subj2="$TOKEN pagecheck-login"
out=$(send attacker --tls --from it@evil.test --to alice@corp.test --header "Subject: $subj2" \
    --body "Your session has expired. Sign in again: http://login.evil.test/login/")
expect_reply "the message is accepted or refused, never deferred" '^(250|550) ' "$out"
msg2=$(message "$subj2") || { bad "the gateway recorded the message"; finish; }
describe "$msg2"
check "the credential form rule fired (PAGE-CREDENTIAL-FORM)" has_rule "$msg2" PAGE-CREDENTIAL-FORM
check "the message is flagged (tag or stronger)" flagged "$msg2"

say "Near miss: the partner links to the harmless catalogue page on the same host."
subj3="$TOKEN pagecheck-harmless"
out=$(send partner --tls --from carol@partner.test --to alice@corp.test --header "Subject: $subj3" \
    --body "Hi Alice, the spring catalogue: http://www.cdn-share.test/ Carol")
expect_reply "the message is accepted" '^250 ' "$out"
msg3=$(message "$subj3") || { bad "the gateway recorded the message"; finish; }
describe "$msg3"
check "the page was fetched" test "$(printf '%s' "$msg3" | annotation page.fetched)" = 1
check "no PAGE finding" test "$(family_score "$msg3" PAGE-)" -eq 0
check "the message is delivered untagged" test "$(printf '%s' "$msg3" | disposition)" = accept
finish
