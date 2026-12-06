#!/bin/sh
# An SVG "image" that runs a script and redirects to a credential page.
#
# SVG is XML, and a browser runs the scripts in it: an attachment called
# Shared_File.svg looks like a picture but its onload handler sends the
# browser to a fake sign-in page. Attackers moved to SVG because filters
# treat it as an image. Here the extractor reads SVG like HTML: an event
# handler counts as script, the location change as a redirect, and the
# message is held. The partner's genuine SVG logo, without script, is the
# near miss: an SVG attachment alone only scores 3 and is delivered.
cd "$(dirname "$0")/../.." && . lab/scenarios/lib.sh

say "Attack: Shared_File.svg with onload=\"window.location='https://secure-docs.evil.test/...'\"."
subj="$TOKEN svg-script"
out=$(attack_sample hs-5-svg-onload "$subj" | send attacker --tls --from share@evil.test --to alice@corp.test --data -)
expect_reply "the message is accepted (the sender learns nothing)" '^250 ' "$out"
msg=$(message "$subj") || { bad "the gateway recorded the message"; finish; }
describe "$msg"
check "HEUR-ATTACHMENT-SCRIPT fired" has_rule "$msg" HEUR-ATTACHMENT-SCRIPT
check "HEUR-ATTACHMENT-REDIRECT fired" has_rule "$msg" HEUR-ATTACHMENT-REDIRECT
check "the message is held in quarantine" test "$(printf '%s' "$msg" | jq -r .state)" = held

say "Near miss: the partner's logo as an SVG without script."
subj2="$TOKEN svg-logo"
out=$(attack_sample lg-8-svg-logo "$subj2" | send partner --tls --from marketing@partner.test --to alice@corp.test --data -)
expect_reply "the logo mail is accepted" '^250 ' "$out"
msg2=$(message "$subj2") || { bad "the gateway recorded the logo mail"; finish; }
describe "$msg2"
check "the logo mail is delivered untagged" test "$(printf '%s' "$msg2" | disposition)" = accept
check "no script rule for the logo" sh -c '! printf "%s" "$1" | jq -e "any(.findings[]; .rule_id == \"HEUR-ATTACHMENT-SCRIPT\")" >/dev/null' _ "$msg2"
finish
