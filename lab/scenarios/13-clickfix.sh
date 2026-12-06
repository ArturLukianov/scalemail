#!/bin/sh
# ClickFix: "verify you are human" by pasting a command into Win+R.
#
# The newest social-engineering trick needs no attachment and no link: the
# message tells the reader to press Windows+R, paste what is "already
# copied" and press Enter, so the victim runs the attacker's command
# themselves. Our sample's command only echoes a marker. The heuristics
# plugin looks for the instruction itself: the Run dialog (Win+R, Win+X)
# together with paste (Ctrl+V), or a terminal plus paste under a
# human-verification pretext. A developer notice that says "open a
# terminal and paste these commands" is the near miss and stays clean.
cd "$(dirname "$0")/../.." && . lab/scenarios/lib.sh

say "Attack: 'press the Windows key + R, press CTRL + V, press Enter' (lab/attacks/samples/cf-1-body-winr.eml)."
subj="$TOKEN clickfix"
out=$(attack_sample cf-1-body-winr "$subj" | send attacker --tls --from security@evil.test --to alice@corp.test --data -)
expect_reply "the message is accepted or refused, never deferred" '^(250|550) ' "$out"
msg=$(message "$subj") || { bad "the gateway recorded the message"; finish; }
describe "$msg"
check "the paste-and-run rule fired (HEUR-PASTE-AND-RUN)" has_rule "$msg" HEUR-PASTE-AND-RUN
check "the message is flagged (tag or stronger)" flagged "$msg"

say "Near miss: a partner's maintenance notice asking developers to paste npm commands into a terminal."
subj2="$TOKEN clickfix-near-miss"
out=$(attack_sample lg-1-it-notice-cli "$subj2" | send partner --tls --from devops@partner.test --to alice@corp.test --data -)
expect_reply "the notice is accepted" '^250 ' "$out"
msg2=$(message "$subj2") || { bad "the gateway recorded the notice"; finish; }
describe "$msg2"
check "the notice is delivered untagged" test "$(printf '%s' "$msg2" | disposition)" = accept
finish
