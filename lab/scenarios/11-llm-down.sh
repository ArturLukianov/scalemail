#!/bin/sh
# Failure mode: LLM backend down, mail still flows on the other stages.
#
# The language model is the slowest and least reliable stage: a remote
# service that can crash, time out or run out of quota. Its plugin entry
# says on_error: ignore, so when it fails the gateway records the error and
# decides on what the other stages found. We stop the plugin-llm container,
# send a message that would normally go to the model, and check that it is
# delivered with the verdict of the rules, and that the failed call is
# visible in the record. Then we start the model again and check that the
# gateway uses it again without a restart.
cd "$(dirname "$0")/../.." && . lab/scenarios/lib.sh && . lab/scenarios/bec.sh

trap 'lab/dc start plugin-llm >/dev/null 2>&1' EXIT
say "Stopping the plugin-llm container."
lab/dc stop plugin-llm >/dev/null 2>&1
subj="$TOKEN llm-down"
out=$(bec_message "$subj" | send attacker --tls --from d.novak@evil.test --to alice@corp.test --data -)
expect_reply "mail is still accepted while the model is down" '^250 ' "$out"
msg=$(message "$subj") || { bad "the gateway recorded the message"; finish; }
describe "$msg"
llmerr=$(printf '%s' "$msg" | jq -r '[.runs[] | select(.plugin == "llm") | .error // empty][0] // empty')
say "llm run error: ${llmerr:-none}"
check "the failed model call is recorded" test -n "$llmerr"
check "no LLM finding was added" test "$(family_score "$msg" LLM-)" -eq 0
case $(printf '%s' "$msg" | disposition) in
accept|tag) check "the message reached alice on the verdict of the rules" wait_mailbox alice@corp.test "$subj" 1 ;;
*) ok "the message got the verdict of the rules: $(printf '%s' "$msg" | disposition)" ;;
esac

say "Starting plugin-llm again."
lab/dc start plugin-llm >/dev/null 2>&1
wait_healthy plugin-llm || bad "plugin-llm became healthy again"
back=0
for i in $(seq 1 20); do
    s="$TOKEN llm-back-$i"
    bec_message "$s" | send attacker --tls --from d.novak@evil.test --to alice@corp.test --data - >/dev/null
    m=$(message "$s") || continue
    if [ "$(family_score "$m" LLM-)" -gt 0 ]; then back=1; say "the model answered again after $i probe(s)"; break; fi
    sleep 3
done
check "the gateway uses the model again without a restart" test $back = 1
finish
