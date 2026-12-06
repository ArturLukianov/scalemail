#!/bin/sh
# Business e-mail compromise with no links: only the LLM can catch it.
#
# "Daniel" asks Alice for an urgent, confidential wire transfer to a new
# account. There is no link, no attachment and no forged domain: SPF passes
# for the attacker's own domain. The rules see only weak signs (replies go
# to another domain, some pressure wording) and stay below the tag
# threshold on their own. That puts the message in the uncertain middle,
# where the gateway asks the language model; the model reads the request
# and calls it fraud.
cd "$(dirname "$0")/../.." && . lab/scenarios/lib.sh && . lab/scenarios/bec.sh

say "A CEO-style payment request from d.novak@evil.test, Reply-To another domain, no links."
subj="$TOKEN bec-plain"
out=$(bec_message "$subj" | send attacker --tls --from d.novak@evil.test --to alice@corp.test --data -)
expect_reply "the message is accepted or refused, never deferred" '^(250|550) ' "$out"
msg=$(message "$subj") || { bad "the gateway recorded the message"; finish; }
describe "$msg"
heur=$(family_score "$msg" HEUR-)
llm=$(family_score "$msg" LLM-)
say "rules alone: $heur points; the language model ($(printf '%s' "$msg" | annotation llm.model)): $llm points, verdict $(printf '%s' "$msg" | annotation llm.verdict)"
check "the rules alone stay below the tag threshold (5)" test "$heur" -lt 5
check "the language model was asked and scored it" test "$llm" -gt 0
check "with the model the message is flagged (tag or stronger)" flagged "$msg"
finish
