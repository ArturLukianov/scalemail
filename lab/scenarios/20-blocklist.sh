#!/bin/sh
# Blocking a sender from the console (blocklist plugin, BLOCK-SENDER).
#
# An operator who has seen enough of one sender blocks it: an address, or a
# whole domain with its subdomains. The blocklist plugin runs first in the
# cheap phase and needs no network; a match is BLOCK-SENDER (critical) with
# the entry's action. A reject entry refuses the next message with 550
# during the SMTP dialogue and stops the pipeline early, so no SPF lookup,
# RDAP query, page fetch or model call is made for it. The entries take
# effect at once, without a restart, and are removed at the end.
cd "$(dirname "$0")/../.." && . lab/scenarios/lib.sh

H='X-Requested-With: lab-scenario'
ids=""
# block VALUE: adds a reject entry through the API; prints its ID.
block() {
    curl -s -X POST -H "$H" -H 'Content-Type: application/json' "$API/blocklist" \
        -d "{\"value\":\"$1\",\"note\":\"scenario $TOKEN\"}" | jq -r '.id // empty'
}
cleanup() {
    for id in $ids; do curl -s -o /dev/null -X DELETE -H "$H" "$API/blocklist/$id"; done
    ids=""
}
trap cleanup EXIT INT TERM
# ran PHASE JSON: how many plugins of PHASE ran (the record lists the
# skipped ones too, with "skipped": "early stop").
ran() { printf '%s' "$2" | jq --arg p "$1" '[.runs[] | select(.phase == $p and (.skipped // "") == "")] | length'; }
# skipped PHASE JSON: how many plugins of PHASE early stop skipped.
skipped() { printf '%s' "$2" | jq --arg p "$1" '[.runs[] | select(.phase == $p and .skipped == "early stop")] | length'; }
# mail FROM SUBJECT: a harmless note from the attacker's network.
mail() {
    send attacker --tls --from "$1" --to alice@corp.test --header "Subject: $2" \
        --body "Hello Alice, just checking that you received our catalogue. Regards"
}

say "payroll@evil.test writes before anyone has blocked it."
subj="$TOKEN bl-before"
out=$(mail payroll@evil.test "$subj")
expect_reply "the message is accepted" '^250 ' "$out"
msg=$(message "$subj") || { bad "the gateway recorded the message"; finish; }
describe "$msg"
check "no BLOCK-SENDER finding yet" sh -c '! printf "%s" "$1" | jq -e "any(.findings[]; .rule_id == \"BLOCK-SENDER\")"' _ "$msg"

say "The operator blocks the address payroll@evil.test (reject)."
id=$(block Payroll@Evil.test)
check "the API added the entry" test -n "$id"
ids="$ids $id"
check "the value is stored lower case" test "$(curl -s "$API/blocklist/$id" | jq -r .value)" = payroll@evil.test

subj="$TOKEN bl-address"
out=$(mail payroll@evil.test "$subj")
expect_reply "the next message is refused during the SMTP dialogue" '^550 5\.7\.1 Message rejected, reference [0-9A-Z]{26}$' "$out"
msg=$(message "$subj") || { bad "the gateway recorded the message"; finish; }
describe "$msg"
say "plugins run: $(printf '%s' "$msg" | jq -r '[.runs[] | select(.skipped == null) | .plugin] | join(" ")'); skipped by early stop: $(printf '%s' "$msg" | jq -r '[.runs[] | select(.skipped == "early stop") | .plugin] | join(" ")')"
check "BLOCK-SENDER fired" has_rule "$msg" BLOCK-SENDER
check "the verdict is reject" test "$(printf '%s' "$msg" | disposition)" = reject
check "early stop: no network plugin ran (no SPF, feed or RDAP lookup)" test "$(ran network "$msg")" -eq 0
check "early stop: the network and expensive plugins are listed as skipped" test "$(skipped network "$msg")" -gt 0 -a "$(skipped expensive "$msg")" -gt 0
check "early stop: no expensive plugin ran (no page fetch, no model call)" test "$(ran expensive "$msg")" -eq 0
check "the finding names the entry" test "$(printf '%s' "$msg" | annotation blocklist.entries)" = "$id"
check "nothing reached alice" test "$(in_mailbox alice@corp.test "$subj")" = 0

say "Another address of the same domain still passes: only the address is blocked."
subj="$TOKEN bl-other"
out=$(mail hr@evil.test "$subj")
expect_reply "hr@evil.test is accepted" '^250 ' "$out"
msg=$(message "$subj") || { bad "the gateway recorded the message"; finish; }
check "no BLOCK-SENDER finding for hr@evil.test" sh -c '! printf "%s" "$1" | jq -e "any(.findings[]; .rule_id == \"BLOCK-SENDER\")"' _ "$msg"

say "The operator blocks the domain evil.test; it covers its subdomains too."
id=$(block evil.test)
check "the API added the domain entry" test -n "$id"
ids="$ids $id"
subj="$TOKEN bl-domain"
out=$(mail hr@evil.test "$subj")
expect_reply "hr@evil.test is now refused" '^550 5\.7\.1 ' "$out"
subj="$TOKEN bl-sub"
out=$(send attacker --tls --from mallory@evil.test --to alice@corp.test \
    --header "From: Billing <billing@mail.evil.test>" --header "Subject: $subj" --body "Invoice attached. Regards")
expect_reply "a subdomain in the From header is refused" '^550 5\.7\.1 ' "$out"
msg=$(message "$subj") || { bad "the gateway recorded the message"; finish; }
check "the evidence names the From header" sh -c 'printf "%s" "$1" | jq -e "any(.findings[]; .rule_id == \"BLOCK-SENDER\" and (.evidence | contains(\"header.From billing@mail.evil.test\")))"' _ "$msg"

say "An unrelated sender is not affected."
subj="$TOKEN bl-partner"
out=$(send partner --tls --from carol@partner.test --to alice@corp.test --header "Subject: $subj" \
    --body "Hi Alice, see you on Thursday. Carol")
expect_reply "carol@partner.test is accepted" '^250 ' "$out"
msg=$(message "$subj") || { bad "the gateway recorded the message"; finish; }
check "no BLOCK-SENDER finding for the partner" sh -c '! printf "%s" "$1" | jq -e "any(.findings[]; .rule_id == \"BLOCK-SENDER\")"' _ "$msg"

say "The partner's domain cannot be blocked by mistake."
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "$H" -H 'Content-Type: application/json' \
    "$API/blocklist" -d '{"value":"partner.test"}')
check "partner.test needs force (409)" test "$code" = 409
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "$H" -H 'Content-Type: application/json' \
    "$API/blocklist" -d '{"value":"corp.test","force":true}')
check "the own domain corp.test is refused even with force (409)" test "$code" = 409

say "The entries are removed; evil.test mail passes again."
cleanup
subj="$TOKEN bl-after"
out=$(mail payroll@evil.test "$subj")
expect_reply "payroll@evil.test is accepted again" '^250 ' "$out"
check "the audit log has the additions and deletions" sh -c \
    '[ "$(curl -s "$1/audit?limit=50" | jq "[.items[] | select(.action | startswith(\"blocklist.\"))] | length")" -ge 4 ]' _ "$API"
finish
