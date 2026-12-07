#!/bin/sh
# Newly registered domains (domain-age plugin, RDAP).
#
# NOT YET RUN IN THE LAB: written with the plugin, verified offline only
# (go test ./internal/plugins/domainage ./cmd/lab-rdap).
#
# Phishing domains are used within days of their registration. The
# domain-age plugin asks the registry (RDAP) when the sender's domain and
# each link domain were registered; in the lab a stand-in RDAP server
# (cmd/lab-rdap, 10.77.0.40) says evil.test and c0rp.test are a few days
# old and partner.test eight years. Only the registrable domain is sent to
# the registry, never the URL or the recipient. Unknown domains give
# nothing, and a young domain alone tags a message at most.
cd "$(dirname "$0")/../.." && . lab/scenarios/lib.sh

say "A harmless note from news@evil.test, no link: the sender's domain is 3 days old."
subj="$TOKEN new-sender"
out=$(send attacker --tls --from news@evil.test --to alice@corp.test --header "Subject: $subj" \
    --body "Hello Alice, just checking that you received our catalogue. Regards")
expect_reply "the message is accepted, never deferred" '^250 ' "$out"
msg=$(message "$subj") || { bad "the gateway recorded the message"; finish; }
describe "$msg"
say "newest domain: $(printf '%s' "$msg" | annotation domain.newest), $(printf '%s' "$msg" | annotation domain.age.min_days) days"
check "the new sender rule fired (DOMAIN-NEW-SENDER)" has_rule "$msg" DOMAIN-NEW-SENDER
check "the newest domain is evil.test" test "$(printf '%s' "$msg" | annotation domain.newest)" = evil.test
check "its age is under a week" test "$(printf '%s' "$msg" | annotation domain.age.min_days)" -lt 7
check "the plugin alone does not quarantine (DOMAIN- findings below 10)" test "$(family_score "$msg" DOMAIN-)" -lt 10

say "A partner's mail with a link to www.c0rp.test: an old sender, a new link domain."
subj2="$TOKEN new-link"
out=$(send partner --tls --from carol@partner.test --to alice@corp.test --header "Subject: $subj2" \
    --body "Hi Alice, the shared folder moved: https://www.c0rp.test/share/q4 Carol")
expect_reply "the message is accepted" '^250 ' "$out"
msg2=$(message "$subj2") || { bad "the gateway recorded the message"; finish; }
describe "$msg2"
check "the new link rule fired (DOMAIN-NEW-LINK)" has_rule "$msg2" DOMAIN-NEW-LINK
check "no new sender finding for the partner" sh -c '! printf "%s" "$1" | jq -e "any(.findings[]; .rule_id == \"DOMAIN-NEW-SENDER\")" >/dev/null' _ "$msg2"

say "Near miss: the partner links to its own site; partner.test is listed and old."
subj3="$TOKEN old-domain"
out=$(send partner --tls --from carol@partner.test --to alice@corp.test --header "Subject: $subj3" \
    --body "Hi Alice, our new price list: https://www.partner.test/prices Carol")
expect_reply "the message is accepted" '^250 ' "$out"
msg3=$(message "$subj3") || { bad "the gateway recorded the message"; finish; }
describe "$msg3"
check "no DOMAIN finding" test "$(printf '%s' "$msg3" | jq '[.findings[] | select(.rule_id | startswith("DOMAIN-"))] | length')" -eq 0
check "the message is delivered untagged" test "$(printf '%s' "$msg3" | disposition)" = accept
finish
