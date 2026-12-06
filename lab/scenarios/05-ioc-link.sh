#!/bin/sh
# A link from an indicator feed.
#
# The message itself looks harmless: a short note with one link and nothing
# a rule could object to. But the link is on a threat-intelligence list (in
# the lab, lab/feeds/evil-test.txt, read as the feed "lab-evil"). The IoC
# plugin matches the normalized URL against its in-memory copy of the feeds;
# it never fetches the link.
cd "$(dirname "$0")/../.." && . lab/scenarios/lib.sh

say "One link, http://login.evil.test/account/verify, listed in the lab feed."
subj="$TOKEN ioc-link"
out=$(send attacker --tls --from news@evil.test --to alice@corp.test --header "Subject: $subj" \
    --body "Hi Alice, the document we talked about: http://login.evil.test/account/verify")
expect_reply "the message is accepted or refused, never deferred" '^(250|550) ' "$out"
msg=$(message "$subj") || { bad "the gateway recorded the message"; finish; }
describe "$msg"
check "the feed matched the URL (IOC-URL-MATCH)" has_rule "$msg" IOC-URL-MATCH
check "the message is flagged (tag or stronger)" flagged "$msg"
finish
