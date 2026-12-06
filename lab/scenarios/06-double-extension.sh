#!/bin/sh
# An executable with a double extension.
#
# "invoice.pdf.exe" shows as invoice.pdf where extensions are hidden. The
# extractor detects the real type from the content (a Windows executable,
# "MZ"), and the heuristics plugin fires two rules: an executable
# attachment, and a name that hides its extension. Together they reach the
# quarantine threshold: the message is accepted (so the sender learns
# nothing), held by the gateway, and never reaches the mailbox. An analyst
# can release it from the web UI if it was a mistake.
cd "$(dirname "$0")/../.." && . lab/scenarios/lib.sh

say "Attachment invoice.pdf.exe, declared as application/pdf, content starts with MZ."
subj="$TOKEN double-ext"
out=$({ headers 'Accounts <billing@evil.test>' alice@corp.test "$subj" 'multipart/mixed; boundary="b"'
        printf '%s\n' '' --b 'Content-Type: text/plain' '' 'Please see the attached invoice.' \
            --b 'Content-Type: application/pdf; name="invoice.pdf.exe"' \
            'Content-Disposition: attachment; filename="invoice.pdf.exe"' \
            'Content-Transfer-Encoding: base64' '' \
            'TVqQAAMAAAAEAAAA//8AAFRoaXMgcHJvZ3JhbSBjYW5ub3QgYmUgcnVuIGluIERPUyBtb2RlLg==' --b--; } \
    | send attacker --tls --from billing@evil.test --to alice@corp.test --data -)
expect_reply "the message is accepted (the sender learns nothing)" '^250 ' "$out"
msg=$(message "$subj") || { bad "the gateway recorded the message"; finish; }
describe "$msg"
check "HEUR-ATTACHMENT-DOUBLE-EXT fired" has_rule "$msg" HEUR-ATTACHMENT-DOUBLE-EXT
check "HEUR-ATTACHMENT-EXECUTABLE fired" has_rule "$msg" HEUR-ATTACHMENT-EXECUTABLE
check "the message is held in quarantine" test "$(printf '%s' "$msg" | jq -r .state)" = held
sleep 2
check "nothing reached alice" test "$(in_mailbox alice@corp.test "$subj")" = 0
finish
