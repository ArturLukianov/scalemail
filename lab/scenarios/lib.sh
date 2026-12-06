# Shared helpers of the lab scenarios. Sourced by every scenario script, which
# runs from the repository root. Needs the running lab (make lab-up), curl and
# jq on the host.

MX=mail.corp.test
API=http://127.0.0.1:${UI_PORT:-8080}/api
TOKEN=${TOKEN:-scn-$(date +%s)}
SCENARIO=$(basename "$0" .sh)
failed=0

# say TEXT...: a line of narration for the demo.
say() { printf '  | %s\n' "$*"; }

# ok NAME / bad NAME: one check result.
ok() { printf '  ok    %s\n' "$*"; }
bad() { printf '  FAIL  %s\n' "$*"; failed=1; }

# check NAME COMMAND...: ok when COMMAND succeeds.
check() {
    name=$1; shift
    if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi
}

# finish: exit status of the scenario.
finish() { exit $failed; }

# send WHO SWAKS-ARGS...: SMTP from the lab container WHO (partner or
# attacker) to our MX; prints the transcript.
send() {
    who=$1; shift
    lab/dc exec -T "$who" swaks --server "$MX" --tls-ca-path /certs/ca.pem --tls-verify "$@" 2>&1
}

# reply OUTPUT: the server's last answer in a swaks transcript ("250 2.0.0 ...").
reply() {
    printf '%s\n' "$1" | grep -E '^<[~*-]*\*? +[0-9]{3}[ -]' | grep -vE '^<[~*-]*\*? +(221|354)' \
        | tail -1 | sed -E 's/^<[~*-]*\*? +//'
}

# expect_reply NAME PATTERN OUTPUT: ok when the last answer matches PATTERN.
expect_reply() {
    r=$(reply "$3")
    if printf '%s\n' "$r" | grep -Eq "$2"; then ok "$1 ($r)"; else bad "$1 (got: ${r:-nothing}; wanted: $2)"; fi
}

# message SUBJECT: the API's full record of the newest message with SUBJECT,
# waiting up to 15 s for the gateway to record it.
message() {
    for _ in $(seq 1 30); do
        id=$(curl -s -G "$API/messages" --data-urlencode "q=$1" --data-urlencode limit=1 \
            | jq -r '.items[0].id // empty')
        if [ -n "$id" ]; then
            curl -s "$API/messages/$id"
            return 0
        fi
        sleep 0.5
    done
    return 1
}

# Fields of a message record (read from standard input).
score() { jq -r '.score'; }
disposition() { jq -r '.disposition'; }
rules() { jq -r '[.findings[].rule_id] | unique | join(" ")'; }
annotation() { jq -r --arg k "$1" '.annotations[$k] // empty'; }

# describe JSON: one narration line with the verdict and the rules.
describe() {
    say "verdict: $(printf '%s' "$1" | disposition), score $(printf '%s' "$1" | score), rules: $(printf '%s' "$1" | rules)"
}

# has_rule JSON RULE: the message has a finding of RULE.
has_rule() { printf '%s' "$1" | jq -e --arg r "$2" 'any(.findings[]; .rule_id == $r)' >/dev/null; }

# flagged JSON: tagged, held or rejected, not delivered as clean.
flagged() { [ "$(printf '%s' "$1" | disposition)" != accept ]; }

# family_score JSON PREFIX: the sum of the scores of findings whose rule ID
# starts with PREFIX ("HEUR-", "LLM-").
family_score() {
    printf '%s' "$1" | jq --arg p "$2" '[.findings[] | select(.rule_id | startswith($p)) | .score] | add // 0'
}

# in_mailbox USER SUBJECT: how many messages with SUBJECT are in USER's inbox.
in_mailbox() {
    lab/dc exec -T partner curl -s --cacert /certs/ca.pem \
        --connect-to "$MX:993:dovecot:993" -u "$1:labpass" \
        "imaps://$MX/INBOX" -X "SEARCH SUBJECT \"$2\"" | tr -d '\r' | awk '/SEARCH/ {print NF-2}'
}

# wait_mailbox USER SUBJECT N: wait up to 15 s until N messages are there.
wait_mailbox() {
    for _ in $(seq 1 30); do
        [ "$(in_mailbox "$1" "$2")" = "$3" ] && return 0
        sleep 0.5
    done
    return 1
}

# headers FROM TO SUBJECT [CONTENT-TYPE]: the header block of a raw message.
headers() {
    printf 'From: %s\nTo: %s\nSubject: %s\nDate: %s\nMessage-ID: <%s.%s@scenario.test>\nMIME-Version: 1.0\nContent-Type: %s\n' \
        "$1" "$2" "$3" "$(date -R)" "$TOKEN" "$SCENARIO" "${4:-text/plain; charset=utf-8}"
}

# attack_sample ID SUBJECT: a message of the modern-attack set
# (lab/attacks/samples/ID.eml, inert) with its subject replaced by SUBJECT.
attack_sample() {
    sed "1,/^Subject: /s/^Subject: .*/Subject: $2/" "lab/attacks/samples/$1.eml"
}

# wait_healthy SERVICE: wait up to 60 s for the container's health check.
wait_healthy() {
    for _ in $(seq 1 60); do
        st=$(docker inspect -f '{{.State.Health.Status}}' "$(lab/dc ps -q "$1")" 2>/dev/null)
        [ "$st" = healthy ] && return 0
        sleep 1
    done
    return 1
}
