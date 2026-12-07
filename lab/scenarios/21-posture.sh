#!/bin/sh
# Domain posture of corp.test: DNS checks, reports, hostile reports.
#
# The gateway checks its own domain every hour and on demand: SPF, the
# published DKIM key against the signing key, DMARC, MX, STARTTLS and the
# certificates of the MX and the submission and IMAPS endpoints, MTA-STS,
# TLS-RPT and reverse DNS. The scenario starts from a clean state, then
# publishes a second SPF record in the lab DNS, which makes SPF a permanent
# error at every receiver: the check turns fail with spf.multiple and the
# problem appears on the dashboard. The zone is put back and the check goes
# back to ok. Then the partner's server sends a DMARC aggregate report and
# a TLS-RPT report to the report addresses; they are parsed and counted,
# our own address apart from the forger's. Last, a report that inflates to
# more than 10 MiB is refused by the parser and the mail is still
# delivered. The original zone is restored on exit, even on failure.
cd "$(dirname "$0")/../.." && . lab/scenarios/lib.sh

H='X-Requested-With: lab-scenario'
work=$(mktemp -d)
broken=0
restore_zone() {
    lab/dc run --rm --no-deps lab-init >/dev/null 2>&1
    lab/dc restart dns >/dev/null 2>&1
}
# cleanup: on an early exit, the original zone and a fresh check, so the
# console does not keep showing the broken SPF until the next hourly run.
cleanup() {
    if [ $broken = 1 ]; then
        broken=0
        restore_zone
        for _ in $(seq 1 30); do [ "$(spf_records)" = 1 ] && break; sleep 1; done
        recheck >/dev/null
    fi
    rm -rf "$work"
}
trap cleanup EXIT
trap 'cleanup; exit 1' INT TERM

# recheck: a manual run of corp.test, waiting until it has finished. A run
# started less than 15 s ago answers 429; the loop waits that out.
recheck() {
    for _ in $(seq 1 90); do
        code=$(curl -s -o "$work/check.json" -w '%{http_code}' -X POST -H "$H" \
            -H 'Content-Type: application/json' -d '{"domain":"corp.test"}' "$API/posture/check")
        case $code in
            200) return 0 ;;
            202) until [ "$(curl -s "$API/posture" | jq -r '.running')" = false ]; do sleep 1; done; return 0 ;;
        esac
        sleep 1
    done
    return 1
}
# status FAMILY NAME: the stored status of the check (first target).
status() {
    curl -s "$API/posture/corp.test" | jq -r --arg f "$1" --arg n "$2" \
        '[.checks[] | select(.family == $f and .name == $n)][0] | "\(.status) \(.code)"'
}
problem() { curl -s "$API/stats/problems?since=1h" | jq -e --arg c "$1" 'any(.posture[]; .domain == "corp.test" and .code == $c)'; }
# dns_answers TXT: how many SPF records the lab DNS serves for corp.test.
spf_records() { lab/dc exec -T partner dig +short TXT corp.test @10.77.0.53 | grep -c 'v=spf1'; }

say "1. The state the lab starts from."
recheck || bad "a manual check of corp.test ran"
detail=$(curl -s "$API/posture/corp.test")
say "families: $(printf '%s' "$detail" | jq -r '[.families[] | "\(.family)=\(.status)"] | join(" ")')"
check "SPF, DKIM, DMARC, MX, TLS, MTA-STS, TLS-RPT and PTR are ok (or info)" sh -c \
    'printf "%s" "$1" | jq -e "[.families[] | select(.family | IN(\"spf\",\"dkim\",\"dmarc\",\"mx\",\"tls\",\"mta_sts\",\"tls_rpt\",\"ptr\")) | .status] | length == 8 and all(. == \"ok\" or . == \"info\")"' _ "$detail"
check "the published DKIM key is the dkim-sign key" sh -c 'printf "%s" "$1" | jq -e "any(.checks[]; .code == \"dkim.match\")"' _ "$detail"
check "no posture problem on the dashboard" sh -c "curl -s '$API/stats/problems?since=1h' | jq -e '.posture | length == 0'"

say "2. A second SPF record is published for corp.test (a common mistake when adding a mail service)."
broken=1
lab/dc run --rm --no-deps lab-init sh -c \
    'printf "@ IN TXT \"v=spf1 include:mailer.example -all\"\n" >> /out/zones/corp.test.zone' >/dev/null 2>&1
lab/dc restart dns >/dev/null 2>&1
until [ "$(spf_records)" = 2 ]; do sleep 1; done
say "the lab DNS now serves $(spf_records) SPF records"
recheck || bad "a manual check of corp.test ran"
st=$(status spf record)
say "spf/record: $st"
check "SPF turns fail with spf.multiple" test "$st" = "fail spf.multiple"
check "the problem is listed in /api/stats/problems" problem spf.multiple
check "the status change is in the history" sh -c "curl -s '$API/posture/corp.test' | jq -e 'any(.changes[]; .family == \"spf\" and .to == \"fail\" and .code == \"spf.multiple\")'"

say "3. The zone is put back."
restore_zone
broken=0
until [ "$(spf_records)" = 1 ]; do sleep 1; done
recheck || bad "a manual check of corp.test ran"
st=$(status spf record)
say "spf/record: $st"
check "SPF is ok again" test "$st" = "ok spf.present"
check "the problem is gone" sh -c "! curl -s '$API/stats/problems?since=1h' | jq -e 'any(.posture[]; .code == \"spf.multiple\")'"

say "4. The partner's server sends a DMARC aggregate report and a TLS-RPT report."
begin=$(( $(date +%s) - 86400 )) end=$(date +%s)
rid="$TOKEN-dmarc"
cat > "$work/report.xml" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<feedback>
  <report_metadata><org_name>Partner Test GmbH</org_name><email>noreply-dmarc@partner.test</email>
    <report_id>$rid</report_id><date_range><begin>$begin</begin><end>$end</end></date_range></report_metadata>
  <policy_published><domain>corp.test</domain><adkim>r</adkim><aspf>r</aspf><p>reject</p><sp>reject</sp><pct>100</pct></policy_published>
  <record><row><source_ip>10.77.0.10</source_ip><count>12</count>
      <policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>pass</spf></policy_evaluated></row>
    <identifiers><header_from>corp.test</header_from><envelope_from>corp.test</envelope_from></identifiers>
    <auth_results><dkim><domain>corp.test</domain><selector>lab</selector><result>pass</result></dkim><spf><domain>corp.test</domain><result>pass</result></spf></auth_results></record>
  <record><row><source_ip>10.77.0.66</source_ip><count>3</count>
      <policy_evaluated><disposition>reject</disposition><dkim>fail</dkim><spf>fail</spf></policy_evaluated></row>
    <identifiers><header_from>corp.test</header_from><envelope_from>corp.test</envelope_from></identifiers>
    <auth_results><spf><domain>corp.test</domain><result>fail</result></spf></auth_results></record>
</feedback>
EOF
gzip -c "$work/report.xml" > "$work/report.xml.gz"
start=$(date -u -d "@$begin" +%Y-%m-%dT%H:%M:%SZ) stop=$(date -u -d "@$end" +%Y-%m-%dT%H:%M:%SZ)
cat > "$work/tlsrpt.json" <<EOF
{"organization-name":"Partner Test GmbH","date-range":{"start-datetime":"$start","end-datetime":"$stop"},
 "contact-info":"tlsrpt@partner.test","report-id":"$TOKEN-tls",
 "policies":[{"policy":{"policy-type":"sts","policy-string":["version: STSv1","mode: enforce","mx: mail.corp.test","max_age: 604800"],
   "policy-domain":"corp.test","mx-host":["mail.corp.test"]},
  "summary":{"total-successful-session-count":40,"total-failure-session-count":2},
  "failure-details":[{"result-type":"certificate-expired","sending-mta-ip":"10.77.0.30","receiving-mx-hostname":"mail.corp.test","receiving-ip":"10.77.0.10","failed-session-count":2}]}]}
EOF
gzip -c "$work/tlsrpt.json" > "$work/tlsrpt.json.gz"
# upload FILE NAME: the file into the partner container as /tmp/NAME.
upload() { lab/dc exec -T partner sh -c "cat > /tmp/$2" < "$1"; }
upload "$work/report.xml.gz" "corp.test!partner.test!$begin!$end.xml.gz"
upload "$work/tlsrpt.json.gz" "partner.test!corp.test!$begin!$end.json.gz"
subj="$TOKEN posture-dmarc"
out=$(send partner --tls --from noreply-dmarc@partner.test --to dmarc-reports@corp.test \
    --header "Subject: $subj" --body "DMARC aggregate report" \
    --attach-type application/gzip --attach-name "corp.test!partner.test!$begin!$end.xml.gz" \
    --attach "@/tmp/corp.test!partner.test!$begin!$end.xml.gz")
expect_reply "the DMARC report is accepted" '^250 ' "$out"
msg=$(message "$subj") || { bad "the gateway recorded the DMARC report mail"; finish; }
say "annotations: status=$(printf '%s' "$msg" | annotation reports.status) kind=$(printf '%s' "$msg" | annotation reports.kind) authenticated=$(printf '%s' "$msg" | annotation reports.authenticated)"
check "the plugin accepted it as a DMARC report" test "$(printf '%s' "$msg" | annotation reports.status)" = accepted
check "the report mail passed DMARC, so it is marked authenticated" test "$(printf '%s' "$msg" | annotation reports.authenticated)" = true
check "the plugin scored nothing" test "$(printf '%s' "$msg" | jq '[.findings[] | select(.plugin == "reports")] | length')" = 0
tsubj="$TOKEN posture-tlsrpt"
out=$(send partner --tls --from tlsrpt@partner.test --to tlsrpt@corp.test \
    --header "Subject: $tsubj" --header "TLS-Report-Domain: corp.test" --header "TLS-Report-Submitter: partner.test" \
    --body "TLS report" --attach-type application/tlsrpt+gzip \
    --attach-name "partner.test!corp.test!$begin!$end.json.gz" --attach "@/tmp/partner.test!corp.test!$begin!$end.json.gz")
expect_reply "the TLS report is accepted" '^250 ' "$out"
tmsg=$(message "$tsubj") || { bad "the gateway recorded the TLS report mail"; finish; }
check "the plugin accepted it as a TLS report" test "$(printf '%s' "$tmsg" | annotation reports.status)/$(printf '%s' "$tmsg" | annotation reports.kind)" = accepted/tlsrpt
reports() { curl -s "$API/posture/corp.test/reports?since=7d"; }
stored() { reports | jq -e --arg d "$rid" --arg t "$TOKEN-tls" 'any(.dmarc.list[]; .report_id == $d) and any(.tls.list[]; .report_id == $t)' >/dev/null; }
for _ in $(seq 1 30); do stored && break; sleep 0.5; done
rep=$(reports)
check "both reports are stored" stored
# The aggregate adds up every run of the scenario; the report itself shows
# what this one carried.
rkey=$(printf '%s' "$rep" | jq -r --arg d "$rid" '[.dmarc.list[] | select(.report_id == $d)][0].id')
one=$(curl -s "$API/posture/corp.test/reports/$rkey")
row() { printf '%s' "$one" | jq -r --arg ip "$1" '[.records[] | select(.source_ip == $ip)][0] | "count=\(.count) dkim=\(.dkim_aligned) spf=\(.spf_aligned) disposition=\(.disposition)"'; }
ours() { printf '%s' "$rep" | jq -r --arg ip "$1" '[.dmarc.sources[] | select(.ip == $ip)][0].ours'; }
say "10.77.0.10: $(row 10.77.0.10) ours=$(ours 10.77.0.10)"
say "10.77.0.66: $(row 10.77.0.66) ours=$(ours 10.77.0.66)"
check "our outbound address: 12 messages passing, marked as ours" sh -c '[ "$1 $2" = "count=12 dkim=pass spf=pass disposition=none true" ]' _ "$(row 10.77.0.10)" "$(ours 10.77.0.10)"
check "the forger's address: 3 messages failing and rejected, not ours" sh -c '[ "$1 $2" = "count=3 dkim=fail spf=fail disposition=reject false" ]' _ "$(row 10.77.0.66)" "$(ours 10.77.0.66)"
say "TLS: $(printf '%s' "$rep" | jq -r '"\(.tls.success) successful, \(.tls.failure) failed sessions; " + ([.tls.failure_types[] | "\(.label) \(.count)"] | join(", "))')"
check "the TLS failure is counted by type" sh -c 'printf "%s" "$1" | jq -e "any(.tls.failure_types[]; .label == \"certificate-expired\" and .count >= 2)"' _ "$rep"
out=$(send partner --tls --from noreply-dmarc@partner.test --to dmarc-reports@corp.test \
    --header "Subject: $subj again" --body "DMARC aggregate report" \
    --attach-type application/gzip --attach-name "corp.test!partner.test!$begin!$end.xml.gz" \
    --attach "@/tmp/corp.test!partner.test!$begin!$end.xml.gz")
message "$subj again" >/dev/null || bad "the gateway recorded the repeated report mail"
# Reports are stored in arrival order: once a later report is there, the
# repeated one has been handled.
sed "s/$TOKEN-tls/$TOKEN-tls2/" "$work/tlsrpt.json" | gzip -c > "$work/tlsrpt2.json.gz"
upload "$work/tlsrpt2.json.gz" tls2.json.gz
send partner --tls --from tlsrpt@partner.test --to tlsrpt@corp.test --header "Subject: $tsubj 2" \
    --body "TLS report" --attach-type application/tlsrpt+gzip --attach-name tls2.json.gz --attach @/tmp/tls2.json.gz >/dev/null
for _ in $(seq 1 30); do reports | jq -e --arg t "$TOKEN-tls2" 'any(.tls.list[]; .report_id == $t)' >/dev/null && break; sleep 0.5; done
check "the same report sent twice is stored once" test "$(reports | jq --arg d "$rid" '[.dmarc.list[] | select(.report_id == $d)] | length')" = 1

say "5. A hostile report: 11 MiB of zeros, about 11 KiB gzipped."
head -c 11534336 /dev/zero | gzip -9 -c > "$work/bomb.xml.gz"
say "compressed size: $(wc -c < "$work/bomb.xml.gz") bytes"
upload "$work/bomb.xml.gz" bomb.xml.gz
hsubj="$TOKEN posture-bomb"
out=$(send partner --tls --from noreply-dmarc@partner.test --to dmarc-reports@corp.test \
    --header "Subject: $hsubj" --body "DMARC aggregate report" \
    --attach-type application/gzip --attach-name "corp.test!partner.test!0!1.xml.gz" --attach @/tmp/bomb.xml.gz)
expect_reply "the mail is accepted" '^250 ' "$out"
hmsg=$(message "$hsubj") || { bad "the gateway recorded the hostile report mail"; finish; }
say "annotations: status=$(printf '%s' "$hmsg" | annotation reports.status) error=$(printf '%s' "$hmsg" | annotation reports.error)"
check "the parser refused it (reports.status=error)" test "$(printf '%s' "$hmsg" | annotation reports.status)" = error
check "the verdict is accept" test "$(printf '%s' "$hmsg" | disposition)" = accept
check "it was delivered to the report mailbox" wait_mailbox dmarc-reports@corp.test "$hsubj" 1
check "the gateway still answers" sh -c "curl -sf -o /dev/null '$API/stats/overview'"
finish
