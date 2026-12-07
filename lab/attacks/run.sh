#!/bin/sh
# Sends the modern-attack samples (lab/attacks/samples, see manifest.tsv)
# through the running lab and prints a matrix: verdict, score, rules,
# whether the LLM stage ran and what it said, and whether the outcome is at
# least the sample's minimum (attacks) or clean (legitimate look-alikes).
# Needs the running lab (make lab-up), curl and jq.
#
#   lab/attacks/run.sh                      all samples, lab configuration
#   lab/attacks/run.sh cf- hs-1             only ids starting so
#   lab/attacks/run.sh --out FILE           also write the matrix (Markdown) to FILE
#   lab/attacks/run.sh --langs ru,zh        the multilingual samples (manifest-i18n.tsv)
#       of these languages instead of the English set, with a summary per
#       language and set (tuned, heldout); "all" for every language
#   lab/attacks/run.sh --static [--langs ru,zh]
#       no lab: the per-language report of the static pipeline (go test
#       TestStaticReport), with the LLM gate evaluated offline
#   lab/attacks/run.sh --llm local [--model qwen3:14b] [--llm-all]
#       use Ollama on the host for the LLM stage instead of the lab's fake
#       backend (the mechanism of the corpus measurements: an ollama-forward
#       container, eval/plugin-llm.yaml.in); --llm-all also asks the model
#       about mail below the gate (score under 3 and no account topic), but
#       still not about trusted senders. The lab configuration is restored
#       at the end. Never a paid API.
#
# Each sample's subject gets a run token and its number, nothing else that
# would tell a model what the sample is meant to be.
set -u
cd "$(dirname "$0")/../.."

out= llm= model=qwen3:14b llmall=0 langs= static=0
while [ $# -gt 0 ]; do
    case $1 in
    --out) out=$2; shift 2 ;;
    --llm) llm=$2; shift 2 ;;
    --model) model=$2; shift 2 ;;
    --llm-all) llmall=1; shift ;;
    --langs) langs=$2; shift 2 ;;
    --static) static=1; shift ;;
    --*) sed -n '2,/^set -u/p' "$0" | sed 's/^# \{0,1\}//; /^set -u/d'; exit 2 ;;
    *) break ;;
    esac
done
[ "$langs" = all ] && langs=en,ru,uk,zh,de
if [ $static = 1 ]; then
    l=$langs; [ -n "$l" ] || l=en,ru,uk,zh,de
    # go test hides a passing test's output, so the report goes to a file.
    f=${out:-$(mktemp)}
    case $f in /*) ;; *) f=$PWD/$f ;; esac
    go test ./lab/attacks -run '^TestStaticReport$' -count=1 -args -report "$f" -langs "$l" >&2 || exit 1
    cat "$f"
    [ -n "$out" ] || rm -f "$f"
    exit 0
fi
command -v jq >/dev/null || { echo "run.sh: jq is required" >&2; exit 2; }
API=http://127.0.0.1:${UI_PORT:-8080}/api
curl -sf -o /dev/null "$API/stats/overview" \
    || { echo "run.sh: the gateway API is not reachable; run make lab-up first" >&2; exit 2; }

[ -z "$llm" ] || [ "$llm" = local ] || { echo "run.sh: --llm accepts only local" >&2; exit 2; }

MX=mail.corp.test
TOKEN="atk-$(date +%s)"
tmp=$(mktemp -d)
ev() { docker compose --env-file lab/lab.env -f compose.yaml -f compose.lab.yaml -f eval/compose.eval.yaml "$@"; }

restore() {
    if [ -n "$llm" ] || [ $llmall = 1 ]; then
        echo "run.sh: restoring the lab configuration" >&2
        ev --profile ollama rm -sf ollama-forward >/dev/null 2>&1 || true
        env -u GATEWAY_CONFIG -u PLUGIN_LLM_CONFIG -u PLUGIN_LLM_ORDER \
            docker compose --env-file lab/lab.env -f compose.yaml -f compose.lab.yaml \
            up -d --wait --force-recreate gateway plugin-llm >/dev/null 2>&1 \
            || echo "run.sh: WARNING: restoring the lab failed; run make lab-up" >&2
        rm -f lab/attacks/.gateway-llm-all.yaml lab/attacks/.plugin-llm-local.yaml
    fi
    rm -rf "$tmp"
}
trap restore EXIT
trap 'exit 130' INT TERM

llmcol="LLM (fake)"
if [ $llmall = 1 ]; then
    # The LLM entry's gate is the only when that starts with "(score >= 3"
    # and ends with "score < 20" plus the trust clause; asking on all mail
    # keeps the trust clause.
    sed 's/^    when: (score >= 3 .*) \&\& score < 20 \&\& annotations\["trust.sender"\]/    when: score < 20 \&\& annotations["trust.sender"]/' lab/gateway.yaml > "$tmp/gateway.yaml"
    grep -q '^    when: score < 20 && annotations\["trust.sender"\]' "$tmp/gateway.yaml" || { echo "run.sh: could not rewrite the llm when clause" >&2; exit 1; }
    cp "$tmp/gateway.yaml" lab/attacks/.gateway-llm-all.yaml
    export GATEWAY_CONFIG=./lab/attacks/.gateway-llm-all.yaml
fi
if [ "$llm" = local ]; then
    llmcol="LLM ($model)"
    sed "s|@MODEL@|$model|" eval/plugin-llm.yaml.in > lab/attacks/.plugin-llm-local.yaml
    export PLUGIN_LLM_CONFIG=./lab/attacks/.plugin-llm-local.yaml PLUGIN_LLM_ORDER=local
    ev --profile ollama up -d ollama-forward >/dev/null 2>&1
    lab/dc exec -T partner curl -sf -m 5 -o /dev/null http://10.77.0.1:11434/api/version \
        || { echo "run.sh: Ollama is not reachable through ollama-forward" >&2; exit 1; }
    curl -sf -o /dev/null http://127.0.0.1:11434/api/generate \
        -d "{\"model\":\"$model\",\"prompt\":\"ok\",\"stream\":false,\"keep_alive\":\"30m\",\"options\":{\"num_predict\":1}}" \
        || { echo "run.sh: Ollama cannot run $model" >&2; exit 1; }
    ev up -d --wait --no-deps --force-recreate plugin-llm >/dev/null 2>&1
fi
if [ -n "$llm" ] || [ $llmall = 1 ]; then
    ev up -d --wait --no-deps --force-recreate gateway >/dev/null 2>&1
    sleep 3
fi
[ $llmall = 1 ] && llmcol="$llmcol, all mail"

# send SAMPLE-FILE SENDER: deliver one rewritten sample; prints the last SMTP reply.
send() {
    from=$(sed -n 's/^From: .*<\([^>]*\)>.*/\1/p; s/^From: \([^<> ]*@[^<> ]*\)$/\1/p' "$1" | head -1)
    case $2 in
    partner)
        lab/dc exec -T partner swaks --server "$MX" --tls-ca-path /certs/ca.pem --tls-verify --tls \
            --from carol@partner.test --to alice@corp.test --no-data-fixup --data - < "$1" 2>&1 ;;
    trusted)
        lab/dc exec -T partner swaks --server "$MX" --tls-ca-path /certs/ca.pem --tls-verify --tls \
            --from "$from" --to alice@corp.test --no-data-fixup --data - < "$1" 2>&1 ;;
    internal)
        lab/dc exec -T partner swaks --server "$MX" --port 587 --tls-ca-path /certs/ca.pem --tls-verify --tls \
            --auth PLAIN --auth-user bob@corp.test --auth-password labpass \
            --from bob@corp.test --to alice@corp.test --no-data-fixup --data - < "$1" 2>&1 ;;
    *)
        case $from in *@evil.test | *.evil.test | *@c0rp.test) env=$from ;; *) env=bounce@evil.test ;; esac
        lab/dc exec -T attacker swaks --server "$MX" --tls-ca-path /certs/ca.pem --tls-verify --tls \
            --from "$env" --to alice@corp.test --no-data-fixup --data - < "$1" 2>&1 ;;
    esac | grep -E '^<[~*-]*\*? +[0-9]{3}[ -]' | grep -vE '^<[~*-]*\*? +(221|354)' | tail -1 | sed -E 's/^<[~*-]*\*? +//'
}

record() {
    for _ in $(seq 1 30); do
        id=$(curl -s -G "$API/messages" --data-urlencode "q=$1" --data-urlencode limit=1 | jq -r '.items[0].id // empty')
        if [ -n "$id" ]; then
            curl -s "$API/messages/$id"
            return 0
        fi
        sleep 0.5
    done
    return 1
}

rank() { case $1 in accept) echo 0 ;; tag) echo 1 ;; quarantine) echo 2 ;; reject) echo 3 ;; *) echo -1 ;; esac; }

matrix="$tmp/matrix.md"
{
    echo "| # | Sample | Class | Variant | Min | Verdict | Score | Rules | $llmcol | OK |"
    echo "|---|---|---|---|---|---|---|---|---|---|"
} > "$matrix"
n=0 sent=0 att=0 attok=0 leg=0 legok=0 lines=""
: > "$tmp/latency"
: > "$tmp/rows"
TAB=$(printf '\t')
if [ -n "$langs" ]; then
    grep -v '^#' lab/attacks/manifest-i18n.tsv \
        | awk -F'\t' -v l=",$langs," 'index(l, "," $8 ",")' > "$tmp/manifest"
else
    grep -v '^#' lab/attacks/manifest.tsv > "$tmp/manifest"
fi
while IFS="$TAB" read -r id class min sender wording technique variant lang set; do
    n=$((n + 1))
    lang=${lang:-en} set=${set:-en}
    if [ $# -gt 0 ]; then
        want=0
        for p in "$@"; do case $id in "$p"*) want=1 ;; esac; done
        [ $want = 1 ] || continue
    fi
    sent=$((sent + 1))
    num=$(printf 'n%02d' "$n")
    tag="$TOKEN-$num"
    # Sent with --no-data-fixup, because swaks would otherwise turn a
    # literal backslash-n (an iCalendar line break) into a real one; so the
    # SMTP framing is done here: CRLF, dot-stuffing, the final dot.
    { sed -e "1,/^Subject: /s/^Subject: /Subject: $tag /" -e 's/^\./../' -e 's/$/\r/' "lab/attacks/samples/$id.eml"
      printf '.\r\n'; } > "$tmp/msg.eml"
    reply=$(send "$tmp/msg.eml" "$sender" </dev/null)
    if msg=$(record "$tag " </dev/null); then
        disp=$(printf '%s' "$msg" | jq -r .disposition)
        score=$(printf '%s' "$msg" | jq -r .score)
        rules=$(printf '%s' "$msg" | jq -r '[.findings[] | select(.score > 0) | .rule_id] | unique | join(" ")')
        llmres=$(printf '%s' "$msg" | jq -r '
            ([.runs[] | select(.plugin == "llm")][0]) as $r
            | if $r == null then "-"
              elif $r.skipped then "not asked"
              elif $r.error then "error"
              else (.annotations["llm.verdict"] // "asked") + (if ([.findings[] | select(.plugin == "llm") | .score] | add // 0) > 0 then " +" + ([.findings[] | select(.plugin == "llm") | .score] | add | tostring) else "" end)
              end')
        printf '%s' "$msg" | jq -r '[.runs[] | select(.plugin == "llm" and (.skipped // "") == "" and (.error // "") == "")][0].metrics | select(.cache_hit != 1) | .latency_ms // empty' >> "$tmp/latency"
    else
        disp="none ($reply)" score=- rules= llmres=-
    fi
    if [ "$class" = legit ]; then
        leg=$((leg + 1)); ok=FP
        [ "$disp" = accept ] && { ok=ok; legok=$((legok + 1)); }
    else
        att=$((att + 1)); ok=MISS
        [ "$(rank "$disp")" -ge "$(rank "$min")" ] && { ok=ok; attok=$((attok + 1)); }
    fi
    case $llmres in -|"not asked"|error) asked1=0 ;; *) asked1=1 ;; esac
    printf '%s\t%s\t%s\t%s\t%s\n' "$lang" "$set" "$class" "$ok" "$asked1" >> "$tmp/rows"
    w=; [ "$wording" = yes ] && w=" (wording)"
    printf '| %s | %s | %s | %s: %s%s | %s | %s | %s | %s | %s | %s |\n' \
        "$n" "$id" "$class" "$technique" "$variant" "$w" "$min" "$disp" "$score" "$rules" "$llmres" "$ok" >> "$matrix"
    printf '%-4s %-32s %-11s %3s  %-30s %s\n' "$ok" "$id" "$disp" "$score" "$llmres" "$rules" >&2
done < "$tmp/manifest"
asked=$(grep -c . "$tmp/latency" 2>/dev/null || echo 0)
median=-
[ "$asked" -gt 0 ] && median=$(sort -n "$tmp/latency" | awk '{v[NR]=$1} END {print (NR%2 ? v[(NR+1)/2] : int((v[NR/2]+v[NR/2+1])/2))}')
{
    echo
    echo "Attacks at or above their minimum outcome: $attok of $att. Legitimate look-alikes delivered untagged: $legok of $leg (run token $TOKEN)."
    echo "LLM stage asked about $asked of $sent messages; median model latency $median ms (cache hits left out)."
    if [ -n "$langs" ]; then
        echo
        echo "| Lang | Set | Attacks | At or above minimum | Model asked (attacks) | Legitimate | Delivered untagged | Model asked (legitimate) |"
        echo "|---|---|---|---|---|---|---|---|"
        awk -F'\t' '{k = $1 "\t" $2; keys[k] = 1
            if ($3 == "legit") { l[k]++; if ($4 == "ok") lo[k]++; la[k] += $5 }
            else { a[k]++; if ($4 == "ok") ao[k]++; aa[k] += $5 } }
            END { for (k in keys) { split(k, p, "\t")
                printf "| %s | %s | %d | %d | %d | %d | %d | %d |\n", p[1], p[2], a[k], ao[k], aa[k], l[k], lo[k], la[k] } }' "$tmp/rows" | sort
    fi
} >> "$matrix"
cat "$matrix"
[ -n "$out" ] && cp "$matrix" "$out"
exit 0
