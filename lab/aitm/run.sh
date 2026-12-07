#!/bin/sh
# Sends the AiTM lure mails (lab/aitm/samples, see manifest.tsv) through the
# running lab under four gateway configurations and prints a matrix of the
# verdicts, so the gateway can be measured honestly against Evilginx-style
# adversary-in-the-middle phishing. The lures point at the inert AiTM
# stand-in (cmd/lab-aitm); nothing is captured. Read eval/results/aitm.md.
#
#   make lab-aitm                       configurations A, B, C
#   lab/aitm/run.sh --llm local         add configuration D (local qwen3:14b)
#   lab/aitm/run.sh --llm local --model qwen3:14b
#   lab/aitm/run.sh --fetch-scripts     add C' (pagecheck with fetch_scripts)
#   lab/aitm/run.sh --out FILE          also write the matrix (Markdown) to FILE
#
# Configurations:
#   A  static stages only (no domain-age, no page check, LLM entry off)
#   B  A + domain-age
#   C  B + page check (static analysis, fetch_scripts default)
#   C' C with fetch_scripts: true (only with --fetch-scripts)
#   D  C + the LLM stage with local qwen3:14b (only with --llm local)
#
# The lab configuration is restored on exit, including on Ctrl-C. Needs the
# running lab (make lab-up), curl and jq. Never a paid API, never an API key.
set -u
cd "$(dirname "$0")/../.."
command -v jq >/dev/null || { echo "run.sh: jq is required" >&2; exit 2; }
API="http://127.0.0.1:${UI_PORT:-8080}/api"
MX=mail.corp.test
curl -sf -o /dev/null "$API/stats/overview" \
    || { echo "run.sh: the gateway API is not reachable; run make lab-up first" >&2; exit 2; }

out= llm= model=qwen3:14b fetchscripts=0
while [ $# -gt 0 ]; do
    case $1 in
    --out) out=$2; shift 2 ;;
    --llm) llm=$2; shift 2 ;;
    --model) model=$2; shift 2 ;;
    --fetch-scripts) fetchscripts=1; shift ;;
    --*) sed -n '2,/^set -u/p' "$0" | sed 's/^# \{0,1\}//; /^set -u/d'; exit 2 ;;
    *) break ;;
    esac
done
[ -z "$llm" ] || [ "$llm" = local ] || { echo "run.sh: --llm accepts only local" >&2; exit 2; }

TOKEN="aitm-$(date +%s)"
tmp=$(mktemp -d)
work=lab/aitm/.work
ev() { docker compose --env-file lab/lab.env -f compose.yaml -f compose.lab.yaml -f eval/compose.eval.yaml "$@"; }

# A config path that does not exist when the gateway is recreated makes Docker
# bind-mount an empty directory there (owned by root), which then poisons the
# next run. Start from a clean work directory; if a leftover is root-owned
# (from a killed run), remove it through a container.
if [ -d "$work" ] && ! rm -rf "$work" 2>/dev/null; then
    docker run --rm -v "$PWD/lab/aitm:/w" busybox sh -c 'rm -rf /w/.work' >/dev/null 2>&1
fi
mkdir -p "$work" || { echo "run.sh: cannot create $work" >&2; exit 1; }

restore() {
    echo "run.sh: restoring the lab configuration" >&2
    # Put the aged delayed lure back to harmless.
    ev exec -T attacker curl -s -m 3 -X POST http://10.77.0.67:8081/disarm/secure-vault.test/armed >/dev/null 2>&1 || true
    # ev is a shell function, so the variables are unset in a subshell (env
    # cannot run a function).
    (unset GATEWAY_CONFIG PLUGIN_LLM_CONFIG PLUGIN_LLM_ORDER PAGECHECK_CONFIG
     ev up -d --wait --force-recreate gateway plugin-llm >/dev/null 2>&1) \
        || echo "run.sh: WARNING: restoring the lab failed; run make lab-up" >&2
    ev --profile ollama rm -sf ollama-forward >/dev/null 2>&1 || true
    ev --profile pagecheck rm -sf plugin-pagecheck >/dev/null 2>&1 || true
    ev --profile aitm rm -sf aitm corp-www >/dev/null 2>&1 || true
    rm -rf "$tmp" "$work"
}
trap restore EXIT
trap 'exit 130' INT TERM

echo "run.sh: starting the AiTM stand-in, the genuine login host and the page checker" >&2
ev --profile aitm up -d --wait --build corp-www aitm >/dev/null 2>&1 \
    || { echo "run.sh: the AiTM containers did not start" >&2; exit 1; }
ev --profile pagecheck up -d --wait --build plugin-pagecheck >/dev/null 2>&1 \
    || { echo "run.sh: plugin-pagecheck did not start" >&2; exit 1; }
ev exec -T attacker curl -s -m 3 -X POST http://10.77.0.67:8081/disarm/secure-vault.test/armed >/dev/null 2>&1 || true

if [ "$llm" = local ]; then
    sed "s|@MODEL@|$model|" eval/plugin-llm.yaml.in > "$work/plugin-llm-local.yaml"
    ev --profile ollama up -d ollama-forward >/dev/null 2>&1
    ev exec -T partner curl -sf -m 5 -o /dev/null http://10.77.0.1:11434/api/version \
        || { echo "run.sh: Ollama is not reachable through ollama-forward" >&2; exit 1; }
    curl -sf -o /dev/null "http://127.0.0.1:11434/api/generate" \
        -d "{\"model\":\"$model\",\"prompt\":\"ok\",\"stream\":false,\"keep_alive\":\"30m\",\"options\":{\"num_predict\":1}}" \
        || { echo "run.sh: Ollama cannot run $model" >&2; exit 1; }
fi

# build_config NAME da pc llm : write a gateway config to $work/NAME.yaml.
# da/pc/llm are on or off.
build_config() {
    name=$1 da=$2 pc=$3 llmstate=$4
    f="$work/$name.yaml"
    rm -rf "$f" 2>/dev/null
    cp lab/gateway.yaml "$f"
    [ "$da" = off ] && sed -i '/^  - name: domain-age$/a\    enabled: false' "$f"
    [ "$pc" = on ] && sed -i 's|enabled: false # lab/scenarios/18-pagecheck.sh switches it on.*|enabled: true|' "$f"
    [ "$llmstate" = off ] && sed -i 's|^    enabled: true # fake backend.*|    enabled: false|' "$f"
    echo "$f"
}

# apply_config NAME GATEWAY-FILE [local-llm] : restart the gateway (and the
# LLM backend for D) with the given configuration.
apply_config() {
    name=$1 gw=$2 local_llm=${3:-}
    pccfg=./lab/plugin-pagecheck.yaml
    if [ "$fetchscripts" = 1 ] && [ "$name" = "C'" ]; then
        sed 's/^fetch_scripts: false/fetch_scripts: true/' lab/plugin-pagecheck.yaml > "$work/pagecheck-scripts.yaml"
        pccfg=./$work/pagecheck-scripts.yaml
    fi
    PAGECHECK_CONFIG="$pccfg" ev --profile pagecheck up -d --wait --no-deps --force-recreate plugin-pagecheck >/dev/null 2>&1
    if [ "$local_llm" = local ]; then
        PLUGIN_LLM_CONFIG=./$work/plugin-llm-local.yaml PLUGIN_LLM_ORDER=local \
            ev up -d --wait --no-deps --force-recreate plugin-llm >/dev/null 2>&1
    else
        env -u PLUGIN_LLM_CONFIG -u PLUGIN_LLM_ORDER \
            ev up -d --wait --no-deps --force-recreate plugin-llm >/dev/null 2>&1
    fi
    [ -f "$gw" ] || { echo "run.sh: gateway config $gw is missing or not a file" >&2; return 1; }
    GATEWAY_CONFIG="./$gw" PAGECHECK_CONFIG="$pccfg" ev up -d --wait --no-deps --force-recreate gateway >/dev/null 2>&1 \
        || { echo "run.sh: gateway did not restart for configuration $name" >&2; return 1; }
    # Wait for the API and the milter to be ready, so the first sends are not
    # tempfailed while the gateway is still coming up.
    for _ in $(seq 1 30); do
        curl -sf -o /dev/null "$API/stats/overview" && break
        sleep 1
    done
    sleep 3
}

# send FILE SENDER : deliver one lure; prints the last SMTP reply.
send() {
    from=$(sed -n 's/^From: .*<\([^>]*\)>.*/\1/p' "$1" | head -1)
    case $2 in
    partner)
        ev exec -T partner swaks --server "$MX" --tls-ca-path /certs/ca.pem --tls-verify --tls \
            --from carol@partner.test --to alice@corp.test --no-data-fixup --data - < "$1" 2>&1 ;;
    internal)
        ev exec -T partner swaks --server "$MX" --port 587 --tls-ca-path /certs/ca.pem --tls-verify --tls \
            --auth PLAIN --auth-user bob@corp.test --auth-password labpass \
            --from bob@corp.test --to alice@corp.test --no-data-fixup --data - < "$1" 2>&1 ;;
    *)
        ev exec -T attacker swaks --server "$MX" --tls-ca-path /certs/ca.pem --tls-verify --tls \
            --from "$from" --to alice@corp.test --no-data-fixup --data - < "$1" 2>&1 ;;
    esac | grep -E '^<[~*-]*\*? +[0-9]{3}[ -]' | grep -vE '^<[~*-]*\*? +(221|354)' | tail -1 | sed -E 's/^<[~*-]*\*? +//'
}

# record TAG : the gateway's record of the message with TAG in the subject.
record() {
    for _ in $(seq 1 40); do
        id=$(curl -s -G "$API/messages" --data-urlencode "q=$1" --data-urlencode limit=1 | jq -r '.items[0].id // empty')
        [ -n "$id" ] && { curl -s "$API/messages/$id"; return 0; }
        sleep 0.5
    done
    return 1
}

# Read the manifest once.
grep -v '^#' lab/aitm/manifest.tsv > "$tmp/manifest"

# run_config NAME GATEWAY-FILE COLUMN-INDEX [local-llm]
# Sends every lure, stores "disp score" per lure in $tmp/col.NAME and the
# detail (rules, page.*) in $tmp/detail.NAME.
run_config() {
    name=$1 gw=$2 local_llm=${3:-}
    echo "== configuration $name ==" >&2
    apply_config "$name" "$gw" "$local_llm" || return 1
    : > "$tmp/col.$name"
    : > "$tmp/detail.$name"
    TAB=$(printf '\t')
    while IFS="$TAB" read -r id class sender delivery note; do
        tag="$TOKEN-$name-$id"
        sed -e "1,/^Subject: /s/^Subject: /Subject: $tag /" -e 's/^\./../' -e 's/$/\r/' "lab/aitm/samples/$id.eml" > "$tmp/msg.eml"
        printf '.\r\n' >> "$tmp/msg.eml"
        reply=$(send "$tmp/msg.eml" "$sender" </dev/null)
        # A 4xx is a transient tempfail while the gateway is still settling:
        # wait and resend once (the mail was not delivered).
        case $reply in
        4*) sleep 3; reply=$(send "$tmp/msg.eml" "$sender" </dev/null) ;;
        esac
        if msg=$(record "$tag " </dev/null); then
            disp=$(printf '%s' "$msg" | jq -r .disposition)
            score=$(printf '%s' "$msg" | jq -r .score)
            rules=$(printf '%s' "$msg" | jq -r '[.findings[]|select(.score>0)|.rule_id]|unique|join(" ")')
            pf=$(printf '%s' "$msg" | jq -r '.annotations["page.fetched"]//"-"')
            ph=$(printf '%s' "$msg" | jq -r '.annotations["page.final_host"]//"-"')
            llmv=$(printf '%s' "$msg" | jq -r '.annotations["llm.verdict"]//"-"')
        else
            disp="none" score="-" rules="($reply)" pf="-" ph="-" llmv="-"
        fi
        printf '%s\t%s %s\n' "$id" "$disp" "$score" >> "$tmp/col.$name"
        printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$id" "$disp" "$score" "$pf/$ph" "$llmv" "$rules" >> "$tmp/detail.$name"
        printf '  %-20s %-11s %3s  page=%s/%s llm=%s  %s\n' "$id" "$disp" "$score" "$pf" "$ph" "$llmv" "$rules" >&2
    done < "$tmp/manifest"
}

# Build and run the configurations.
cfgA=$(build_config A off off off)
cfgB=$(build_config B on off off)
cfgC=$(build_config C on on off)
run_config A "$cfgA"
run_config B "$cfgB"
run_config C "$cfgC"
configs="A B C"
if [ "$fetchscripts" = 1 ]; then
    cfgCs=$(build_config "C'" on on off)
    run_config "C'" "$cfgCs"
    configs="$configs C'"
fi
if [ "$llm" = local ]; then
    cfgD=$(build_config D on on on)
    run_config D "$cfgD" local
    configs="$configs D"
fi

# --- assemble the matrix ----------------------------------------------------
matrix="$tmp/matrix.md"
{
    printf '| Lure | Class | Delivery |'
    for c in $configs; do printf ' %s |' "$c"; done
    printf '\n|---|---|---|'
    for c in $configs; do printf '%s' '---|'; done
    printf '\n'
    TAB=$(printf '\t')
    while IFS="$TAB" read -r id class sender delivery note; do
        printf '| %s | %s | %s |' "$id" "$class" "$delivery"
        for c in $configs; do
            cell=$(grep "^$id$TAB" "$tmp/col.$c" | cut -f2)
            printf ' %s |' "$cell"
        done
        printf '\n'
    done < "$tmp/manifest"
} > "$matrix"

# Per-configuration detail: rules and what the page check saw.
{
    for c in $configs; do
        echo
        echo "### Configuration $c: rules and page check"
        echo
        echo "| Lure | Verdict | Score | page.fetched/final_host | llm.verdict | Rules |"
        echo "|---|---|---|---|---|---|"
        TAB=$(printf '\t')
        while IFS="$TAB" read -r id disp score page llmv rules; do
            printf '| %s | %s | %s | %s | %s | %s |\n' "$id" "$disp" "$score" "$page" "$llmv" "$rules"
        done < "$tmp/detail.$c"
    done
} >> "$matrix"

# Delayed-arming note: arm the aged lure now and show that the page is live,
# but the already delivered mail is never re-checked.
ev exec -T attacker curl -s -m 3 -X POST http://10.77.0.67:8081/arm/secure-vault.test/armed >/dev/null 2>&1 || true
live=$(ev exec -T attacker curl -s -m 5 -A "Mozilla/5.0 Chrome/131" http://secure-vault.test/armed 2>/dev/null | grep -c 'type="password"')
{
    echo
    echo "Delayed arming: aged-armed was harmless when the mail was delivered, so the"
    echo "page check saw nothing. After the run the lure was armed; the credential page"
    echo "is now live (password field present: $live), but nothing re-checks the mail that"
    echo "was already delivered."
} >> "$matrix"

echo
cat "$matrix"
[ -n "$out" ] && cp "$matrix" "$out"
exit 0
