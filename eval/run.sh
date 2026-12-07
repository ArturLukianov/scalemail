#!/bin/sh
# Corpus replay and measurements. Replays the same labelled sample through
# the lab once per gateway configuration, reads the results from the
# gateway's store, scores the sample with SpamAssassin as a baseline, and
# writes CSV tables, SVG charts and report.md to eval/out/<run>/.
#
#   eval/fetch.sh                      # once: download the corpora
#   make lab-up
#   eval/run.sh --sample 200           # static, feeds, llm-local, llm-local-all
#
# Options:
#   --sample N        messages in the sample (default 200: half ham, a quarter
#                     each spam and phishing)
#   --seed S          sample seed (default 1)
#   --configs LIST    comma-separated, from: static, feeds, llm-local,
#                     llm-local-all, llm-api (default: all but llm-api)
#   --model NAME      Ollama model for llm-local* (default qwen3:8b)
#   --rate R          messages per second (default 0: as fast as allowed)
#   --concurrency C   parallel SMTP connections (default 4)
#   --no-baseline     skip SpamAssassin
#
# llm-api uses DeepSeek and needs DEEPSEEK_API_KEY in the environment; it is
# never part of the default list because it costs money. llm-local needs
# Ollama on the host (127.0.0.1:11434) with the model pulled; the
# ollama-forward container of eval/compose.eval.yaml makes it reachable from
# the lab without reconfiguring Ollama.
#
# CORPUS PROFILE: the auth plugin is disabled (eval/gateway.yaml.in): old mail
# replayed from a lab address cannot pass SPF/DKIM/DMARC as it once did.
#
# Mail stays in the lab: replay sets the envelope sender to replay@evil.test
# and the only recipient to eval@corp.test, whatever the files say, and the
# script checks the Postfix log afterwards for any delivery other than to
# Dovecot.
set -eu
cd "$(dirname "$0")/.."

sample=200 seed=1 model=qwen3:8b rate=0 conc=4 baseline=1
configs=static,feeds,llm-local,llm-local-all
while [ $# -gt 0 ]; do
    case $1 in
    --sample) sample=$2; shift 2 ;;
    --seed) seed=$2; shift 2 ;;
    --configs) configs=$2; shift 2 ;;
    --model) model=$2; shift 2 ;;
    --rate) rate=$2; shift 2 ;;
    --concurrency) conc=$2; shift 2 ;;
    --no-baseline) baseline=0; shift ;;
    *) sed -n '2,/^set -eu/p' "$0" | sed 's/^# \{0,1\}//; /^set -eu/d'; exit 2 ;;
    esac
done

[ -d eval/corpora/spamassassin ] || { echo "run.sh: no corpora; run eval/fetch.sh first" >&2; exit 1; }
curl -sf -o /dev/null "http://127.0.0.1:${UI_PORT:-8080}/api/stats/overview" \
    || { echo "run.sh: the lab is not running; make lab-up first" >&2; exit 1; }

RUN=run-$(date -u +%Y%m%dT%H%M%SZ)-n$sample
OUT=eval/out/$RUN
mkdir -p "$OUT"
log() { printf '%s run.sh: %s\n' "$(date -u +%H:%M:%S)" "$*" | tee -a "$OUT/run.log" >&2; }
# ev: the lab's docker compose plus the eval additions.
ev() { docker compose --env-file lab/lab.env -f compose.yaml -f compose.lab.yaml -f eval/compose.eval.yaml "$@"; }

restore() {
    log "restoring the lab configuration"
    ev --profile ollama rm -sf ollama-forward >/dev/null 2>&1 || true
    env -u GATEWAY_CONFIG -u PLUGIN_LLM_CONFIG -u PLUGIN_LLM_ORDER \
        docker compose --env-file lab/lab.env -f compose.yaml -f compose.lab.yaml \
        up -d --wait --force-recreate gateway plugin-llm >/dev/null 2>&1 || log "WARNING: restoring the lab failed; run make lab-up"
}
trap restore EXIT

started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
log "run $RUN: sample $sample (seed $seed), configurations $configs"
go run ./eval/sample -n "$sample" -seed "$seed" -out "$OUT/sample" 2>&1 | tee "$OUT/sample.txt" >&2

# replay runs inside the attacker container: the sample never leaves the
# lab network, and the client is an outside server as for real inbound mail.
bin=$(mktemp -d)
CGO_ENABLED=0 GOOS=linux go build -o "$bin/replay" ./cmd/replay
lab/dc cp "$bin/replay" attacker:/usr/local/bin/replay >/dev/null 2>&1
rm -rf "$bin"
lab/dc exec -T attacker rm -rf /tmp/eval-sample
lab/dc cp "$OUT/sample" attacker:/tmp/eval-sample >/dev/null 2>&1

# The LLM gate of lab/gateway.yaml and deploy/gateway/config.example.yaml,
# written with and/or so that it survives the sed below: static findings,
# the account topic, or inbound mail in a language without a phrase pack
# that carries a link, a QR code or an attachment. Corpus runs before
# task/22 used 'score >= 3 and score < 20'.
gate='(score >= 3 or annotations["topic.account"] != "" or (annotations["lang.covered"] == "false" and direction == "inbound" and (has("url") or has("qr") or has("attachment")))) and score < 20 and annotations["trust.sender"] != "true"'
for cfg in $(echo "$configs" | tr ',' ' '); do
    ioc=true llm=false when=$gate order=
    case $cfg in
    static) ioc=false ;;
    feeds) ;;
    llm-local) llm=true order=local ;;
    llm-local-all) llm=true order=local when='score < 20' ;;
    llm-api) llm=true order=deepseek ;;
    *) log "unknown configuration $cfg"; exit 2 ;;
    esac
    if [ "$order" = deepseek ] && [ -z "${DEEPSEEK_API_KEY:-}" ]; then
        log "$cfg: skipped, DEEPSEEK_API_KEY is not set"
        echo "$cfg skipped: DEEPSEEK_API_KEY not set" >> "$OUT/skipped.txt"
        continue
    fi
    db="eval-$RUN-$cfg.db"
    sed -e "s|@DB@|$db|" -e "s|@IOC@|$ioc|" -e "s|@LLM@|$llm|" -e "s|@LLM_WHEN@|$when|" \
        eval/gateway.yaml.in > "$OUT/gateway-$cfg.yaml"
    export GATEWAY_CONFIG="./$OUT/gateway-$cfg.yaml"
    if [ -n "$order" ]; then
        sed "s|@MODEL@|$model|" eval/plugin-llm.yaml.in > "$OUT/plugin-llm-$cfg.yaml"
        export PLUGIN_LLM_CONFIG="./$OUT/plugin-llm-$cfg.yaml" PLUGIN_LLM_ORDER=$order
        if [ "$order" = local ]; then
            ev --profile ollama up -d ollama-forward >/dev/null 2>&1
            lab/dc exec -T partner curl -sf -m 5 -o /dev/null http://10.77.0.1:11434/api/version \
                || { log "$cfg: Ollama is not reachable through ollama-forward"; exit 1; }
            # Load the model before measuring, so the first message does not
            # carry the load time; it stays loaded for 15 minutes.
            curl -sf -o /dev/null http://127.0.0.1:11434/api/generate \
                -d "{\"model\":\"$model\",\"prompt\":\"ok\",\"stream\":false,\"keep_alive\":\"15m\",\"options\":{\"num_predict\":1}}" \
                || { log "$cfg: Ollama cannot run $model"; exit 1; }
        fi
        # A fresh container: empty answer cache, the configuration's backend.
        ev up -d --wait --no-deps --force-recreate plugin-llm >/dev/null 2>&1
        ev logs --no-log-prefix plugin-llm 2>&1 | grep -m1 backends >> "$OUT/plugin-llm-$cfg.log" || true
    fi
    ev up -d --wait --no-deps --force-recreate gateway >/dev/null 2>&1
    # The gateway must be up and stay up with this configuration (a bad
    # configuration makes it restart in a loop, and Postfix defers all mail).
    sleep 3
    if [ "$(docker inspect -f '{{.RestartCount}} {{.State.Running}}' "$(ev ps -q gateway)")" != "0 true" ]; then
        log "$cfg: the gateway does not start with $GATEWAY_CONFIG:"
        ev logs --no-log-prefix --tail 3 gateway >&2
        exit 1
    fi
    ev logs --no-log-prefix gateway 2>&1 | grep '"plugin loaded"' > "$OUT/plugins-$cfg.log" || true
    log "$cfg: replaying"
    lab/dc exec -T attacker replay -server mail.corp.test:25 -starttls -ca /certs/ca.pem \
        -helo mail.evil.test -from replay@evil.test -to eval@corp.test \
        -run "$RUN-$cfg" -rate "$rate" -concurrency "$conc" /tmp/eval-sample \
        > "$OUT/replay-$cfg.csv" 2>>"$OUT/run.log"
    tail -1 "$OUT/run.log" >&2
    sleep 3
    # Stopping the gateway closes the database cleanly before it is copied.
    ev stop gateway >/dev/null 2>&1
    lab/dc cp "gateway:/var/lib/scalemail/$db" "$OUT/$cfg.db" >/dev/null 2>&1
    lab/dc cp "gateway:/var/lib/scalemail/$db-wal" "$OUT/$cfg.db-wal" >/dev/null 2>&1 || true
    unset PLUGIN_LLM_CONFIG PLUGIN_LLM_ORDER
done
finished=$(date -u +%Y-%m-%dT%H:%M:%SZ)

# Nothing may have left the lab: every delivery Postfix logged since the
# start must have gone to Dovecot over LMTP.
outside=$(lab/dc logs --since "$started" postfix 2>/dev/null | grep -E ' status=(sent|deferred|bounced)' \
    | grep -v 'relay=dovecot\[10\.77\.0\.11\]:24' || true)
if [ -n "$outside" ]; then
    log "WARNING: deliveries not to Dovecot:"
    printf '%s\n' "$outside" | tee "$OUT/outside-deliveries.txt" >&2
else
    log "check: every delivery since $started went to Dovecot (relay=dovecot:24)"
    echo "every Postfix delivery between $started and $finished went to dovecot[10.77.0.11]:24" > "$OUT/containment.txt"
fi

if [ $baseline = 1 ]; then
    log "baseline: SpamAssassin, stock rules, no network"
    docker build -q -t scalemail-eval-spamassassin eval/spamassassin >/dev/null
    docker run --rm --network none -v "$PWD/$OUT/sample:/sample:ro" scalemail-eval-spamassassin \
        > "$OUT/spamassassin.csv"
fi

# What the tables must state: commands, versions, models, machine.
{
    echo "run=$RUN"
    echo "started=$started"
    echo "finished=$finished"
    echo "command=eval/run.sh --sample $sample --seed $seed --configs $configs --model $model --rate $rate --concurrency $conc"
    echo "git_commit=$(git rev-parse --short HEAD)$(git diff --quiet || echo '+dirty')"
    echo "machine_cpu=$(lscpu | sed -n 's/^Model name: *//p' | head -1) ($(nproc) threads)"
    echo "machine_ram=$(free -g | awk '/^Mem:/ {print $2 " GiB"}')"
    echo "machine_gpu=$(nvidia-smi --query-gpu=name,memory.total --format=csv,noheader 2>/dev/null | head -1 || echo none)"
    echo "machine_os=$(uname -sr)"
    echo "docker=$(docker version --format '{{.Server.Version}}')"
    echo "go=$(go env GOVERSION)"
    echo "postfix=$(lab/dc exec -T postfix postconf -h mail_version 2>/dev/null)"
    echo "dovecot=$(lab/dc exec -T dovecot dovecot --version 2>/dev/null)"
    echo "spamassassin=$(docker run --rm --entrypoint spamassassin scalemail-eval-spamassassin -V 2>/dev/null | head -1)"
    echo "ollama=$(curl -s 127.0.0.1:11434/api/version | sed 's/.*"version":"\([^"]*\)".*/\1/')"
    echo "ollama_model=$model $(curl -s 127.0.0.1:11434/api/show -d "{\"model\":\"$model\"}" | jq -r '.details | "\(.parameter_size) \(.quantization_level)"' 2>/dev/null)"
    echo "replay=-starttls -helo mail.evil.test -from replay@evil.test -to eval@corp.test, client 10.77.0.66"
} > "$OUT/env.txt"

log "analysing"
go run ./eval/analyze -dir "$OUT"
log "done: $OUT/report.md"
