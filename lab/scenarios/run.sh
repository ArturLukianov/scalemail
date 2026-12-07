#!/bin/sh
# Runs the lab scenarios and prints pass or fail for each. Needs the running
# lab (make lab-up), curl and jq.
#
#   lab/scenarios/run.sh            every scenario
#   lab/scenarios/run.sh 08 09      only those whose file name starts so
#
# Each scenario is a script NN-name.sh: its header comment is the narration
# for the demo, its output the checks. The scenarios that stop, start or
# reconfigure containers (21, 18, 19, 11, 12) run last, in that order.
set -u
cd "$(dirname "$0")/../.."
command -v jq >/dev/null || { echo "run.sh: jq is required" >&2; exit 2; }
curl -sf -o /dev/null "http://127.0.0.1:${UI_PORT:-8080}/api/stats/overview" \
    || { echo "run.sh: the gateway API is not reachable; run make lab-up first" >&2; exit 2; }

export TOKEN="scn-$(date +%s)"
passed=0 failed=0 summary=""
for f in $(ls lab/scenarios/[0-9][0-9]-*.sh | grep -Ev '/1[128]-|/19-|/21-') lab/scenarios/21-*.sh lab/scenarios/18-*.sh lab/scenarios/19-*.sh lab/scenarios/1[12]-*.sh; do
    name=$(basename "$f" .sh)
    if [ $# -gt 0 ]; then
        want=0
        for p in "$@"; do case $name in "$p"*) want=1 ;; esac; done
        [ $want = 1 ] || continue
    fi
    title=$(sed -n '2s/^# //p' "$f")
    echo "== $name: $title"
    if sh "$f"; then
        result=PASS; passed=$((passed + 1))
    else
        result=FAIL; failed=$((failed + 1))
    fi
    echo "   $result"
    summary="$summary$(printf '%-5s %s: %s' "$result" "$name" "$title")
"
done
echo
echo "Scenarios (token $TOKEN):"
printf '%s' "$summary"
echo "$passed passed, $failed failed"
[ $failed = 0 ]
