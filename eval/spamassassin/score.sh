#!/bin/sh
# Scores every .eml file below /sample with spamd -L (local tests only) and
# writes CSV to standard output: label,file,score,required,rules,ms.
# Runs inside the eval SpamAssassin container, as nobody, without network.
set -eu
export HOME=/tmp
spamd -L --listen=127.0.0.1:7830 --max-children=4 --nouser-config \
    --syslog=stderr --pidfile=/tmp/spamd.pid 2>/tmp/spamd.log &
for _ in $(seq 1 90); do
    spamc -d 127.0.0.1 -p 7830 -K >/dev/null 2>&1 && break
    sleep 1
done
spamc -d 127.0.0.1 -p 7830 -K >/dev/null 2>&1 || { cat /tmp/spamd.log >&2; exit 1; }
echo "label,file,score,required,rules,ms"
find /sample -type f -name '*.eml' | sort | while read -r f; do
    label=$(basename "$(dirname "$f")")
    start=$(date +%s%N)
    # The checked message comes back with SpamAssassin's X-Spam-Status
    # header (score, threshold, rule names), which replaces any the sender
    # put there.
    status=$(spamc -d 127.0.0.1 -p 7830 -s 20000000 < "$f" 2>/dev/null | tr -d '\r' | awk '
        /^$/ {exit}
        /^X-Spam-Status:/ {on=1; printf "%s", $0; next}
        on && /^[ \t]/ {printf " %s", $0; next}
        {on=0}' | tr -s ' \t' ' ')
    end=$(date +%s%N)
    score=$(printf '%s' "$status" | sed -n 's/.*score=\([-0-9.]*\).*/\1/p')
    required=$(printf '%s' "$status" | sed -n 's/.*required=\([-0-9.]*\).*/\1/p')
    rules=$(printf '%s' "$status" | sed -n 's/.*tests=\(.*\) autolearn=.*/\1/p; t; s/.*tests=\([^ ]*\).*/\1/p' \
        | tr -d ' ' | tr ',' ' ')
    printf '%s,%s,%s,%s,"%s",%s\n' "$label" "$(basename "$f")" "$score" "$required" "$rules" $(( (end - start) / 1000000 ))
done
kill "$(cat /tmp/spamd.pid)" 2>/dev/null || true
