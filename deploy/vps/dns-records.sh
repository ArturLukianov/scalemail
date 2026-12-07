#!/usr/bin/env bash
# DNS records for the Scalemail VPS, from /etc/scalemail/scalemail.env and
# the DKIM key install.sh made.
#
#   dns-records.sh            print a table and the same records as zone lines
#   dns-records.sh --check    ask the public DNS whether they are published
#                             (run this yourself; it queries your resolver)
#
# IPv4 only: no AAAA records and no ip6 in SPF while the VPS has no IPv6
# (README, "IPv6").
set -euo pipefail

ROOT=${SCALEMAIL_ROOT:-}
ETC_DIR=$ROOT/etc/scalemail
ENV_FILE=${SCALEMAIL_ENV:-$ETC_DIR/scalemail.env}
CHECK=0
[ "${1:-}" = --check ] && CHECK=1

get() { sed -n "s/^$1=//p" "$ENV_FILE" | tail -n1; }
DOMAIN=$(get DOMAIN)
MAIL_HOST=$(get MAIL_HOST); MAIL_HOST=${MAIL_HOST:-mail.$DOMAIN}
CONSOLE_HOST=$(get CONSOLE_HOST); CONSOLE_HOST=${CONSOLE_HOST:-console.$DOMAIN}
MTA_STS_HOST=mta-sts.$DOMAIN
PUBLIC_IP=$(get PUBLIC_IP)
[ -n "$DOMAIN" ] && [ -n "$PUBLIC_IP" ] || { echo "DOMAIN and PUBLIC_IP must be set in $ENV_FILE" >&2; exit 1; }

SELECTOR=$(cat "$ETC_DIR/dkim/selector" 2>/dev/null || true)
DKIM_TXT=""
[ -n "$SELECTOR" ] && DKIM_TXT=$(cat "$ETC_DIR/dkim/$DOMAIN.$SELECTOR.txt" 2>/dev/null || true)

# The MTA-STS id changes whenever the policy file changes, so receivers
# fetch it again.
STS_ID=$(sha256sum "$ETC_DIR/proxy/mta-sts.txt" 2>/dev/null | cut -c1-16 || true)
STS_ID=${STS_ID:-$(date -u +%Y%m%d)}

# quote_split TEXT: a TXT value as quoted strings of at most 255 bytes
# (RFC 1035 character-strings); resolvers join them.
quote_split() {
    local s=$1 out=""
    while [ ${#s} -gt 255 ]; do
        out="$out\"${s:0:255}\" "
        s=${s:255}
    done
    printf '%s"%s"' "$out" "$s"
}

SPF="v=spf1 ip4:$PUBLIC_IP mx -all"
DMARC="v=DMARC1; p=quarantine; adkim=s; aspf=s; rua=mailto:dmarc@$DOMAIN; fo=1"
TLSRPT="v=TLSRPTv1; rua=mailto:tlsrpt@$DOMAIN"

# name type value why
records=(
    "$MAIL_HOST.|A|$PUBLIC_IP|the MX host (SMTP, IMAPS)"
    "$CONSOLE_HOST.|A|$PUBLIC_IP|web console"
    "$MTA_STS_HOST.|A|$PUBLIC_IP|MTA-STS policy host (RFC 8461)"
    "$DOMAIN.|MX|10 $MAIL_HOST.|where mail for the domain goes"
    "$DOMAIN.|TXT|$SPF|SPF: only this host sends"
    "_dmarc.$DOMAIN.|TXT|$DMARC|DMARC: quarantine failures, reports to dmarc@"
    "_mta-sts.$DOMAIN.|TXT|v=STSv1; id=$STS_ID|MTA-STS policy version"
    "_smtp._tls.$DOMAIN.|TXT|$TLSRPT|TLS reports to tlsrpt@"
    "$DOMAIN.|CAA|0 issue \"letsencrypt.org\"|only Let's Encrypt may issue"
)
[ -n "$DKIM_TXT" ] && records+=("$SELECTOR._domainkey.$DOMAIN.|TXT|$DKIM_TXT|DKIM public key (selector $SELECTOR)")

if [ "$CHECK" = 0 ]; then
    printf '%-38s %-5s %s\n' NAME TYPE "VALUE (why)"
    for r in "${records[@]}"; do
        IFS='|' read -r name type value why <<<"$r"
        short=$value
        [ ${#short} -gt 70 ] && short="${short:0:67}..."
        printf '%-38s %-5s %s  (%s)\n' "$name" "$type" "$short" "$why"
    done
    printf '\nReverse DNS (PTR): ask the VPS provider to set %s -> %s.\n' "$PUBLIC_IP" "$MAIL_HOST"
    printf 'It must match the HELO name; many receivers refuse mail otherwise.\n'
    printf '\n; Zone lines (TTL 3600) for %s\n' "$DOMAIN"
    for r in "${records[@]}"; do
        IFS='|' read -r name type value _ <<<"$r"
        case "$type" in
            TXT) value=$(quote_split "$value") ;;
        esac
        printf '%-38s 3600 IN %-4s %s\n' "$name" "$type" "$value"
    done
    [ -n "$DKIM_TXT" ] || printf '; DKIM: no key yet (run install.sh)\n'
    exit 0
fi

# --check: compare what the resolver answers with what we expect.
command -v dig >/dev/null || { echo "--check needs dig (apt install bind9-dnsutils)" >&2; exit 1; }
fail=0
for r in "${records[@]}"; do
    IFS='|' read -r name type value _ <<<"$r"
    got=$(dig +short "$type" "$name" | tr -d '"' | tr -d '\n' | sed 's/ $//')
    want=$value
    [ "$type" = TXT ] && got=$(dig +short TXT "$name" | sed 's/" "//g; s/"//g' | grep -F "${value:0:20}" || true)
    if [ "$type" = CAA ]; then want='0 issue letsencrypt.org'; got=$(dig +short CAA "$name" | tr -d '"'); fi
    if [ "$got" = "$want" ]; then
        printf 'ok    %-5s %s\n' "$type" "$name"
    else
        printf 'DIFF  %-5s %s\n      want: %s\n      got:  %s\n' "$type" "$name" "$want" "${got:-(nothing)}"
        fail=1
    fi
done
ptr=$(dig +short -x "$PUBLIC_IP" | sed 's/\.$//')
if [ "$ptr" = "$MAIL_HOST" ]; then echo "ok    PTR   $PUBLIC_IP"; else echo "DIFF  PTR   $PUBLIC_IP: want $MAIL_HOST, got ${ptr:-(nothing)}"; fail=1; fi
exit "$fail"
