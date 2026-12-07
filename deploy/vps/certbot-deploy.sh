#!/usr/bin/env bash
# certbot deploy hook: runs after every successful issuance or renewal of
# the "scalemail" certificate (install.sh passes it with --deploy-hook, and
# certbot stores it in /etc/letsencrypt/renewal/scalemail.conf).
#
# Copies the certificate and key to /etc/scalemail/tls (root:ssl-cert,
# 0640: the containers never see /etc/letsencrypt) and makes Postfix,
# Dovecot and nginx load them without dropping connections.
set -euo pipefail

LINEAGE=${RENEWED_LINEAGE:-/etc/letsencrypt/live/scalemail}
ETC_DIR=${ETC_DIR:-/etc/scalemail}
OPT_DIR=${OPT_DIR:-/opt/scalemail}
TLS=$ETC_DIR/tls

case "$LINEAGE" in */scalemail) ;; *) exit 0 ;; esac

for f in fullchain.pem privkey.pem; do
    tmp=$(mktemp "$TLS/.$f.XXXXXX")
    cat "$LINEAGE/$f" >"$tmp"
    chown root:ssl-cert "$tmp"
    chmod 0640 "$tmp"
    mv "$tmp" "$TLS/$f"
done
logger -t scalemail "certificate deployed from $LINEAGE"

compose() {
    docker compose -p scalemail -f "$OPT_DIR/compose.yaml" --env-file "$ETC_DIR/compose.env" "$@"
}
if [ -n "$(compose ps -q --status running postfix 2>/dev/null)" ]; then
    compose exec -T postfix postfix reload || compose restart postfix
    compose exec -T dovecot doveadm reload || compose restart dovecot
    compose exec -T proxy nginx -s reload || compose restart proxy
fi
