#!/bin/sh
# Applies the environment to the Postfix configuration and runs Postfix in
# the foreground.
set -eu

: "${MAIL_HOSTNAME:?set MAIL_HOSTNAME, e.g. mail.example.org}"
: "${MAIL_DOMAIN:?set MAIL_DOMAIN, e.g. example.org}"
USERS_FILE=/etc/scalemail/users

postconf -e "myhostname=${MAIL_HOSTNAME}" "mydomain=${MAIL_DOMAIN}" "virtual_mailbox_domains=${MAIL_DOMAIN}"

if [ -n "${MILTER:-}" ]; then
    postconf -e "smtpd_milters=${MILTER}"
else
    postconf -e "smtpd_milters="
    echo "entrypoint: MILTER is empty, mail is NOT filtered" >&2
fi

postconf -P "10025/inet/mynetworks=${REINJECT_FROM:-127.0.0.1/32}"

# The users file has Dovecot's passwd-file format, "address:password...".
# Postfix needs only the addresses: as the list of existing mailboxes, and as
# the map that says which login owns which sender address.
cut -d: -f1 "$USERS_FILE" | grep -v '^[[:space:]]*\(#\|$\)' | sed 's/.*/& &/' > /etc/postfix/vmailbox

# Postfix resolves service names itself, so it needs these files even
# though nothing is chrooted.
mkdir -p /var/spool/postfix/etc
cp /etc/resolv.conf /etc/hosts /etc/services /var/spool/postfix/etc/

postfix set-permissions 2>/dev/null || true
postfix check
exec postfix start-fg
