#!/bin/sh
# Production entrypoint of the Postfix container. The configuration is
# rendered on the host (install.sh) and mounted read-only at
# /etc/scalemail/postfix; this copies main.cf and master.cf into place and
# runs Postfix in the foreground. The maps (vmailbox, virtual,
# sender_login) are read from the mount directly, so "postfix reload"
# picks up changes made by mailuser.sh.
set -eu
cp /etc/scalemail/postfix/main.cf /etc/scalemail/postfix/master.cf /etc/postfix/
# "entrypoint.sh reload" (install.sh --configure): new configuration into a
# running Postfix.
if [ "${1:-}" = reload ]; then
    postfix check
    exec postfix reload
fi
# Postfix resolves service names itself, so it needs these files even
# though nothing is chrooted.
mkdir -p /var/spool/postfix/etc
cp /etc/resolv.conf /etc/hosts /etc/services /var/spool/postfix/etc/
postfix set-permissions 2>/dev/null || true
postfix check
exec postfix start-fg
