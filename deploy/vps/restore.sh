#!/usr/bin/env bash
# Restore a Scalemail backup made by backup.sh.
#
#   restore.sh BACKUP.tar.gz            restore onto this host (stops the
#                                       stack, keeps a copy of what it replaces)
#   restore.sh BACKUP.tar.gz --to DIR   unpack into DIR only, to inspect it
#                                       or to test the backup
set -euo pipefail
umask 077

[ $# -ge 1 ] || { sed -n '2,8s/^# \{0,1\}//p' "$0"; exit 2; }
tarball=$(realpath "$1")
shift
TO=""
if [ "${1:-}" = --to ]; then TO=$(realpath -m "$2"); fi

ROOT=${SCALEMAIL_ROOT:-}
ETC_DIR=$ROOT/etc/scalemail
DATA_DIR=$ROOT/var/lib/scalemail

tar --list --gzip --file "$tarball" >/dev/null || { echo "$tarball is not a readable backup" >&2; exit 1; }

if [ -n "$TO" ]; then
    install -d -m 0700 "$TO"
    tar --extract --gzip --file "$tarball" --directory "$TO" --numeric-owner --same-permissions
    if [ -f "$TO/data/scalemail.db" ]; then
        echo "database: $(sqlite3 "$TO/data/scalemail.db" 'PRAGMA integrity_check;'), $(sqlite3 "$TO/data/scalemail.db" 'SELECT count(*) FROM messages;') messages"
    fi
    echo "unpacked into $TO"
    exit 0
fi

[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
PROJECT=${SCALEMAIL_PROJECT:-scalemail}
compose() { docker compose -p "$PROJECT" -f "$ROOT/opt/scalemail/compose.yaml" --env-file "$ETC_DIR/compose.env" "$@"; }

stamp=$(date -u +%Y%m%dT%H%M%SZ)
keep=$DATA_DIR/pre-restore-$stamp
echo "stopping the stack"
if [ -z "$ROOT" ]; then systemctl stop scalemail.service; else compose down; fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
tar --extract --gzip --file "$tarball" --directory "$work" --numeric-owner --same-permissions

install -d -m 0700 "$keep"
gw=$DATA_DIR/gateway
[ -f "$gw/scalemail.db" ] && mv "$gw/scalemail.db" "$keep/"
rm -f "$gw/scalemail.db-wal" "$gw/scalemail.db-shm"
cp -a "$ETC_DIR" "$keep/etc"
if [ -f "$work/data/scalemail.db" ]; then
    (umask 077 && cp "$work/data/scalemail.db" "$gw/scalemail.db")
    chown 65532:65532 "$gw/scalemail.db"
    chmod 0640 "$gw/scalemail.db"
fi
rel_etc=${ETC_DIR#"$ROOT"/}
[ -d "$work/$rel_etc" ] && cp -a "$work/$rel_etc/." "$ETC_DIR/"
rel_gw=${gw#"$ROOT"/}
for d in quarantine domain-age archive; do
    if [ -d "$work/$rel_gw/$d" ]; then
        [ -d "$gw/$d" ] && mv "$gw/$d" "$keep/$d"
        cp -a "$work/$rel_gw/$d" "$gw/$d"
    fi
done
echo "previous files kept in $keep"
echo "starting the stack"
if [ -z "$ROOT" ]; then systemctl start scalemail.service; else compose up -d --wait; fi
