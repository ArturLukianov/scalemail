#!/usr/bin/env bash
# Scalemail backup: one root-only tarball per run in /var/backups/scalemail,
# the newest BACKUP_KEEP kept. Run by scalemail-backup.timer, or by hand.
#
# Contents: the database (sqlite3 .backup: a consistent copy while the
# gateway writes), held mail (quarantine), the configuration under
# /etc/scalemail (settings, rendered files, DKIM key, API key secret,
# TLS copy), the domain-age cache, and with BACKUP_ARCHIVE=yes the raw
# archive. Mailboxes (/var/lib/scalemail/vmail) are not included: they
# can be large; back them up separately if you keep mail there.
set -euo pipefail
umask 077

ROOT=${SCALEMAIL_ROOT:-}
ETC_DIR=$ROOT/etc/scalemail
DATA_DIR=$ROOT/var/lib/scalemail
BACKUP_DIR=${BACKUP_DIR:-$ROOT/var/backups/scalemail}

get() { sed -n "s/^$1=//p" "$ETC_DIR/scalemail.env" | tail -n1; }
KEEP=$(get BACKUP_KEEP); KEEP=${KEEP:-14}
ARCHIVE=$(get BACKUP_ARCHIVE)
[[ "$KEEP" =~ ^[0-9]+$ ]] && [ "$KEEP" -ge 1 ] || { echo "BACKUP_KEEP must be a positive number" >&2; exit 1; }

command -v sqlite3 >/dev/null || { echo "backup.sh needs sqlite3" >&2; exit 1; }
install -d -m 0700 "$BACKUP_DIR"
stamp=$(date -u +%Y%m%dT%H%M%SZ)
work=$(mktemp -d "$BACKUP_DIR/.work-$stamp.XXXXXX")
out=$BACKUP_DIR/scalemail-$stamp.tar.gz
trap 'rm -rf "$work" "$out.part"' EXIT

gw=$DATA_DIR/gateway
mkdir -p "$work/data"
if [ -f "$gw/scalemail.db" ]; then
    sqlite3 "$gw/scalemail.db" ".timeout 10000" ".backup '$work/data/scalemail.db'"
    check=$(sqlite3 "$work/data/scalemail.db" "PRAGMA integrity_check;")
    [ "$check" = ok ] || { echo "backup copy fails integrity_check: $check" >&2; exit 1; }
fi

items=(-C "$work" data -C "$ROOT/" "${ETC_DIR#"$ROOT"/}")
for d in quarantine domain-age; do
    [ -d "$gw/$d" ] && items+=(-C "$ROOT/" "${gw#"$ROOT"/}/$d")
done
case "$ARCHIVE" in yes | 1 | true) [ -d "$gw/archive" ] && items+=(-C "$ROOT/" "${gw#"$ROOT"/}/archive") ;; esac

tar --create --gzip --file "$out.part" --numeric-owner "${items[@]}"
chmod 0600 "$out.part"
mv "$out.part" "$out"
logger -t scalemail-backup "wrote $out ($(du -h "$out" | cut -f1))" 2>/dev/null || true
echo "$out"

# Keep the newest KEEP.
# Names sort by time (UTC stamp), so a reverse name sort is newest first.
mapfile -t old < <(find "$BACKUP_DIR" -maxdepth 1 -name 'scalemail-*.tar.gz' -printf '%f\n' | sort -r | tail -n +"$((KEEP + 1))")
for f in "${old[@]}"; do rm -f "$BACKUP_DIR/$f"; done
