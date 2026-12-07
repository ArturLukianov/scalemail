#!/usr/bin/env bash
# Mailboxes of the Scalemail VPS (Dovecot passwd-file, ARGON2ID hashes).
#
#   mailuser.sh add ADDRESS [QUOTA]   create a mailbox (password asked twice)
#   mailuser.sh passwd ADDRESS        set a new password
#   mailuser.sh quota ADDRESS QUOTA   set the quota (e.g. 2G; "default")
#   mailuser.sh del ADDRESS           remove the login (mail stays on disk)
#   mailuser.sh list                  list mailboxes
#
# After a change the Postfix maps and the gateway's trap list are written
# again (install.sh --configure) and the stack reloads. Passwords are read
# from the terminal, or from the first line of stdin when it is not one;
# never from arguments.
set -euo pipefail
umask 027

SRC_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=${SCALEMAIL_ROOT:-}
ETC_DIR=$ROOT/etc/scalemail
DATA_DIR=$ROOT/var/lib/scalemail
USERS=$ETC_DIR/mail/users
PROJECT=${SCALEMAIL_PROJECT:-scalemail}

die() { printf 'mailuser.sh: %s\n' "$*" >&2; exit 1; }

[ -f "$USERS" ] || die "$USERS missing: run install.sh first"
[ -w "$USERS" ] || [ "${1:-}" = list ] || die "run as root"

domain=$(sed -n 's/^DOMAIN=//p' "$ETC_DIR/scalemail.env" | tail -n1)

check_addr() {
    [[ "$1" =~ ^[a-z0-9._+-]+@[a-z0-9.-]+$ ]] || die "$1 is not a lower-case address"
    [ "${1#*@}" = "$domain" ] || die "$1 is not in $domain"
}
check_quota() { [[ "$1" =~ ^([0-9]+[KMGT]?|default)$ ]] || die "quota $1 must look like 2G or be 'default'"; }
exists() { grep -q "^$1:" "$USERS"; }

compose() {
    docker compose -p "$PROJECT" -f "$ROOT/opt/scalemail/compose.yaml" --env-file "$ETC_DIR/compose.env" "$@"
}

read_password() {
    local a b
    if [ -t 0 ]; then
        read -rsp "Password: " a; echo >&2
        read -rsp "Repeat password: " b; echo >&2
        [ "$a" = "$b" ] || die "the passwords do not match"
    else
        IFS= read -r a || true
    fi
    [ "${#a}" -ge 10 ] || die "use at least 10 characters"
    printf '%s' "$a"
}

# hash: ARGON2ID of the password on stdin, by doveadm in the running
# Dovecot container (no network involved, nothing on a command line).
hash() {
    local h
    h=$( { cat; echo; } | sed -n '1{p;p}' | compose exec -T dovecot doveadm pw -s ARGON2ID | tail -n1)
    case "$h" in '{ARGON2ID}'*) printf '%s' "$h" ;; *) die "doveadm pw failed (is the stack running?)" ;; esac
}

# set_line ADDRESS HASH QUOTA: write the users file atomically.
set_line() {
    local addr=$1 h=$2 q=$3 extra="" tmp
    [ "$q" != default ] && [ -n "$q" ] && extra="userdb_quota/user/quota_storage_size=$q"
    tmp=$(mktemp "$USERS.XXXXXX")
    grep -v "^$addr:" "$USERS" >"$tmp" || true
    printf '%s:%s::::::%s\n' "$addr" "$h" "$extra" >>"$tmp"
    chmod 0640 "$tmp"
    chown --reference="$USERS" "$tmp"
    mv "$tmp" "$USERS"
}

field() { grep "^$1:" "$USERS" | cut -d: -f"$2"; }

apply() {
    local args=(--configure)
    [ -n "$ROOT" ] && args+=(--root "$ROOT" --project "$PROJECT")
    "$SRC_DIR/install.sh" "${args[@]}" >/dev/null
}

cmd=${1:-}
case "$cmd" in
    add)
        [ $# -ge 2 ] || die "usage: mailuser.sh add ADDRESS [QUOTA]"
        check_addr "$2"
        q=${3:-default}; check_quota "$q"
        exists "$2" && die "$2 exists"
        h=$(read_password | hash)
        set_line "$2" "$h" "$q"
        apply
        echo "added $2"
        ;;
    passwd)
        [ $# -eq 2 ] || die "usage: mailuser.sh passwd ADDRESS"
        check_addr "$2"; exists "$2" || die "no mailbox $2"
        q=$(field "$2" 8 | sed -n 's|.*userdb_quota/user/quota_storage_size=\([^ ]*\).*|\1|p')
        h=$(read_password | hash)
        set_line "$2" "$h" "${q:-default}"
        compose exec -T dovecot doveadm auth cache flush >/dev/null 2>&1 || true
        echo "password of $2 changed"
        ;;
    quota)
        [ $# -eq 3 ] || die "usage: mailuser.sh quota ADDRESS QUOTA"
        check_addr "$2"; exists "$2" || die "no mailbox $2"; check_quota "$3"
        set_line "$2" "$(field "$2" 2)" "$3"
        compose exec -T dovecot doveadm auth cache flush >/dev/null 2>&1 || true
        echo "quota of $2: $3"
        ;;
    del)
        [ $# -eq 2 ] || die "usage: mailuser.sh del ADDRESS"
        check_addr "$2"; exists "$2" || die "no mailbox $2"
        tmp=$(mktemp "$USERS.XXXXXX")
        grep -v "^$2:" "$USERS" >"$tmp" || true
        chmod 0640 "$tmp"; chown --reference="$USERS" "$tmp"; mv "$tmp" "$USERS"
        apply
        echo "removed $2; its mail stays in $DATA_DIR/vmail/${2#*@}/${2%@*} until you delete it"
        ;;
    list)
        while IFS=: read -r addr _ _ _ _ _ _ extra; do
            [ -n "$addr" ] || continue
            q=$(printf '%s' "$extra" | sed -n 's|.*userdb_quota/user/quota_storage_size=\([^ ]*\).*|\1|p')
            printf '%-40s quota %s\n' "$addr" "${q:-default}"
        done <"$USERS"
        ;;
    *)
        sed -n '2,12s/^# \{0,1\}//p' "$0"
        exit 2
        ;;
esac
