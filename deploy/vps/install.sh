#!/usr/bin/env bash
# shellcheck disable=SC2034 # template variables are read through ${!v} in subst()
# Scalemail VPS installer. Run as root from the unpacked bundle (make
# vps-bundle) or from deploy/vps in a checkout:
#
#   sudo ./install.sh              first run: writes /etc/scalemail/scalemail.env
#                                  and stops; edit it, then run again
#   sudo ./install.sh              full install or update (idempotent)
#   sudo ./install.sh --configure  render configuration again and reload
#   sudo ./install.sh --dry-run    print what would be done, change nothing
#
# Safe to run again: keys, databases, mail and hand-edited configuration are
# never overwritten unless --force is given, and then a dated backup is
# made first. See README.md.

set -euo pipefail
umask 027
# "&" in a replacement string is literal (bash 5.2 would insert the match).
shopt -u patsub_replacement 2>/dev/null || true

SRC_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

usage() {
    cat <<'EOF'
usage: install.sh [options]

  --dry-run          print the actions, change nothing
  --force            overwrite configuration edited by hand (a dated backup
                     is kept next to it)
  --configure        only render configuration, regenerate the mail maps and
                     reload the running stack
  --force-certs      request the Let's Encrypt certificate again
  --env FILE         settings file (default /etc/scalemail/scalemail.env)
  --only STEPS       comma-separated subset of: packages users dirs images
                     dkim tls config mailboxes systemd start admin certs
                     firewall harden tunnel
  --skip STEPS       run everything except these steps
  --yes              do not ask before changing the SSH configuration

Testing only (see README.md, "Testing the kit locally"):
  --root DIR         prefix every path with DIR (no systemd, no host changes)
  --test-ca DIR      take fullchain.pem and privkey.pem from DIR instead of
                     Let's Encrypt
  --project NAME     docker compose project name (default scalemail)
EOF
}

# --- options ------------------------------------------------------------------
DRY_RUN=0
FORCE=0
FORCE_CERTS=0
ASSUME_YES=0
ROOT=""
TEST_CA=""
PROJECT=scalemail
ENV_FILE=""
ONLY=""
SKIP=""

while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run) DRY_RUN=1 ;;
        --force) FORCE=1 ;;
        --force-certs) FORCE_CERTS=1 ;;
        --configure) ONLY="config,reload" ;;
        --yes) ASSUME_YES=1 ;;
        --env) ENV_FILE=$2; shift ;;
        --only) ONLY=$2; shift ;;
        --skip) SKIP=$2; shift ;;
        --root) ROOT=$(realpath -m "$2"); shift ;;
        --test-ca) TEST_CA=$(realpath "$2"); shift ;;
        --project) PROJECT=$2; shift ;;
        -h | --help) usage; exit 0 ;;
        *) echo "install.sh: unknown option $1" >&2; usage >&2; exit 2 ;;
    esac
    shift
done

ETC_DIR=$ROOT/etc/scalemail
DATA_DIR=$ROOT/var/lib/scalemail
OPT_DIR=$ROOT/opt/scalemail
BACKUP_DIR=$ROOT/var/backups/scalemail
ENV_FILE=${ENV_FILE:-$ETC_DIR/scalemail.env}

# Container users (fixed by the images): distroless "nonroot" and Dovecot's vmail.
NONROOT_UID=65532
VMAIL_UID=5000

log() { printf '==> %s\n' "$*"; }
warn() { printf 'WARNING: %s\n' "$*" >&2; }
die() { printf 'install.sh: %s\n' "$*" >&2; exit 1; }

# run CMD...: execute, or only print it in --dry-run.
run() {
    if [ "$DRY_RUN" = 1 ]; then
        printf '   [dry-run] %s\n' "$*"
    else
        "$@"
    fi
}

want() {
    local s=$1
    if [ -n "$ONLY" ]; then
        case ",$ONLY," in *",$s,"*) ;; *) return 1 ;; esac
    fi
    case ",$SKIP," in *",$s,"*) return 1 ;; esac
    return 0
}

# --- settings -------------------------------------------------------------------
# The env file is parsed, never sourced: only KEY=value lines with known
# key syntax are read, and values are taken literally.
load_env() {
    local line key value n=0
    while IFS= read -r line || [ -n "$line" ]; do
        n=$((n + 1))
        case "$line" in '' | '#'*) continue ;; esac
        key=${line%%=*}
        value=${line#*=}
        [[ "$key" =~ ^[A-Z][A-Z0-9_]*$ ]] || die "$1:$n: not a KEY=value line"
        printf -v "CFG_$key" '%s' "$value"
    done <"$1"
}

# cfg KEY [DEFAULT]: the setting, or DEFAULT when unset or empty.
cfg() {
    local v="CFG_$1"
    if [ -n "${!v:-}" ]; then printf '%s' "${!v}"; else printf '%s' "${2:-}"; fi
}

is_yes() { case "$(cfg "$1" "${2:-no}")" in yes | YES | 1 | true) return 0 ;; *) return 1 ;; esac; }

check_name() { [[ "$2" =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$ ]] || die "$1=$2 is not a lower-case host name"; }
check_ipv4() { [[ "$2" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || die "$1=$2 is not an IPv4 address"; }
check_num() { [[ "$2" =~ ^[0-9]+(\.[0-9]+)?$ ]] || die "$1=$2 is not a number"; }

setup_env() {
    if [ ! -f "$ENV_FILE" ]; then
        log "first run: writing $ENV_FILE"
        run install -d -m 0750 "$(dirname "$ENV_FILE")"
        run install -m 0640 "$SRC_DIR/scalemail.env.example" "$ENV_FILE"
        if [ "$DRY_RUN" = 0 ] && [ -z "$ROOT" ]; then
            chgrp scalemail "$ENV_FILE" 2>/dev/null || true
        fi
        echo "Edit $ENV_FILE (at least ACME_EMAIL and, for the LLM, DEEPSEEK_API_KEY), then run install.sh again."
        exit 0
    fi
    load_env "$ENV_FILE"

    DOMAIN=$(cfg DOMAIN); check_name DOMAIN "$DOMAIN"
    MAIL_HOST=$(cfg MAIL_HOST "mail.$DOMAIN"); check_name MAIL_HOST "$MAIL_HOST"
    CONSOLE_HOST=$(cfg CONSOLE_HOST "console.$DOMAIN"); check_name CONSOLE_HOST "$CONSOLE_HOST"
    MTA_STS_HOST=$(cfg MTA_STS_HOST "mta-sts.$DOMAIN"); check_name MTA_STS_HOST "$MTA_STS_HOST"
    [ "$MTA_STS_HOST" = "mta-sts.$DOMAIN" ] || die "MTA_STS_HOST must be mta-sts.$DOMAIN (RFC 8461)"
    PUBLIC_IP=$(cfg PUBLIC_IP); check_ipv4 PUBLIC_IP "$PUBLIC_IP"
    SUBNET_PREFIX=$(cfg SUBNET_PREFIX 172.30.77)
    [[ "$SUBNET_PREFIX" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]] || die "SUBNET_PREFIX=$SUBNET_PREFIX must be three octets"
    BRIDGE_NAME=$(cfg BRIDGE_NAME br-scalemail)
    [[ "$BRIDGE_NAME" =~ ^[a-z0-9-]{1,15}$ ]] || die "BRIDGE_NAME=$BRIDGE_NAME is not a valid interface name"
    MESSAGE_SIZE_LIMIT=$(cfg MESSAGE_SIZE_LIMIT 26214400); check_num MESSAGE_SIZE_LIMIT "$MESSAGE_SIZE_LIMIT"
    DEFAULT_QUOTA=$(cfg DEFAULT_QUOTA 1G)
    [[ "$DEFAULT_QUOTA" =~ ^[0-9]+[KMGT]?$ ]] || die "DEFAULT_QUOTA=$DEFAULT_QUOTA must look like 1G"
    RETENTION_DAYS=$(cfg RETENTION_DAYS 180); check_num RETENTION_DAYS "$RETENTION_DAYS"
    ARCHIVE_MAX_BYTES=$(cfg ARCHIVE_MAX_BYTES 10737418240); check_num ARCHIVE_MAX_BYTES "$ARCHIVE_MAX_BYTES"
    ARCHIVE_MAX_AGE=$(cfg ARCHIVE_MAX_AGE 4320h)
    [[ "$ARCHIVE_MAX_AGE" =~ ^[0-9]+h$ ]] || die "ARCHIVE_MAX_AGE=$ARCHIVE_MAX_AGE must be hours, e.g. 4320h"
    TRAP_MAILBOX=$(cfg TRAP_MAILBOX trap)
    [[ "$TRAP_MAILBOX" =~ ^[a-z0-9._-]+$ ]] || die "TRAP_MAILBOX=$TRAP_MAILBOX is not a local part"
    ADMIN_USER=$(cfg ADMIN_USER admin)
    [[ "$ADMIN_USER" =~ ^[a-z0-9._-]{1,64}$ ]] || die "ADMIN_USER=$ADMIN_USER is not a user name"
    LLM_BACKEND=$(cfg LLM_BACKEND deepseek)
    LLM_DAILY_USD=$(cfg LLM_DAILY_USD 1.00); check_num LLM_DAILY_USD "$LLM_DAILY_USD"
    LLM_TUNNEL_PORT=$(cfg LLM_TUNNEL_PORT 11434); check_num LLM_TUNNEL_PORT "$LLM_TUNNEL_PORT"
    SSH_PORT=$(cfg SSH_PORT 22); check_num SSH_PORT "$SSH_PORT"
    SCALEMAIL_VERSION=$(cfg SCALEMAIL_VERSION dev)
    if [ -f "$SRC_DIR/VERSION" ] && [ -z "$(cfg SCALEMAIL_VERSION)" ]; then SCALEMAIL_VERSION=$(cat "$SRC_DIR/VERSION"); fi
    PROXY_IMAGE=$(cfg PROXY_IMAGE nginxinc/nginx-unprivileged:1.29-alpine)

    if is_yes HONEYPOT yes; then
        HONEYPOT=1
        POLICY_MODE=monitor
        DEFAULT_MILTER=accept
    else
        HONEYPOT=0
        POLICY_MODE=enforce
        DEFAULT_MILTER=tempfail
    fi
    MILTER_DEFAULT_ACTION=$(cfg MILTER_DEFAULT_ACTION "$DEFAULT_MILTER")
    case "$MILTER_DEFAULT_ACTION" in accept | tempfail) ;; *) die "MILTER_DEFAULT_ACTION must be accept or tempfail" ;; esac

    DEEPSEEK_KEY=$(cfg DEEPSEEK_API_KEY)
    case "$LLM_BACKEND" in
        deepseek) if [ -n "$DEEPSEEK_KEY" ]; then LLM_ON=true; else LLM_ON=false; fi ;;
        ollama) LLM_ON=true ;;
        none) LLM_ON=false ;;
        *) die "LLM_BACKEND must be deepseek, ollama or none" ;;
    esac
    if is_yes PAGECHECK_ENABLED yes; then PAGECHECK_ON=true; else PAGECHECK_ON=false; fi

    # Testing switches (README, "Testing the kit locally"); never needed on the VPS.
    BIND_ADDR=$(cfg BIND_ADDR 0.0.0.0)
    PORT_SMTP=$(cfg PORT_SMTP 25)
    PORT_SUBMISSIONS=$(cfg PORT_SUBMISSIONS 465)
    PORT_SUBMISSION=$(cfg PORT_SUBMISSION 587)
    PORT_IMAPS=$(cfg PORT_IMAPS 993)
    PORT_HTTP=$(cfg PORT_HTTP 80)
    PORT_HTTPS=$(cfg PORT_HTTPS 443)
    TEST_OVERRIDE=$(cfg TEST_COMPOSE_OVERRIDE)

    if [ -n "$ROOT" ]; then
        SCALEMAIL_GID=$(cfg TEST_SCALEMAIL_GID 4990)
        SSL_GID=$(cfg TEST_SSL_GID 4991)
    else
        SCALEMAIL_GID=$(getent group scalemail | cut -d: -f3 || true)
        SSL_GID=$(getent group ssl-cert | cut -d: -f3 || true)
    fi
}

# --- operating system ---------------------------------------------------------------
# Ubuntu 26.04 LTS is the target; Ubuntu 24.04 and Debian 12/13 are accepted.
# A newer release is not refused: the tools are checked instead.
check_os() {
    [ -n "$ROOT" ] && return 0
    [ "$(id -u)" = 0 ] || [ "$DRY_RUN" = 1 ] || die "run as root (sudo ./install.sh)"
    # shellcheck disable=SC1091
    . /etc/os-release
    OS_ID=$ID
    OS_VERSION=${VERSION_ID:-0}
    case "$OS_ID:$OS_VERSION" in
        ubuntu:26.04) ;;
        ubuntu:24.04 | debian:12 | debian:13) log "$PRETTY_NAME: accepted, not the primary target" ;;
        ubuntu:*)
            if [ "${OS_VERSION%%.*}" -gt 26 ]; then log "$PRETTY_NAME: newer than tested; checking tools instead"; else die "$PRETTY_NAME is too old (need 24.04 or newer)"; fi ;;
        *) die "unsupported system $PRETTY_NAME (Ubuntu 26.04/24.04, Debian 12/13)" ;;
    esac
    local sd=0
    if command -v systemctl >/dev/null; then
        sd=$(systemctl --version | awk 'NR==1 {print $2}')
    fi
    if [ "${sd:-0}" -lt 252 ]; then
        [ "$DRY_RUN" = 1 ] || die "systemd ${sd:-missing} is too old or missing (need 252 or newer)"
        warn "systemd ${sd:-missing}: a real run would stop here"
    fi
}

# --- packages -------------------------------------------------------------------
# Distribution packages where they are new enough (Ubuntu: docker.io and
# docker-compose-v2). Debian 12's compose is too old; there the Docker
# repository is used. Package names are assumptions for 26.04 (untested).
step_packages() {
    log "packages"
    export DEBIAN_FRONTEND=noninteractive
    local pkgs="nftables certbot sqlite3 openssl ca-certificates unattended-upgrades bind9-dnsutils"
    if ! docker compose version >/dev/null 2>&1; then
        case "$OS_ID:$OS_VERSION" in
            debian:12) install_docker_upstream ;;
            debian:*) pkgs="$pkgs docker.io docker-compose" ;;
            *) pkgs="$pkgs docker.io docker-compose-v2" ;;
        esac
    fi
    run apt-get update -q
    # shellcheck disable=SC2086
    run apt-get install -y -q --no-install-recommends $pkgs
    [ "$DRY_RUN" = 1 ] && return 0
    run systemctl enable --now docker.service
    local v
    v=$(docker compose version --short 2>/dev/null | sed 's/^v//')
    [ -n "$v" ] || die "docker compose is not available after installing packages"
    if [ "$(printf '%s\n2.20.0\n' "$v" | sort -V | head -n1)" != "2.20.0" ]; then
        die "docker compose $v is too old (need 2.20 or newer for optional dependencies)"
    fi
    command -v nft >/dev/null || die "nft missing"
    command -v certbot >/dev/null || die "certbot missing"
}

install_docker_upstream() {
    log "Debian 12: installing Docker from download.docker.com"
    run install -d -m 0755 /etc/apt/keyrings
    run sh -c 'curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc'
    run sh -c 'echo "deb [signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian bookworm stable" > /etc/apt/sources.list.d/docker.list'
    run apt-get update -q
    run apt-get install -y -q docker-ce docker-ce-cli containerd.io docker-compose-plugin
}

# --- users and directories ---------------------------------------------------------
step_users() {
    [ -n "$ROOT" ] && return 0
    log "users and groups"
    getent group scalemail >/dev/null || run groupadd --system scalemail
    getent passwd scalemail >/dev/null || run useradd --system --gid scalemail --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin scalemail
    getent group ssl-cert >/dev/null || run groupadd --system ssl-cert
    SCALEMAIL_GID=$(getent group scalemail | cut -d: -f3 || echo 0)
    SSL_GID=$(getent group ssl-cert | cut -d: -f3 || echo 0)
}

# mkdirp MODE OWNER:GROUP DIR...
mkdirp() {
    local mode=$1 owner=$2 d
    shift 2
    for d in "$@"; do
        # Not "install -o UID -g GID": the coreutils of Ubuntu 26.04 refuse
        # a numeric owner or group that has no passwd or group entry, and
        # the container users (65532, 5000) have none on the host. chown
        # takes numbers everywhere.
        run mkdir -p "$d"
        run chmod "$mode" "$d"
        run chown "$owner" "$d"
    done
}

step_dirs() {
    log "directories"
    mkdirp 0750 "0:$SCALEMAIL_GID" "$ETC_DIR" "$ETC_DIR/postfix" "$ETC_DIR/dovecot" "$ETC_DIR/.rendered"
    # Mounted as a directory into Dovecot, whose auth process has the
    # container's vmail group (5000) only.
    mkdirp 0750 "0:$VMAIL_UID" "$ETC_DIR/mail"
    mkdirp 0755 0:0 "$ETC_DIR/proxy" "$OPT_DIR"
    mkdirp 0750 "0:$SSL_GID" "$ETC_DIR/tls"
    # The DKIM key and the API key belong to the containers' user: dkim-sign
    # refuses a key that its group can read.
    mkdirp 0750 "$NONROOT_UID:$SCALEMAIL_GID" "$ETC_DIR/dkim" "$ETC_DIR/secrets"
    mkdirp 0755 0:0 "$DATA_DIR" "$DATA_DIR/acme"
    mkdirp 0750 "$NONROOT_UID:$NONROOT_UID" "$DATA_DIR/gateway"
    mkdirp 0750 "$VMAIL_UID:$VMAIL_UID" "$DATA_DIR/vmail"
    mkdirp 0700 0:0 "$BACKUP_DIR"
    if [ -f "$ENV_FILE" ]; then run chown "0:$SCALEMAIL_GID" "$ENV_FILE"; run chmod 0640 "$ENV_FILE"; fi
    # Password hashes: readable by Dovecot's auth process only, which gets
    # the container's vmail group (gid 5000) for it (dovecot.conf).
    [ -f "$ETC_DIR/mail/users" ] || { run touch "$ETC_DIR/mail/users"; }
    run chown "0:$VMAIL_UID" "$ETC_DIR/mail/users"
    run chmod 0640 "$ETC_DIR/mail/users"
}

# The kit itself (compose file, scripts, templates, units) goes to /opt/scalemail.
step_copy_kit() {
    [ "$SRC_DIR" = "$OPT_DIR" ] && return 0
    log "kit to $OPT_DIR"
    local f
    for f in compose.yaml install.sh mailuser.sh dns-records.sh backup.sh restore.sh certbot-deploy.sh scalemail.env.example gateway.yaml.tmpl README.md; do
        if [ -f "$SRC_DIR/$f" ]; then run install -m 0644 "$SRC_DIR/$f" "$OPT_DIR/$f"; fi
    done
    for f in install.sh mailuser.sh dns-records.sh backup.sh restore.sh certbot-deploy.sh; do
        if [ -f "$OPT_DIR/$f" ] || [ "$DRY_RUN" = 1 ]; then run chmod 0755 "$OPT_DIR/$f"; fi
    done
    run rm -rf "$OPT_DIR/templates" "$OPT_DIR/systemd" "$OPT_DIR/tunnel"
    run cp -R "$SRC_DIR/templates" "$SRC_DIR/systemd" "$OPT_DIR/"
    if [ -d "$SRC_DIR/tunnel" ]; then run cp -R "$SRC_DIR/tunnel" "$OPT_DIR/"; fi
    run chmod -R u=rwX,go=rX "$OPT_DIR/templates" "$OPT_DIR/systemd"
}

# --- images ---------------------------------------------------------------------
step_images() {
    local tar loaded=0
    for tar in "$SRC_DIR"/images/*.tar; do
        [ -f "$tar" ] || continue
        log "loading image $(basename "$tar")"
        run docker load -i "$tar"
        loaded=1
    done
    [ "$loaded" = 1 ] || log "no images/ in the bundle: expecting scalemail/*:$SCALEMAIL_VERSION to be present"
    [ "$DRY_RUN" = 1 ] && return 0
    local img
    for img in gateway postfix dovecot plugin-llm plugin-pagecheck; do
        docker image inspect "scalemail/$img:$SCALEMAIL_VERSION" >/dev/null 2>&1 || die "image scalemail/$img:$SCALEMAIL_VERSION missing (make vps-bundle)"
    done
    docker image inspect "$PROXY_IMAGE" >/dev/null 2>&1 || run docker pull "$PROXY_IMAGE"
}

# --- DKIM ----------------------------------------------------------------------
# A 2048-bit key with a dated selector (sYYYYMM), made once. Rotating: delete
# the selector file, run install.sh, publish the new record, keep the old
# record for a week.
step_dkim() {
    local sel_file=$ETC_DIR/dkim/selector key
    if [ -f "$sel_file" ]; then
        DKIM_SELECTOR=$(cat "$sel_file")
    else
        DKIM_SELECTOR=s$(date -u +%Y%m)
    fi
    key=$ETC_DIR/dkim/$DOMAIN.$DKIM_SELECTOR.key
    if [ -f "$key" ]; then
        log "DKIM key $DKIM_SELECTOR._domainkey.$DOMAIN exists, kept"
    else
        log "DKIM key $DKIM_SELECTOR._domainkey.$DOMAIN (new)"
        run openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$key"
        run sh -c "printf '%s\n' '$DKIM_SELECTOR' > '$sel_file'"
    fi
    run chown "$NONROOT_UID:$SCALEMAIL_GID" "$key"
    run chmod 0400 "$key"
    if [ "$DRY_RUN" = 0 ]; then
        printf 'v=DKIM1; k=rsa; p=%s' "$(openssl pkey -in "$key" -pubout -outform DER | base64 | tr -d '\n')" >"$ETC_DIR/dkim/$DOMAIN.$DKIM_SELECTOR.txt"
        chmod 0644 "$ETC_DIR/dkim/$DOMAIN.$DKIM_SELECTOR.txt" "$sel_file"
    fi
}

# --- TLS --------------------------------------------------------------------
# One certificate for MAIL_HOST, CONSOLE_HOST and MTA_STS_HOST, copied to
# /etc/scalemail/tls (root:ssl-cert 0640) by certbot-deploy.sh. Until
# Let's Encrypt has issued it, a self-signed placeholder lets the stack
# start (port 80 must answer the ACME challenge).
step_tls() {
    local tls=$ETC_DIR/tls
    if [ -n "$TEST_CA" ]; then
        log "TLS from the test CA in $TEST_CA (testing switch)"
        run sh -c 'umask 077 && cp "$1/fullchain.pem" "$1/privkey.pem" "$2/"' sh "$TEST_CA" "$tls"
        run chown "0:$SSL_GID" "$tls/fullchain.pem" "$tls/privkey.pem"
        run chmod 0640 "$tls/fullchain.pem" "$tls/privkey.pem"
        return 0
    fi
    if [ -f "$tls/fullchain.pem" ] && [ -f "$tls/privkey.pem" ]; then
        log "TLS certificate present, kept"
        return 0
    fi
    log "TLS placeholder (self-signed, 30 days) until Let's Encrypt issues the real one"
    run openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=$MAIL_HOST" \
        -addext "subjectAltName=DNS:$MAIL_HOST,DNS:$CONSOLE_HOST,DNS:$MTA_STS_HOST" \
        -keyout "$tls/privkey.pem" -out "$tls/fullchain.pem"
    run chown "0:$SSL_GID" "$tls/privkey.pem" "$tls/fullchain.pem"
    run chmod 0640 "$tls/privkey.pem" "$tls/fullchain.pem"
}

step_certs() {
    [ -n "$TEST_CA" ] && return 0
    [ -n "$ROOT" ] && return 0
    local acme_email staging=() force=() live=/etc/letsencrypt/live/scalemail
    acme_email=$(cfg ACME_EMAIL)
    if [ -d "$live" ] && [ "$FORCE_CERTS" = 0 ]; then
        log "Let's Encrypt certificate exists; renewal is certbot.timer's job"
        return 0
    fi
    if [ -z "$acme_email" ]; then
        warn "ACME_EMAIL is empty: no certificate requested; the stack runs on the self-signed placeholder. Set it and run install.sh again."
        return 0
    fi
    is_yes ACME_STAGING no && staging=(--staging)
    [ "$FORCE_CERTS" = 1 ] && force=(--force-renewal)
    log "requesting the certificate from Let's Encrypt${staging:+ (staging)}"
    # The proxy serves /.well-known/acme-challenge/ from DATA_DIR/acme.
    run certbot certonly --non-interactive --agree-tos --no-eff-email \
        --email "$acme_email" "${staging[@]}" \
        --webroot --webroot-path "$DATA_DIR/acme" \
        --cert-name scalemail --key-type ecdsa \
        -d "$MAIL_HOST" -d "$CONSOLE_HOST" -d "$MTA_STS_HOST" \
        --deploy-hook "$OPT_DIR/certbot-deploy.sh" "${force[@]}"
    # Debian and Ubuntu's certbot package renews twice a day through certbot.timer.
    run systemctl enable --now certbot.timer
}

# --- configuration ------------------------------------------------------------------
# subst: replace every @NAME@ in stdin with the variable NAME.
SUBST_VARS="DOMAIN MAIL_HOST CONSOLE_HOST MTA_STS_HOST PUBLIC_IP SUBNET_PREFIX MESSAGE_SIZE_LIMIT
DEFAULT_QUOTA MILTER_DEFAULT_ACTION POLICY_MODE TRAP_RECIPIENTS ARCHIVE_DIR ARCHIVE_MAX_BYTES
ARCHIVE_MAX_AGE LLM_ON PAGECHECK_ON DKIM_SELECTOR POSTURE_EXTRA_CA CONSOLE_ALLOW_RULES
DEEPSEEK_BASE_URL DEEPSEEK_MODEL LLM_DAILY_USD OLLAMA_MODEL LLM_TUNNEL_PORT"

subst() {
    local text v
    text=$(cat; printf x)
    text=${text%x}
    for v in $SUBST_VARS; do
        text=${text//@$v@/${!v}}
    done
    printf '%s' "$text"
}

# put DEST MODE OWNER: write stdin to DEST unless DEST was edited by hand
# since install.sh last wrote it (then keep it and warn, or with --force
# back it up and replace it).
put() {
    local dest=$1 mode=$2 owner=$3 tmp sum_file new_sum
    tmp=$(mktemp)
    cat >"$tmp"
    sum_file=$ETC_DIR/.rendered/$(printf '%s' "${dest#"$ETC_DIR"/}" | tr '/' '_').sha256
    new_sum=$(sha256sum "$tmp" | cut -d' ' -f1)
    if [ -f "$dest" ]; then
        local cur_sum old_sum=""
        cur_sum=$(sha256sum "$dest" | cut -d' ' -f1)
        [ -f "$sum_file" ] && old_sum=$(cat "$sum_file")
        if [ "$cur_sum" = "$new_sum" ]; then
            rm -f "$tmp"
            run chmod "$mode" "$dest"; run chown "$owner" "$dest"
            return 0
        fi
        if [ -n "$old_sum" ] && [ "$cur_sum" != "$old_sum" ]; then
            if [ "$FORCE" = 1 ]; then
                local bak
                bak=$dest.bak-$(date +%Y%m%d%H%M%S)
                log "  $dest was edited by hand; saved as $bak (--force)"
                run cp -p "$dest" "$bak"
            else
                warn "$dest was edited by hand: kept. Use --force to replace it (a backup is made)."
                rm -f "$tmp"
                return 0
            fi
        fi
    fi
    log "  write $dest"
    if [ "$DRY_RUN" = 1 ]; then rm -f "$tmp"; return 0; fi
    if [ -f "$dest" ]; then
        # Rewritten in place: several files are bind-mounted one by one
        # into the containers, and a mount keeps pointing at the old inode
        # if the file is replaced with mv.
        cat "$tmp" >"$dest"
        rm -f "$tmp"
    else
        mv "$tmp" "$dest"
    fi
    chmod "$mode" "$dest"
    chown "$owner" "$dest"
    printf '%s\n' "$new_sum" >"$sum_file"
}

# users_list: the mailbox addresses in /etc/scalemail/mail/users.
users_list() { cut -d: -f1 "$ETC_DIR/mail/users" 2>/dev/null | grep '@' || true; }

step_config() {
    log "configuration"
    [ -n "${DKIM_SELECTOR:-}" ] || DKIM_SELECTOR=$(cat "$ETC_DIR/dkim/selector" 2>/dev/null || echo "s$(date -u +%Y%m)")
    local users u t
    users=$(users_list | sort)

    # Trap recipients: the whole domain minus the real mailboxes in honeypot
    # mode, plus TRAP_EXTRA.
    TRAP_RECIPIENTS=""
    if [ "$HONEYPOT" = 1 ]; then
        TRAP_RECIPIENTS="\"@$DOMAIN\""
        for u in $users; do
            [ "$u" = "$TRAP_MAILBOX@$DOMAIN" ] && continue
            TRAP_RECIPIENTS="$TRAP_RECIPIENTS, \"!$u\""
        done
    fi
    for t in $(cfg TRAP_EXTRA | tr ',' ' '); do
        TRAP_RECIPIENTS="${TRAP_RECIPIENTS:+$TRAP_RECIPIENTS, }\"$t\""
    done
    if [ "$HONEYPOT" = 1 ]; then ARCHIVE_DIR=/var/lib/scalemail/archive; else ARCHIVE_DIR=""; fi
    POSTURE_EXTRA_CA=""
    DEEPSEEK_BASE_URL=$(cfg DEEPSEEK_BASE_URL https://api.deepseek.com)
    DEEPSEEK_MODEL=$(cfg DEEPSEEK_MODEL deepseek-flash)
    OLLAMA_MODEL=$(cfg OLLAMA_MODEL qwen3:8b)
    CONSOLE_ALLOW_RULES=""
    local a
    for a in $(cfg CONSOLE_ALLOW | tr ',' ' '); do
        [[ "$a" =~ ^[0-9./]+$ ]] || die "CONSOLE_ALLOW entry $a is not an IPv4 address or range"
        CONSOLE_ALLOW_RULES="$CONSOLE_ALLOW_RULES    allow $a;"$'\n'
    done
    [ -n "$CONSOLE_ALLOW_RULES" ] && CONSOLE_ALLOW_RULES="$CONSOLE_ALLOW_RULES    deny all;"

    local tpl=$SRC_DIR/templates
    subst <"$tpl/postfix/main.cf" | put "$ETC_DIR/postfix/main.cf" 0640 "0:$SCALEMAIL_GID"
    subst <"$tpl/postfix/master.cf" | put "$ETC_DIR/postfix/master.cf" 0640 "0:$SCALEMAIL_GID"
    put "$ETC_DIR/postfix/entrypoint.sh" 0750 "0:$SCALEMAIL_GID" <"$tpl/postfix/entrypoint.sh"
    subst <"$tpl/dovecot/dovecot.conf" | put "$ETC_DIR/dovecot/dovecot.conf" 0640 "0:$SCALEMAIL_GID"
    subst <"$SRC_DIR/gateway.yaml.tmpl" | put "$ETC_DIR/gateway.yaml" 0640 "0:$SCALEMAIL_GID"
    subst <"$tpl/plugin-pagecheck.yaml" | put "$ETC_DIR/plugin-pagecheck.yaml" 0644 0:0
    case "$LLM_BACKEND" in
        ollama) subst <"$tpl/plugin-llm.ollama.yaml" | put "$ETC_DIR/plugin-llm.yaml" 0644 0:0 ;;
        *) subst <"$tpl/plugin-llm.deepseek.yaml" | put "$ETC_DIR/plugin-llm.yaml" 0644 0:0 ;;
    esac
    subst <"$tpl/proxy/nginx.conf" | put "$ETC_DIR/proxy/nginx.conf" 0644 0:0
    # MTA-STS policy (RFC 8461), CRLF lines. "testing" first: receivers
    # report failures but still deliver. Switch to enforce in scalemail.env
    # (MTA_STS_MODE) after a few weeks of clean TLS reports, and bump the id.
    printf 'version: STSv1\r\nmode: %s\r\nmx: %s\r\nmax_age: %s\r\n' \
        "$(cfg MTA_STS_MODE testing)" "$MAIL_HOST" "$(cfg MTA_STS_MAX_AGE 86400)" |
        put "$ETC_DIR/proxy/mta-sts.txt" 0644 0:0

    write_maps "$users"
    write_secret
    write_compose_env
}

# Postfix maps from the users file. In honeypot mode the catch-all sends
# every other address of DOMAIN to the trap mailbox; the identity lines
# keep real mailboxes out of it.
write_maps() {
    local users=$1 u vmailbox="" virtual="" sender=""
    for u in $users; do
        vmailbox="$vmailbox$u ${u#*@}/${u%@*}/"$'\n'
        virtual="$virtual$u $u"$'\n'
        sender="$sender$u $u"$'\n'
    done
    if ! grep -qx "postmaster@$DOMAIN" <<<"$users"; then
        virtual="${virtual}postmaster@$DOMAIN $TRAP_MAILBOX@$DOMAIN"$'\n'
    fi
    if grep -qx "postmaster@$DOMAIN" <<<"$users"; then
        virtual="${virtual}abuse@$DOMAIN postmaster@$DOMAIN"$'\n'
    fi
    if [ "$HONEYPOT" = 1 ]; then
        virtual="$virtual@$DOMAIN $TRAP_MAILBOX@$DOMAIN"$'\n'
    fi
    printf '# Written by install.sh from /etc/scalemail/mail/users; do not edit.\n%s' "$vmailbox" | put "$ETC_DIR/postfix/vmailbox" 0640 "0:$SCALEMAIL_GID"
    printf '# Written by install.sh; do not edit. Real mailboxes first, then the catch-all.\n%s' "$virtual" | put "$ETC_DIR/postfix/virtual" 0640 "0:$SCALEMAIL_GID"
    printf '# Written by install.sh; do not edit.\n%s' "$sender" | put "$ETC_DIR/postfix/sender_login" 0640 "0:$SCALEMAIL_GID"
}

# The DeepSeek key becomes a Docker secret file; it is never printed, put
# on a command line or into the environment of a container.
write_secret() {
    local f=$ETC_DIR/secrets/deepseek_api_key
    [ "$DRY_RUN" = 1 ] && { log "  write $f (not shown)"; return 0; }
    # In place (the secret is a file mount); created empty and closed
    # before the key is written, so it is never readable by others.
    [ -f "$f" ] || (umask 077 && : > "$f")
    chown "$NONROOT_UID:$SCALEMAIL_GID" "$f"
    chmod 0400 "$f"
    printf '%s' "$DEEPSEEK_KEY" >"$f"
    if [ "$LLM_BACKEND" = deepseek ] && [ "$LLM_ON" = false ]; then
        warn "DEEPSEEK_API_KEY is empty: the LLM plugin is off; mail is judged without it."
    fi
}

write_compose_env() {
    local profiles=""
    [ "$LLM_ON" = true ] && profiles=llm
    [ "$PAGECHECK_ON" = true ] && profiles=${profiles:+$profiles,}pagecheck
    {
        echo "# Written by install.sh from scalemail.env; do not edit."
        echo "ETC_DIR=$ETC_DIR"
        echo "DATA_DIR=$DATA_DIR"
        echo "SCALEMAIL_VERSION=$SCALEMAIL_VERSION"
        echo "PROXY_IMAGE=$PROXY_IMAGE"
        echo "MAIL_HOST=$MAIL_HOST"
        echo "RETENTION_DAYS=$RETENTION_DAYS"
        echo "SCALEMAIL_GID=$SCALEMAIL_GID"
        echo "SSL_GID=$SSL_GID"
        echo "SUBNET_PREFIX=$SUBNET_PREFIX"
        echo "BRIDGE_NAME=$BRIDGE_NAME"
        echo "BIND_ADDR=$BIND_ADDR"
        echo "PORT_SMTP=$PORT_SMTP"
        echo "PORT_SUBMISSIONS=$PORT_SUBMISSIONS"
        echo "PORT_SUBMISSION=$PORT_SUBMISSION"
        echo "PORT_IMAPS=$PORT_IMAPS"
        echo "PORT_HTTP=$PORT_HTTP"
        echo "PORT_HTTPS=$PORT_HTTPS"
        echo "COMPOSE_PROFILES=$profiles"
        if [ -n "$TEST_OVERRIDE" ]; then echo "KIT_TEST_DIR=$(dirname "$TEST_OVERRIDE")"; fi
    } | put "$ETC_DIR/compose.env" 0640 "0:$SCALEMAIL_GID"
}

# --- compose ----------------------------------------------------------------------
compose() {
    local files=(-f "$OPT_DIR/compose.yaml")
    [ -n "${TEST_OVERRIDE:-}" ] && files+=(-f "$TEST_OVERRIDE")
    docker compose -p "$PROJECT" "${files[@]}" --env-file "$ETC_DIR/compose.env" "$@"
}

running() { [ "$DRY_RUN" = 0 ] && [ -n "$(compose ps -q --status running "$1" 2>/dev/null)" ]; }

step_start() {
    log "starting the stack"
    if [ -n "$ROOT" ]; then
        run compose up -d --wait --remove-orphans
    else
        run systemctl restart scalemail.service
    fi
}

# Reload after a configuration change, without dropping connections where
# the daemon allows it.
step_reload() {
    [ "$DRY_RUN" = 1 ] && { log "[dry-run] reload the running stack"; return 0; }
    running postfix || { log "stack not running: nothing to reload"; return 0; }
    log "reloading"
    compose exec -T postfix sh /etc/scalemail/postfix/entrypoint.sh reload || compose restart postfix
    compose exec -T dovecot doveadm reload || compose restart dovecot
    compose exec -T proxy nginx -s reload || compose restart proxy
    # The gateway and the plugins read their configuration at start, and
    # the profiles (which plugins run) may have changed.
    compose up -d --wait --remove-orphans
    local s
    for s in plugin-llm plugin-pagecheck gateway; do
        if running "$s"; then compose restart "$s"; fi
    done
    compose up -d --wait
}

# --- mailboxes and the console administrator -----------------------------------------
# hash_password: ARGON2ID hash of the password on stdin, made by doveadm in
# the Dovecot image (no network, password never on a command line).
hash_password() {
    if command -v doveadm >/dev/null 2>&1; then
        doveadm pw -s ARGON2ID
    else
        docker run --rm -i --network none --entrypoint doveadm "scalemail/dovecot:$SCALEMAIL_VERSION" pw -s ARGON2ID
    fi
}

new_password() { openssl rand -base64 18 | tr -d '/+=' | cut -c1-20; }

PRINT_ONCE=""

step_mailboxes() {
    local box addr pw hash created=0
    local boxes="postmaster dmarc tlsrpt"
    [ "$HONEYPOT" = 1 ] && boxes="$TRAP_MAILBOX $boxes"
    for box in $boxes; do
        addr=$box@$DOMAIN
        grep -q "^$addr:" "$ETC_DIR/mail/users" 2>/dev/null && continue
        log "mailbox $addr"
        [ "$DRY_RUN" = 1 ] && continue
        pw=$(new_password)
        hash=$(printf '%s\n%s\n' "$pw" "$pw" | hash_password | tail -n1)
        case "$hash" in '{ARGON2ID}'*) ;; *) die "could not hash a password with doveadm" ;; esac
        printf '%s:%s::::::\n' "$addr" "$hash" >>"$ETC_DIR/mail/users"
        PRINT_ONCE="$PRINT_ONCE  IMAP $addr  password: $pw"$'\n'
        created=1
    done
    if [ "$created" = 1 ]; then
        # The maps and trap list depend on the mailboxes.
        step_config
    fi
}

step_admin() {
    [ "$DRY_RUN" = 1 ] && { log "[dry-run] create console administrator $ADMIN_USER if missing"; return 0; }
    local gw=(compose exec -T gateway /usr/local/bin/gateway -config /etc/scalemail/config.yaml user)
    local existing
    existing=$("${gw[@]}" list 2>/dev/null | awk 'NR>1 {print $1}' || true)
    if grep -qx "$ADMIN_USER" <<<"$existing"; then
        log "console administrator $ADMIN_USER exists"
        return 0
    fi
    log "console administrator $ADMIN_USER"
    local pw
    pw=$(new_password)
    printf '%s\n' "$pw" | "${gw[@]}" add "$ADMIN_USER" --role admin >/dev/null
    PRINT_ONCE="$PRINT_ONCE  console https://$CONSOLE_HOST  user: $ADMIN_USER  password: $pw"$'\n'
}

# --- systemd ------------------------------------------------------------------------
step_systemd() {
    [ -n "$ROOT" ] && return 0
    log "systemd units"
    local u
    for u in scalemail.service scalemail-backup.service scalemail-backup.timer scalemail-firewall.service; do
        sed "s#@OPT_DIR@#$OPT_DIR#g; s#@ETC_DIR@#$ETC_DIR#g; s#@DATA_DIR@#$DATA_DIR#g; s#@BACKUP_DIR@#$BACKUP_DIR#g" \
            "$SRC_DIR/systemd/$u" | put_unit "/etc/systemd/system/$u"
    done
    run systemctl daemon-reload
    run systemctl enable scalemail.service scalemail-backup.timer
    run systemctl start scalemail-backup.timer
}

put_unit() {
    local dest=$1 tmp
    tmp=$(mktemp)
    cat >"$tmp"
    if [ -f "$dest" ] && cmp -s "$tmp" "$dest"; then rm -f "$tmp"; return 0; fi
    log "  write $dest"
    if [ "$DRY_RUN" = 1 ]; then rm -f "$tmp"; return 0; fi
    chmod 0644 "$tmp"
    mv "$tmp" "$dest"
}

# --- firewall -----------------------------------------------------------------------
# Our own table (inet scalemail), loaded by scalemail-firewall.service.
# The stock /etc/nftables.conf starts with "flush ruleset", which would
# delete Docker's rules, so nftables.service is not used.
step_firewall() {
    [ -n "$ROOT" ] && return 0
    is_yes HARDEN_FIREWALL yes || { log "firewall: off (HARDEN_FIREWALL)"; return 0; }
    log "firewall (nftables table inet scalemail)"
    local llm_rule=""
    if [ "$LLM_BACKEND" = ollama ]; then
        llm_rule="iifname \"$BRIDGE_NAME\" ip saddr $SUBNET_PREFIX.21 ip daddr $SUBNET_PREFIX.1 tcp dport $LLM_TUNNEL_PORT accept"
    fi
    sed "s#@SSH_PORT@#$SSH_PORT#g; s#@BRIDGE_NAME@#$BRIDGE_NAME#g; s#@LLM_TUNNEL_RULE@#$llm_rule#g" \
        "$SRC_DIR/templates/nftables.conf" | put "$ETC_DIR/nftables.conf" 0640 0:0
    if [ "$DRY_RUN" = 0 ]; then
        nft -c -f "$ETC_DIR/nftables.conf" || die "nftables.conf does not load; firewall unchanged"
    fi
    run systemctl enable scalemail-firewall.service
    run systemctl restart scalemail-firewall.service
    if systemctl is-enabled nftables.service >/dev/null 2>&1; then
        warn "nftables.service is enabled; its /etc/nftables.conf usually starts with 'flush ruleset', which removes Docker's rules on restart. Consider: systemctl disable nftables.service"
    fi
}

# --- host hardening ----------------------------------------------------------------
# authorized_key_users: users (root or members of sudo) with a key in
# ~/.ssh/authorized_keys.
authorized_key_users() {
    local u home
    for u in root $(getent group sudo | cut -d: -f4 | tr ',' ' '); do
        home=$(getent passwd "$u" | cut -d: -f6)
        if [ -n "$home" ] && grep -qE '^(ssh-|ecdsa-|sk-)' "$home/.ssh/authorized_keys" 2>/dev/null; then
            echo "$u"
        fi
    done
    return 0
}

step_harden() {
    [ -n "$ROOT" ] && return 0
    harden_ssh
    if is_yes HARDEN_UPGRADES yes; then
        log "unattended security upgrades"
        printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' | put_unit /etc/apt/apt.conf.d/20auto-upgrades
        # No automatic reboots: a kernel update waits for the owner.
        printf 'Unattended-Upgrade::Automatic-Reboot "false";\n' | put_unit /etc/apt/apt.conf.d/52scalemail-unattended
    fi
    if is_yes HARDEN_SYSCTL yes; then
        log "sysctl"
        put_unit /etc/sysctl.d/90-scalemail.conf <"$SRC_DIR/templates/sysctl.conf"
        run sysctl --system -q
    fi
    if is_yes HARDEN_JOURNAL yes; then
        log "journald size cap"
        run install -d -m 0755 /etc/systemd/journald.conf.d
        printf '[Journal]\nSystemMaxUse=500M\nMaxRetentionSec=1month\n' | put_unit /etc/systemd/journald.conf.d/50-scalemail.conf
        run systemctl restart systemd-journald
    fi
    log "time: NTP on, zone $(cfg TIMEZONE UTC)"
    run timedatectl set-ntp true || warn "could not enable NTP"
    run timedatectl set-timezone "$(cfg TIMEZONE UTC)" || warn "could not set the time zone"
    if is_yes HARDEN_SWAP yes && [ -z "$(swapon --noheadings 2>/dev/null)" ] && [ ! -e /swapfile ]; then
        log "1 GB swap file"
        run fallocate -l 1G /swapfile
        run chmod 0600 /swapfile
        run mkswap /swapfile
        run swapon /swapfile
        grep -q '^/swapfile ' /etc/fstab || run sh -c 'echo "/swapfile none swap sw 0 0" >> /etc/fstab'
    fi
}

# SSH: keys only. Guards against locking the owner out:
#  - nothing changes unless root or a sudo user has an authorized key;
#  - PermitRootLogin no only with another sudo user holding a key;
#  - the drop-in is checked with sshd -t and removed if it fails;
#  - sshd is reloaded, not restarted: open sessions stay.
harden_ssh() {
    is_yes HARDEN_SSH yes || { log "ssh: off (HARDEN_SSH)"; return 0; }
    command -v sshd >/dev/null || { log "ssh: no sshd"; return 0; }
    local keyed root_login=prohibit-password
    keyed=$(authorized_key_users | tr '\n' ' ')
    if [ -z "$keyed" ]; then
        warn "ssh: no authorized key for root or a sudo user: password login left on. Add a key and run install.sh again."
        return 0
    fi
    if is_yes DISABLE_ROOT_LOGIN no; then
        if tr ' ' '\n' <<<"$keyed" | grep -vx -e root -e '' >/dev/null; then
            root_login=no
        else
            warn "ssh: DISABLE_ROOT_LOGIN=yes but no sudo user other than root has a key: root login kept (keys only)."
        fi
    fi
    grep -qiE '^\s*Include\s+/etc/ssh/sshd_config.d/\*\.conf' /etc/ssh/sshd_config ||
        { warn "ssh: sshd_config does not include sshd_config.d: not changed"; return 0; }
    if [ "$ASSUME_YES" = 0 ] && [ "$DRY_RUN" = 0 ] && [ -t 0 ]; then
        echo "SSH will accept keys only (users with a key: $keyed; PermitRootLogin $root_login)."
        printf 'Keep this session open and test a new login afterwards. Continue? [y/N] '
        local answer
        read -r answer
        case "$answer" in y | Y | yes) ;; *) log "ssh: skipped"; return 0 ;; esac
    fi
    log "ssh: keys only (keyed users: $keyed)"
    local dropin=/etc/ssh/sshd_config.d/05-scalemail.conf prev=""
    if [ -f "$dropin" ] && [ "$DRY_RUN" = 0 ]; then
        prev=$(mktemp)
        cp -p "$dropin" "$prev"
    fi
    sed "s#@PERMIT_ROOT_LOGIN@#$root_login#g" "$SRC_DIR/templates/ssh/05-scalemail.conf" | put_unit "$dropin"
    [ "$DRY_RUN" = 1 ] && return 0
    if ! sshd -t; then
        if [ -n "$prev" ]; then
            warn "ssh: sshd -t failed with the new drop-in: previous one restored, sshd unchanged"
            mv "$prev" "$dropin"
        else
            warn "ssh: sshd -t failed with the new drop-in: removed it, sshd unchanged"
            rm -f "$dropin"
        fi
        return 0
    fi
    [ -z "$prev" ] || rm -f "$prev"
    systemctl reload ssh.service 2>/dev/null || systemctl reload sshd.service 2>/dev/null || true
}

# --- model tunnel (optional) ---------------------------------------------------------
step_tunnel() {
    [ -n "$ROOT" ] && return 0
    local key
    key=$(cfg TUNNEL_PUBKEY)
    [ -n "$key" ] || return 0
    [[ "$key" =~ ^(ssh-ed25519|ecdsa-sha2-nistp256|ssh-rsa)\ [A-Za-z0-9+/=]+ ]] || die "TUNNEL_PUBKEY is not one OpenSSH public key"
    log "model tunnel user scalemail-tunnel (listen $SUBNET_PREFIX.1:$LLM_TUNNEL_PORT)"
    getent passwd scalemail-tunnel >/dev/null ||
        run useradd --system --create-home --home-dir /var/lib/scalemail-tunnel --shell /usr/sbin/nologin scalemail-tunnel
    run install -d -m 0700 -o scalemail-tunnel -g scalemail-tunnel /var/lib/scalemail-tunnel/.ssh
    printf 'restrict,port-forwarding,permitlisten="%s.1:%s",command="/usr/sbin/nologin" %s\n' \
        "$SUBNET_PREFIX" "$LLM_TUNNEL_PORT" "$key" | put_unit /var/lib/scalemail-tunnel/.ssh/authorized_keys
    run chown scalemail-tunnel:scalemail-tunnel /var/lib/scalemail-tunnel/.ssh/authorized_keys
    run chmod 0600 /var/lib/scalemail-tunnel/.ssh/authorized_keys
    sed "s#@LISTEN@#$SUBNET_PREFIX.1:$LLM_TUNNEL_PORT#g" "$SRC_DIR/templates/ssh/99-scalemail-tunnel.conf" |
        put_unit /etc/ssh/sshd_config.d/99-scalemail-tunnel.conf
    [ "$DRY_RUN" = 1 ] && return 0
    if ! sshd -t; then
        warn "ssh: tunnel drop-in rejected by sshd -t: removed"
        rm -f /etc/ssh/sshd_config.d/99-scalemail-tunnel.conf
        return 0
    fi
    systemctl reload ssh.service 2>/dev/null || systemctl reload sshd.service 2>/dev/null || true
}

# --- main ---------------------------------------------------------------------------
main() {
    check_os
    want users && step_users
    setup_env
    [ -n "$ROOT" ] || { [ -n "$SCALEMAIL_GID" ] && [ -n "$SSL_GID" ]; } || [ "$DRY_RUN" = 1 ] ||
        { want users || die "groups scalemail and ssl-cert missing: run without --only first"; }
    SCALEMAIL_GID=${SCALEMAIL_GID:-scalemail}
    SSL_GID=${SSL_GID:-ssl-cert}
    [ "$DRY_RUN" = 1 ] && log "dry run: nothing is changed"

    want packages && [ -z "$ROOT" ] && step_packages
    want dirs && { step_dirs; step_copy_kit; }
    want images && step_images
    want dkim && step_dkim
    want tls && step_tls
    want config && step_config
    want mailboxes && step_mailboxes
    want systemd && step_systemd
    want firewall && step_firewall
    want start && step_start
    want certs && step_certs
    want admin && step_admin
    want harden && step_harden
    want tunnel && step_tunnel
    case ",$ONLY," in *",reload,"*) step_reload ;; esac

    if [ -n "$PRINT_ONCE" ]; then
        printf '\nNew credentials (shown once, not stored anywhere in clear text):\n%s\n' "$PRINT_ONCE"
    fi
    if [ -z "$ONLY" ] && [ -z "$ROOT" ]; then
        printf 'Next: publish the DNS records:  %s/dns-records.sh\n' "$OPT_DIR"
    fi
}

# Sourced (tests call single steps): define everything, run nothing.
if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    main
fi
