#!/usr/bin/env bash
# Local dry run of the VPS kit on a workstation with Docker. Nothing here
# touches the network beyond pulling images: the domain is vps.test, the
# certificate comes from a throwaway CA, the containers get no upstream
# DNS, and plugin-llm talks to fake-llm.py instead of DeepSeek.
#
#   test/run.sh up WORKDIR     render with install.sh --root, start the stack
#                              as project scalemail-vpstest on 127.0.0.1
#   test/run.sh root WORKDIR ARGS...  install.sh ARGS as root (container)
#   test/run.sh down WORKDIR   stop it, delete its volumes and WORKDIR
#
# Needs: docker, openssl, images scalemail/*:$VERSION (make vps-images
# VPS_VERSION=vpstest). Ports 25025 (SMTP), 25465, 25587, 25993, 25080,
# 25443 on 127.0.0.1; network 10.88.77.0/24.
set -euo pipefail

KIT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cmd=${1:-}
WORK=$(realpath -m "${2:?usage: run.sh up|down WORKDIR}")
ROOT=$WORK/root
PROJECT=scalemail-vpstest
VERSION=${VERSION:-vpstest}

case "$cmd" in
up)
    mkdir -p "$WORK/ca"
    # Throwaway CA and one leaf for the three names (stands in for ACME).
    if [ ! -f "$WORK/ca/fullchain.pem" ]; then
        openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=vpstest CA" \
            -keyout "$WORK/ca/ca.key" -out "$WORK/ca/ca.pem" 2>/dev/null
        openssl req -newkey rsa:2048 -nodes -subj "/CN=mail.vps.test" \
            -keyout "$WORK/ca/privkey.pem" -out "$WORK/ca/leaf.csr" 2>/dev/null
        printf 'subjectAltName=DNS:mail.vps.test,DNS:console.vps.test,DNS:mta-sts.vps.test\n' >"$WORK/ca/ext"
        openssl x509 -req -in "$WORK/ca/leaf.csr" -CA "$WORK/ca/ca.pem" -CAkey "$WORK/ca/ca.key" \
            -CAcreateserial -days 2 -extfile "$WORK/ca/ext" -out "$WORK/ca/leaf.pem" 2>/dev/null
        cat "$WORK/ca/leaf.pem" "$WORK/ca/ca.pem" >"$WORK/ca/fullchain.pem"
        chmod 0644 "$WORK/ca/privkey.pem"
    fi

    # Settings: the example with the test values and the testing switches.
    mkdir -p "$WORK/env"
    sed -e 's/^DOMAIN=.*/DOMAIN=vps.test/' \
        -e 's/^MAIL_HOST=.*/MAIL_HOST=mail.vps.test/' \
        -e 's/^CONSOLE_HOST=.*/CONSOLE_HOST=console.vps.test/' \
        -e 's/^MTA_STS_HOST=.*/MTA_STS_HOST=mta-sts.vps.test/' \
        -e 's/^PUBLIC_IP=.*/PUBLIC_IP=192.0.2.10/' \
        -e 's/^SUBNET_PREFIX=.*/SUBNET_PREFIX=10.88.77/' \
        -e 's/^BRIDGE_NAME=.*/BRIDGE_NAME=br-vpstest/' \
        -e 's/^DEEPSEEK_API_KEY=.*/DEEPSEEK_API_KEY=sk-test-not-a-real-key/' \
        -e "s/^SCALEMAIL_VERSION=.*/SCALEMAIL_VERSION=$VERSION/" \
        -e "s/^HONEYPOT=.*/HONEYPOT=${HONEYPOT:-yes}/" \
        "$KIT/scalemail.env.example" >"$WORK/env/scalemail.env"
    cat >>"$WORK/env/scalemail.env" <<EOF

# --- testing switches (test/run.sh) ---
DEEPSEEK_BASE_URL=http://10.88.77.40:8000
BIND_ADDR=127.0.0.1
PORT_SMTP=25025
PORT_SUBMISSIONS=25465
PORT_SUBMISSION=25587
PORT_IMAPS=25993
PORT_HTTP=25080
PORT_HTTPS=25443
TEST_SCALEMAIL_GID=$(id -g)
TEST_SSL_GID=$(id -g)
TEST_COMPOSE_OVERRIDE=$KIT/test/compose.test.yaml
EOF

    # The steps that need root (ownership) run in a container with the
    # Dovecot image's doveadm; WORK is mounted at the same path so the
    # paths in compose.env are right on the host too.
    docker build -q -t scalemail-vpstest-installer --build-arg "VERSION=$VERSION" "$KIT/test" >/dev/null
    mkdir -p "$ROOT/etc/scalemail"
    docker run --rm -v "$WORK:$WORK" -v "$KIT:/kit:ro" scalemail-vpstest-installer \
        sh -c "install -m 0640 '$WORK/env/scalemail.env' '$ROOT/etc/scalemail/scalemail.env' &&
               /kit/install.sh --root '$ROOT' --project $PROJECT --test-ca '$WORK/ca' --only dirs,dkim,tls,config,mailboxes" |
        tee "$WORK/install-root.log"
    # Docker, as the invoking user: start and create the administrator.
    "$ROOT/opt/scalemail/install.sh" --root "$ROOT" --project "$PROJECT" --only start,admin | tee "$WORK/install-host.log"
    ;;
root)
    # run.sh root WORKDIR INSTALL-ARGS...: install.sh as root in the
    # installer container (as "up" does), e.g. --only dirs,config.
    shift 2
    docker run --rm -v "$WORK:$WORK" -v "$KIT:/kit:ro" scalemail-vpstest-installer \
        /kit/install.sh --root "$ROOT" --project "$PROJECT" --test-ca "$WORK/ca" "$@"
    ;;
down)
    if [ -f "$ROOT/etc/scalemail/compose.env" ]; then
        docker compose -p "$PROJECT" -f "$ROOT/opt/scalemail/compose.yaml" -f "$KIT/test/compose.test.yaml" \
            --env-file "$ROOT/etc/scalemail/compose.env" --profile '*' down -v --remove-orphans
    fi
    # Files owned by root and by container users: removed from a container.
    docker run --rm -v "$WORK:/w" debian:13-slim sh -c 'rm -rf /w/root /w/restore'
    rm -rf "$WORK"
    ;;
*)
    sed -n '2,13s/^# \{0,1\}//p' "$0"
    exit 2
    ;;
esac
