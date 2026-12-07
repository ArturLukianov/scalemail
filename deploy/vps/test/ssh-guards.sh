#!/usr/bin/env bash
# shellcheck disable=SC2016 # check() evaluates its second argument later, on purpose
# Exercises install.sh's SSH hardening and its lock-out guards inside a
# throwaway Ubuntu container (no systemd, no real logins: sshd -t and
# sshd -T show what sshd would do). Run from the host:
#
#   docker run --rm -v "$PWD/deploy/vps:/kit:ro" ubuntu:26.04 bash /kit/test/ssh-guards.sh
set -euo pipefail

apt-get update -qq >/dev/null
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssh-server sudo >/dev/null
mkdir -p /run/sshd
# What cloud images often ship: a drop-in that turns passwords on.
printf 'PasswordAuthentication yes\n' >/etc/ssh/sshd_config.d/50-cloud-init.conf

KEY="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGtestkeytestkeytestkeytestkeytestkeytest test"
pass=0 fail=0
check() { if eval "$2"; then echo "ok    $1"; pass=$((pass + 1)); else echo "FAIL  $1"; fail=$((fail + 1)); fi; }
eff() { sshd -T -C user=root,host=x,addr=192.0.2.1 2>/dev/null | awk -v k="$1" '$1==k {print $2}'; }

env_file=$(mktemp)
setenv() { sed "s/^$1=.*/$1=$2/" -i "$env_file"; }
cp /kit/scalemail.env.example "$env_file"

# shellcheck disable=SC1091
source /kit/install.sh --env "$env_file" --yes
setup_env

echo "== 1. no authorized key anywhere: nothing changes"
harden_ssh 2>&1 | sed 's/^/   /'
check "no drop-in written" '[ ! -f /etc/ssh/sshd_config.d/05-scalemail.conf ]'
check "passwords still on" '[ "$(eff passwordauthentication)" = yes ]'

echo "== 2. root has a key: keys only, root by key"
mkdir -p /root/.ssh && echo "$KEY" >/root/.ssh/authorized_keys
harden_ssh 2>&1 | sed 's/^/   /'
check "drop-in written" '[ -f /etc/ssh/sshd_config.d/05-scalemail.conf ]'
check "sshd -t passes" 'sshd -t'
check "passwords off despite 50-cloud-init" '[ "$(eff passwordauthentication)" = no ]'
check "root login by key only" '[ "$(eff permitrootlogin)" = without-password ] || [ "$(eff permitrootlogin)" = prohibit-password ]'

echo "== 3. DISABLE_ROOT_LOGIN=yes, but no other sudo user has a key"
setenv DISABLE_ROOT_LOGIN yes; load_env "$env_file"
harden_ssh 2>&1 | sed 's/^/   /'
check "root login kept (by key)" '[ "$(eff permitrootlogin)" != no ]'

echo "== 4. a sudo user with a key exists"
useradd -m -s /bin/bash -G sudo owner
mkdir -p /home/owner/.ssh && echo "$KEY" >/home/owner/.ssh/authorized_keys
harden_ssh 2>&1 | sed 's/^/   /'
check "root login off" '[ "$(eff permitrootlogin)" = no ]'

echo "== 5. a drop-in sshd rejects is rolled back"
printf 'PermitRootLogin @PERMIT_ROOT_LOGIN@\nNoSuchOption yes\n' >/tmp/bad.conf
SRC_DIR_SAVED=$SRC_DIR
mkdir -p /tmp/kit/templates/ssh && cp /tmp/bad.conf /tmp/kit/templates/ssh/05-scalemail.conf
SRC_DIR=/tmp/kit
harden_ssh 2>&1 | sed 's/^/   /'
SRC_DIR=$SRC_DIR_SAVED
check "previous drop-in restored" "grep -q \"PermitRootLogin no\" /etc/ssh/sshd_config.d/05-scalemail.conf"
check "sshd config still valid" 'sshd -t'

echo "== 6. tunnel user drop-in"
setenv TUNNEL_PUBKEY "$(printf '%s' "$KEY" | sed 's/[\/&]/\\&/g')"; load_env "$env_file"
setup_env
step_tunnel 2>&1 | sed 's/^/   /'
check "sshd -t passes with the Match block" 'sshd -t'
check "tunnel may listen only on the bridge" 'sshd -T -C user=scalemail-tunnel,host=x,addr=192.0.2.1 | grep -i >/dev/null "^permitlisten 172.30.77.1:11434"'
check "tunnel has no tty" 'sshd -T -C user=scalemail-tunnel,host=x,addr=192.0.2.1 | grep -i >/dev/null "^permittty no"'
check "other users unaffected by Match" 'sshd -T -C user=owner,host=x,addr=192.0.2.1 | grep -i >/dev/null "^permittty yes"'
check "authorized_keys restricted" 'grep -q "^restrict,port-forwarding,permitlisten=\"172.30.77.1:11434\"" /var/lib/scalemail-tunnel/.ssh/authorized_keys'

echo "passed $pass, failed $fail"
[ "$fail" = 0 ]
