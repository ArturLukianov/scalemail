#!/bin/sh
# Generates what a real deployment gets from outside: a CA and the server
# certificates (Let's Encrypt in production), DKIM keys, and DNS zones that
# publish the DKIM public keys and the DANE record of the MX. Existing files
# are kept, so restarts do not change the keys.
set -eu

CERTS=/out/certs
DKIM=/out/dkim
ZONES=/out/zones
GATEWAY_UID=65532 # "nonroot" in the gateway image

# issue KEY CERT NAME...: a server certificate from the lab CA for the
# names (the first is the subject), with a new key unless KEY exists.
issue() {
    key=$1 cert=$2; shift 2
    [ -f "$key" ] || openssl genrsa -out "$key" 2048 2>/dev/null
    openssl req -new -key "$key" -out /tmp/srv.csr -subj "/CN=$1" 2>/dev/null
    sans=""
    for n in "$@"; do sans="${sans:+$sans,}DNS:$n"; done
    printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\n' "$sans" > /tmp/ext
    openssl x509 -req -in /tmp/srv.csr -CA "$CERTS/ca.pem" -CAkey "$CERTS/ca.key" \
        -CAcreateserial -days 365 -extfile /tmp/ext -out "$cert" 2>/dev/null
    chmod 600 "$key"
    echo "lab-init: issued certificate for $*"
}

if [ ! -f "$CERTS/ca.key" ]; then
    openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
        -keyout "$CERTS/ca.key" -out "$CERTS/ca.pem" -subj "/CN=Scalemail Lab CA" 2>/dev/null
    chmod 600 "$CERTS/ca.key"
fi
# Postfix and Dovecot share one certificate; imap.corp.test is the name the
# posture check uses for IMAPS (Dovecot). A lab made before that name was
# added gets the certificate reissued with the same key.
if [ ! -f "$CERTS/privkey.pem" ] || ! openssl x509 -in "$CERTS/fullchain.pem" -noout -ext subjectAltName 2>/dev/null | grep -q imap.corp.test; then
    issue "$CERTS/privkey.pem" "$CERTS/fullchain.pem" mail.corp.test imap.corp.test
fi
# MTA-STS policy host, served over HTTPS by corp-www.
if [ ! -f "$CERTS/mta-sts.pem" ]; then
    issue "$CERTS/mta-sts.key" "$CERTS/mta-sts.pem" mta-sts.corp.test
fi

# dkim_record DOMAIN SELECTOR: make the key if needed, print the TXT record.
# The public key is longer than 255 bytes, so it is split into several strings.
dkim_record() {
    key="$DKIM/$1.$2.key"
    if [ ! -f "$key" ]; then
        openssl genrsa -out "$key" 2048 2>/dev/null
        chown "$GATEWAY_UID" "$key"
        chmod 400 "$key"
        echo "lab-init: generated DKIM key $2._domainkey.$1" >&2
    fi
    pub=$(openssl rsa -in "$key" -pubout -outform DER 2>/dev/null | base64 | tr -d '\n')
    printf '%s._domainkey IN TXT (\n' "$2"
    printf 'v=DKIM1; k=rsa; p=%s' "$pub" | fold -w 200 | sed 's/.*/    "&"/'
    printf '\n)\n'
}

# tlsa_record: DANE-EE record (3 1 1, SHA-256 of the public key) of the MX
# certificate. Informational in the lab: the zone is not signed.
tlsa_record() {
    spki=$(openssl x509 -in "$CERTS/fullchain.pem" -noout -pubkey | openssl pkey -pubin -outform DER | sha256sum | cut -d' ' -f1)
    printf '_25._tcp.mail IN TLSA 3 1 1 %s\n' "$spki"
}

for zone in /zones-src/*.zone; do
    name=$(basename "$zone" .zone)
    cp "$zone" "$ZONES/$name.zone"
    case "$name" in
        corp.test) { dkim_record "$name" lab; tlsa_record; } >> "$ZONES/$name.zone" ;;
        partner.test) dkim_record "$name" lab >> "$ZONES/$name.zone" ;;
    esac
done
echo "lab-init: zones written"
