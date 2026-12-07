#!/bin/sh
# Generates what a real deployment gets from outside: a CA and the server
# certificate (Let's Encrypt in production), DKIM keys, and DNS zones that
# publish the DKIM public keys. Existing files are kept, so restarts do not
# change the keys.
set -eu

CERTS=/out/certs
DKIM=/out/dkim
ZONES=/out/zones
GATEWAY_UID=65532 # "nonroot" in the gateway image

if [ ! -f "$CERTS/privkey.pem" ]; then
    openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
        -keyout "$CERTS/ca.key" -out "$CERTS/ca.pem" -subj "/CN=Scalemail Lab CA" 2>/dev/null
    openssl req -newkey rsa:2048 -nodes \
        -keyout "$CERTS/privkey.pem" -out /tmp/mail.csr -subj "/CN=mail.corp.test" 2>/dev/null
    printf 'subjectAltName=DNS:mail.corp.test\nextendedKeyUsage=serverAuth\n' > /tmp/ext
    openssl x509 -req -in /tmp/mail.csr -CA "$CERTS/ca.pem" -CAkey "$CERTS/ca.key" \
        -CAcreateserial -days 365 -extfile /tmp/ext -out "$CERTS/fullchain.pem" 2>/dev/null
    chmod 600 "$CERTS/ca.key" "$CERTS/privkey.pem"
    echo "lab-init: issued certificate for mail.corp.test"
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

for zone in /zones-src/*.zone; do
    name=$(basename "$zone" .zone)
    cp "$zone" "$ZONES/$name.zone"
    case "$name" in
        corp.test|partner.test) dkim_record "$name" lab >> "$ZONES/$name.zone" ;;
    esac
done
echo "lab-init: zones written"
