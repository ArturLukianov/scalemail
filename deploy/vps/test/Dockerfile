# Runs install.sh --root for test/run.sh: the Dovecot image (doveadm for
# the password hashes) plus openssl and sqlite3.
ARG VERSION=vpstest
FROM scalemail/dovecot:${VERSION}
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends openssl sqlite3 \
 && rm -rf /var/lib/apt/lists/*
ENTRYPOINT []
