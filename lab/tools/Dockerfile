# Lab helper image: generates the lab secrets (init.sh) and plays the remote
# mail senders (swaks).
FROM debian:13-slim
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      openssl swaks libnet-ssleay-perl libio-socket-ssl-perl libnet-dns-perl curl dnsutils ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY init.sh /usr/local/bin/lab-init
CMD ["sleep", "infinity"]
