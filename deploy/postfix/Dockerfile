FROM debian:13-slim
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends postfix ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY main.cf master.cf /etc/postfix/
COPY entrypoint.sh /entrypoint.sh
EXPOSE 25 587 10025
VOLUME /var/spool/postfix
ENTRYPOINT ["/entrypoint.sh"]
