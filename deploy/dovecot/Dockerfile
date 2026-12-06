FROM debian:13-slim
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends dovecot-core dovecot-imapd dovecot-lmtpd ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd -g 5000 vmail && useradd -u 5000 -g vmail -d /var/vmail -M -s /usr/sbin/nologin vmail \
 && mkdir -p /var/vmail && chown vmail:vmail /var/vmail
COPY dovecot.conf /etc/dovecot/dovecot.conf
EXPOSE 24 993 12345
VOLUME /var/vmail
CMD ["dovecot", "-F"]
