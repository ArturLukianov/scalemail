# Baseline for the measurements: SpamAssassin with the stock rules of the
# Debian package, run offline over the sample (eval/run.sh). Not part of
# the mail path. No sa-update: the container runs with --network none.
FROM debian:13-slim
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends spamassassin spamd spamc \
 && rm -rf /var/lib/apt/lists/*
# Network tests (DNSBLs, Razor, Pyzor, DCC, SPF/DKIM lookups) and learning
# are off: the result depends only on the stock rules and the message.
RUN printf '%s\n' 'use_bayes 0' 'bayes_auto_learn 0' 'skip_rbl_checks 1' 'use_razor2 0' \
        'use_pyzor 0' 'use_dcc 0' 'dns_available no' 'required_score 5.0' \
        > /etc/spamassassin/local.cf
COPY score.sh /usr/local/bin/sa-score
USER nobody
ENTRYPOINT ["/usr/local/bin/sa-score"]
