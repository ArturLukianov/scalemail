# Scalemail on a VPS

This kit runs Scalemail as the real mail server of one domain on one small
VPS (2 vCPU, 2 GB RAM): Postfix receives and sends mail, the gateway judges
every message, Dovecot keeps the mailboxes, and the console is served over
HTTPS. In the default honeypot mode every address of the domain that is not
a real mailbox lands in a trap mailbox, every verdict is recorded without
being carried out, and the raw messages are archived for building a corpus.

The short version, once the DNS names point at the VPS:

```sh
make vps-bundle                                   # on the workstation
scp dist/scalemail-vps-*.tar.gz root@VPS:
ssh root@VPS
tar xzf scalemail-vps-*.tar.gz && cd scalemail-vps-*/
./install.sh                     # first run writes /etc/scalemail/scalemail.env and stops
nano /etc/scalemail/scalemail.env
./install.sh                     # installs, starts, prints the passwords once
/opt/scalemail/dns-records.sh    # the records to publish
```

The target system is Ubuntu 26.04 LTS. Ubuntu 24.04 and Debian 12 and 13
are accepted; a newer Ubuntu is not refused, and the installer checks the
tools it needs (Docker with the compose plugin 2.20 or newer, nftables,
certbot, systemd 252 or newer) instead of the version number.

## Before installing

1. **Port 25.** Many providers block outgoing and sometimes incoming
   port 25 on new servers. Ask the provider to open it; without it the
   server can neither receive nor send mail.
2. **Reverse DNS.** Ask the provider to set the PTR record of the public
   IPv4 address to the mail host name (`mail.scalemail.tech`). Receivers
   compare it with the name Postfix introduces itself with.
3. **DNS names.** Create the A records for the mail, console and
   `mta-sts` names before the first run, so that Let's Encrypt can reach
   them (`dns-records.sh` prints the full set; the A records are enough to
   start).
4. **An SSH key.** Log in with a key, not a password, before running the
   installer. The SSH hardening only switches passwords off when root or a
   sudo user already has a key (see "SSH and lock-out").

## What the installer does

`install.sh` is idempotent: running it again applies changes to
`scalemail.env` and leaves everything else as it is. It never overwrites
keys, databases or mail, and it keeps configuration files that were edited
by hand (it prints a warning; `--force` replaces them after making a dated
copy). `--dry-run` prints every action without changing anything.

In order, it:

1. installs the packages (`docker.io`, `docker-compose-v2`, `nftables`,
   `certbot`, `sqlite3`, `unattended-upgrades`, `bind9-dnsutils` for `dns-records.sh --check`; Debian 12 takes Docker from
   download.docker.com because its compose is too old);
2. creates the groups `scalemail` and `ssl-cert` and the directories
   `/etc/scalemail` (0750 root:scalemail), `/var/lib/scalemail` and
   `/var/backups/scalemail` (0700 root);
3. copies the kit to `/opt/scalemail` and loads the images from the bundle;
4. makes the DKIM key (RSA 2048, selector `sYYYYMM`) once;
5. puts a self-signed certificate in place so the stack can start;
6. renders the configuration from the templates and `scalemail.env`;
7. creates the mailboxes `postmaster`, `dmarc`, `tlsrpt` and, in honeypot
   mode, `trap`;
8. installs the systemd units and the firewall;
9. starts the stack, asks Let's Encrypt for the certificate, and creates
   the first console administrator;
10. hardens the host (SSH, automatic security updates, sysctl, journald
    size, time sync, 1 GB swap file).

Generated passwords (console administrator, mailboxes) are printed once at
the end and stored only as hashes.

The steps can be run on their own: `--only config,start`, `--skip harden`,
and `--configure` (render the configuration and reload the running stack,
which is what to run after editing `scalemail.env`).

## Files on the server

| Path | Contents |
|---|---|
| `/etc/scalemail/scalemail.env` | settings, including the DeepSeek key (0640 root:scalemail) |
| `/etc/scalemail/gateway.yaml`, `postfix/`, `dovecot/`, `proxy/`, `plugin-*.yaml` | rendered configuration |
| `/etc/scalemail/mail/users` | mailboxes and their ARGON2ID hashes |
| `/etc/scalemail/dkim/` | DKIM key (0400, owned by the container user 65532), selector, public record |
| `/etc/scalemail/secrets/deepseek_api_key` | the API key as a Docker secret (0400) |
| `/etc/scalemail/tls/` | the certificate copy the containers read (0640 root:ssl-cert) |
| `/var/lib/scalemail/gateway/` | database, held mail, raw archive, caches |
| `/var/lib/scalemail/vmail/` | mailboxes |
| `/var/backups/scalemail/` | nightly backups |
| `/opt/scalemail/` | this kit: compose file, scripts, templates |

## The stack

| Container | Role | Published |
|---|---|---|
| postfix | SMTP in and out | 25, 465, 587 |
| dovecot | mailboxes, IMAP, logins, quota | 993 |
| gateway | milter, console API, archive | nothing |
| plugin-llm | LLM analyzer (DeepSeek or Ollama) | nothing |
| plugin-pagecheck | fetches linked pages | nothing |
| proxy | nginx: console and MTA-STS over HTTPS, ACME challenge | 80, 443 |

All containers drop every Linux capability and add back only what they
need, run with `no-new-privileges`, have memory limits that add up to about
1.2 GB, log to journald with the tag `scalemail-<name>`, and are restarted
by Docker when they stop. The gateway, the plugins and nginx run as
non-root users on a read-only root file system. Postfix and Dovecot are not
read-only and start as root inside their containers: their master processes
change user per service, write to `/etc/postfix`, `/var/lib/postfix` and
their spools, and chroot the login processes.

`scalemail.service` runs `docker compose up --wait` at boot after Docker
and the network, and `systemctl stop scalemail` stops the stack.

## DNS

`/opt/scalemail/dns-records.sh` prints every record as a table and as zone
file lines: A records for the three names, MX, SPF (`ip4:` of the VPS and
`mx`, `-all`), the DKIM key split into 255-byte strings, DMARC with
`p=quarantine` and reports to `dmarc@`, the MTA-STS id, TLS reports to
`tlsrpt@`, and CAA for Let's Encrypt. `dns-records.sh --check` compares
them with what the resolver answers.

## Certificates

One Let's Encrypt certificate covers the mail, console and `mta-sts`
names. certbot answers the HTTP-01 challenge through the running proxy
(`--webroot`, files in `/var/lib/scalemail/acme`), so renewals need no
downtime. The certbot package's own `certbot.timer` renews it; the deploy
hook (`certbot-deploy.sh`) copies it to `/etc/scalemail/tls` and reloads
Postfix, Dovecot and nginx. `ACME_STAGING=1` uses the staging CA for a
trial run; afterwards set it to 0 and run `install.sh --force-certs`. The
ACME account address comes only from `ACME_EMAIL`; while it is empty the
stack runs on the self-signed certificate.

## Mailboxes and console users

```sh
sudo /opt/scalemail/mailuser.sh add alice@scalemail.tech          # asks for the password
sudo /opt/scalemail/mailuser.sh passwd alice@scalemail.tech
sudo /opt/scalemail/mailuser.sh quota alice@scalemail.tech 2G
sudo /opt/scalemail/mailuser.sh del alice@scalemail.tech           # mail stays on disk
sudo /opt/scalemail/mailuser.sh list
```

Adding or removing a mailbox also updates the Postfix maps and the trap
list and reloads the stack. Mail clients use IMAP on 993 (TLS) and SMTP on
465 (TLS) or 587 (STARTTLS) with the full address as the user name; a user
may send only from their own address.

Console users:

```sh
cd /opt/scalemail
sudo docker compose -p scalemail --env-file /etc/scalemail/compose.env exec gateway \
    /usr/local/bin/gateway -config /etc/scalemail/config.yaml user add bob --role operator
```

## Honeypot mode and normal mode

`HONEYPOT=yes` (the default):

- unknown addresses of the domain are accepted and delivered to the trap
  mailbox (catch-all), and their mail is marked `trap` in the console;
- the gateway runs in `policy.mode: monitor`: each verdict is recorded and
  shown, the mail is delivered with `X-Scalemail-Mode: monitor`, and nothing
  is rejected or held;
- every message is archived raw with a JSON sidecar
  (`/var/lib/scalemail/gateway/archive`, bounded by `ARCHIVE_MAX_BYTES`
  and `ARCHIVE_MAX_AGE`), for `eval/collect` and `eval/replay`.

`HONEYPOT=no`: unknown recipients are refused during the SMTP session,
verdicts are enforced (tag, quarantine, reject), and there is no archive.

**Milter default action.** `MILTER_DEFAULT_ACTION` decides what Postfix
does with mail while the gateway is down. In honeypot mode the default is
`accept`: the mail is kept in the mailbox and can be replayed through the
gateway later, while a deferral would lose spam that is never retried. In
normal mode the default is `tempfail`: senders retry for days, and nothing
unfiltered reaches a user.

## The LLM

The default backend is the DeepSeek API. **DeepSeek is an external
service:** for every message that reaches the LLM gate (the static checks
found something, or the mail is about an account or a payment), the
subject, the sender, a cut of the body text, link and attachment names and
the findings so far are sent to `api.deepseek.com`. Do not use it for mail
that must not leave your own systems; choose `LLM_BACKEND=ollama` or
`none` instead.

- The key goes into `DEEPSEEK_API_KEY` in `/etc/scalemail/scalemail.env`
  only. The installer copies it to a Docker secret file; it never appears
  on a command line, in a container's environment or in a log.
- With an empty key the installation still succeeds: the plugin is not
  started and mail is judged without it.
- `LLM_DAILY_USD` caps the spend per UTC day. Once reached, the model is
  not asked until midnight and mail goes on without it. The prices in
  `templates/plugin-llm.deepseek.yaml` must be checked against DeepSeek's
  price list.
- The plugin fails open: a slow, failing or unreachable model never holds
  mail.

`LLM_BACKEND=ollama` uses a model on your own workstation through an SSH
reverse tunnel (`tunnel/README.md`).

## Backups

`scalemail-backup.timer` runs `backup.sh` every night at 03:30: a
consistent copy of the database (`sqlite3 .backup`), held mail, all of
`/etc/scalemail` (settings, DKIM key, API key, certificate copy) and the
domain-age cache go into one tarball in `/var/backups/scalemail` (0600
root), and the newest `BACKUP_KEEP` are kept. `BACKUP_ARCHIVE=yes` adds the
raw archive. Mailboxes are not included; back up `/var/lib/scalemail/vmail`
separately if mail is kept there. The tarballs contain secrets: copy them
off the server only to a place that is as private as the server.

```sh
sudo /opt/scalemail/backup.sh                                   # now
sudo /opt/scalemail/restore.sh /var/backups/scalemail/X.tar.gz --to /tmp/check   # inspect
sudo /opt/scalemail/restore.sh /var/backups/scalemail/X.tar.gz  # restore (keeps a copy of the current files)
```

## Firewall

The installer loads its own nftables table `inet scalemail` through
`scalemail-firewall.service` and touches no other table. Inbound traffic
to the host is dropped except established connections, essential ICMP,
SSH (new connections limited to 10 a minute per address) and the mail and
web ports. The same rules apply to IPv6.

Docker publishes container ports with DNAT, so that traffic passes the
forward path, not the host's input chain. The table therefore also has a
forward chain that drops new connections from outside to any container
port other than the published ones, so a port published by mistake stays
closed. The stock `nftables.service` is not used: its configuration
usually starts with `flush ruleset`, which would remove Docker's rules.

Check after installing:

```sh
sudo nft list table inet scalemail
sudo ss -ltnp                       # what listens on the host
```

and, from another machine, that only 22, 25, 80, 443, 465, 587 and 993
answer (`nmap -Pn -p- mail.scalemail.tech`).

## SSH and lock-out

The SSH hardening writes `/etc/ssh/sshd_config.d/05-scalemail.conf`: keys
only, no keyboard-interactive login, root by key only, fewer attempts, no
X11 or agent forwarding. The file sorts before `50-cloud-init.conf`, so
it wins over a cloud image's `PasswordAuthentication yes`.

Guards against locking yourself out:

- nothing changes unless root or a member of `sudo` has a key in
  `authorized_keys`;
- `PermitRootLogin no` is set only with `DISABLE_ROOT_LOGIN=yes` and only
  when another sudo user has a key;
- the installer asks before changing SSH when run from a terminal
  (`--yes` skips the question);
- the new file is checked with `sshd -t`; if sshd rejects it, the previous
  file is put back;
- sshd is reloaded, not restarted, so open sessions stay.

Keep the session open and try a new login from a second terminal before
closing it. To undo: delete the file and `systemctl reload ssh`. The SSH
port itself is not changed; `SSH_PORT` only tells the firewall which port
sshd listens on.

## Postfix

- **No open relay.** Only the container's own loopback is in `mynetworks`;
  relaying needs a login. Mail to other domains from an unauthenticated
  client is refused.
- **Submission** on 465 (implicit TLS) and 587 (STARTTLS required), login
  through Dovecot, sender must match the login.
- **Inbound TLS** is offered on 25 (TLS 1.2 or newer) but not required,
  since some legitimate servers still send without it.
- **Outbound TLS** is opportunistic. DANE needs a DNSSEC-validating
  resolver on the host and Postfix has no built-in MTA-STS client; neither
  is set up.
- **Recipients** are checked during the session: unknown addresses and
  full mailboxes are refused there, so the server never accepts mail it
  would bounce later. In honeypot mode the catch-all makes every address
  of the domain known.
- **Limits:** message size `MESSAGE_SIZE_LIMIT` (25 MB), per-client
  connection, message, recipient and login rates (anvil).
- **postscreen is off** on purpose: the honeypot wants the spam that
  postscreen would turn away before the gateway sees it.
- `VRFY` is disabled, the banner carries no version, and the HELO name is
  the mail host name.

## IPv6

The VPS has no IPv6 today, so the kit is IPv4 only: no AAAA records,
`inet_protocols = ipv4` in Postfix, no IPv6 on the Docker network, and no
`ip6:` in SPF. Publishing an AAAA record without a working IPv6 path and a
matching PTR would make receivers that prefer IPv6 fail or distrust the
mail. To enable it later: get the address and its PTR from the provider,
add the AAAA records, add `ip6:` to SPF, set `inet_protocols = all` in
`templates/postfix/main.cf`, add the address to the gateway's
`posture.outbound_ips`, and enable IPv6 on the Docker network in
`compose.yaml`. The firewall already covers IPv6.

## Logs and checks

```sh
systemctl status scalemail
journalctl -t scalemail-postfix -f       # also scalemail-gateway, scalemail-dovecot, ...
cd /opt/scalemail && sudo docker compose -p scalemail --env-file /etc/scalemail/compose.env ps
```

## Updating

Build a new bundle, copy it over, unpack it, and run its `install.sh`. The
images are loaded, the configuration is rendered again (hand-edited files
are kept) and the stack is restarted.

## Testing the kit locally

`test/run.sh up DIR` renders the configuration with `install.sh --root DIR`
(a prefix for every path, nothing touches the host) and starts the stack as
project `scalemail-vpstest` on `127.0.0.1` ports 25025, 25465, 25587, 25993,
25080 and 25443, with the domain `vps.test`, a throwaway CA in place of
Let's Encrypt (`--test-ca`), a stand-in for the DeepSeek API
(`test/fake-llm.py`) and a DNS server that answers nothing outside the
stack. `test/run.sh down DIR` removes it. `test/ssh-guards.sh` exercises
the SSH guards in a throwaway Ubuntu container. The testing switches
(`BIND_ADDR`, `PORT_*`, `TEST_*`, `DEEPSEEK_BASE_URL`) are never needed on
the VPS.

## Not tried on a real host

The kit was run locally as described above. These parts depend on the real
server and were not exercised: certificate issuance by Let's Encrypt, the
nftables table next to Docker's rules on a real kernel, SSH changes with
systemd's socket-activated sshd on Ubuntu 26.04, the package names and
versions on 26.04, and the provider's handling of port 25 and PTR.

## Uninstalling

```sh
sudo systemctl disable --now scalemail scalemail-backup.timer scalemail-firewall
sudo rm /etc/systemd/system/scalemail*.service /etc/systemd/system/scalemail-backup.timer
sudo rm /etc/ssh/sshd_config.d/05-scalemail.conf /etc/ssh/sshd_config.d/99-scalemail-tunnel.conf
sudo systemctl daemon-reload && sudo systemctl reload ssh
# data, keys and backups stay until you delete them:
#   /etc/scalemail /var/lib/scalemail /var/backups/scalemail /opt/scalemail
```
