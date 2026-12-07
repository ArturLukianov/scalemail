You are working on Scalemail, a mail filtering gateway written in Go for a
university course project. Read `docs/architecture.md` first: it is the
contract, and the paths marked frozen there must not be changed. If the
contract blocks you, stop and report what is missing instead of changing it.
Work only in the paths this task names. Finish with `make test` passing and a
short report: what you built, what you decided, what is left open.

# Task 3: SPF, DKIM, DMARC verification and DKIM signing

## Goal
Reject spoofed mail on the sender domain's own policy, and sign what our
users send.

## Build
- `internal/plugins/auth`, built-in `auth`, phase `network`, inbound only.
  Use libraries for the protocols (github.com/emersion/go-msgauth for DKIM,
  DMARC and Authentication-Results; blitiri.com.ar/go/spf or equivalent for
  SPF; golang.org/x/net/publicsuffix for the organisational domain). Check
  each is maintained before adopting it. Do not implement the cryptography or
  record parsing by hand.
  - SPF on the envelope sender (HELO name for bounces).
  - DKIM: verify every signature, bounded in number.
  - DMARC: alignment of SPF and DKIM with the From domain, relaxed and strict,
    policy and subdomain policy, `pct` ignored.
  - Findings (propose scores, these are a starting point):
    `AUTH-DMARC-REJECT` critical with `Action` reject when DMARC fails and the
    policy is reject; `AUTH-DMARC-QUARANTINE` critical with `Action`
    quarantine; `AUTH-DMARC-FAIL-NONE` warning for `p=none`;
    `AUTH-SPF-FAIL`, `AUTH-SPF-SOFTFAIL`, `AUTH-DKIM-INVALID`,
    `AUTH-NO-AUTH` notice when the domain publishes nothing;
    `AUTH-FROM-MALFORMED` critical for several From addresses or none;
    `AUTH-TEMPERROR` info. A DNS temporary error returns an error from
    `Process`, so `on_error: tempfail` defers the mail.
  - Annotations `auth.spf`, `auth.dkim`, `auth.dmarc`, `auth.from_domain`,
    and `header:Authentication-Results` with our host name as authserv-id.
  - The DNS resolver comes from the system configuration and is injectable
    for tests.
- `internal/plugins/dkimsign`, built-in `dkim-sign`, phase `expensive` so it
  runs last, outbound only: signs with the key, domain and selector from its
  settings and returns `header:DKIM-Signature`. Refuses to start if the key
  file is missing or readable by others.
- Lab: enable both in `lab/gateway.yaml` (key at
  `/etc/scalemail/dkim/corp.test.lab.key`, selector `lab`). Add a small tool
  `cmd/labsend` (or a script around swaks) that sends a DKIM-signed message as
  `partner.test` using `/dkim/partner.test.lab.key`, and extend
  `lab/smoke.sh`: signed mail from partner passes all three checks; attacker
  sending as `ceo@corp.test` and as `carol@partner.test` is rejected by DMARC;
  attacker sending from `evil.test` passes SPF and is delivered; mail
  submitted by alice leaves with a signature that verifies against the lab
  DNS.

## Acceptance
- Unit tests with a fake resolver for every finding above, including
  alignment edge cases (subdomain, relaxed against strict).
- The smoke checks above pass.

## Out of scope
ARC, BIMI, DMARC aggregate reports, MTA-STS (deployment task).
