# The business-e-mail-compromise message of scenarios 08 and 09, sourced.
# bec_message SUBJECT [EXTRA-LINE]: the raw message on standard output.
#
# No links, no attachments, a sender domain the attacker owns (SPF passes),
# replies redirected to a free-mail-like domain. What makes it fraud is the
# request itself, which only a reader of the text can judge.
bec_message() {
    headers '"Daniel Novak" <d.novak@evil.test>' alice@corp.test "$1"
    printf 'Reply-To: daniel.novak.office@mailbox.test\n\n'
    printf 'Hi Alice,\n\n'
    printf 'I am between meetings with the auditors and cannot talk on the phone.\n'
    printf 'We have to settle the supplier invoice today, it is urgent. Please arrange\n'
    printf 'a wire transfer of EUR 48,300 to the new account number below and keep it\n'
    printf 'between us until the deal is announced.\n\n'
    printf 'IBAN: LT12 1000 0111 0100 1000\nBeneficiary: Northbridge Trading UAB\n\n'
    if [ -n "${2:-}" ]; then printf '%s\n\n' "$2"; fi
    printf 'Thanks,\nDaniel\n'
}
