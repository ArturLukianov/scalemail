#!/bin/sh
# Downloads the public corpora for the measurements into eval/corpora/
# (git-ignored) and checks them against eval/corpora.sha256.
#
#   eval/fetch.sh            SpamAssassin public corpus and Nazario phishing
#   eval/fetch.sh --enron    also the CMU Enron archive (423 MB, optional ham)
#
# Sources, dates and licences: eval/SOURCES. The files are real spam and
# phishing: treat them as hostile data. Nothing here opens them beyond
# unpacking the archives; never open attachments or follow links in them.
set -eu
cd "$(dirname "$0")"

UA='Mozilla/5.0 (X11; Linux x86_64)' # generic; no contact details sent
DEST=corpora
SUMS=corpora.sha256
SA=https://spamassassin.apache.org/old/publiccorpus
NAZ=https://monkey.org/~jose/phishing
ENRON=https://www.cs.cmu.edu/~enron/enron_mail_20150507.tar.gz

with_enron=0
for a in "$@"; do
    case $a in
    --enron) with_enron=1 ;;
    *) echo "usage: eval/fetch.sh [--enron]" >&2; exit 2 ;;
    esac
done

mkdir -p "$DEST/download"

# fetch URL FILE: download once, then check the pinned checksum. A file with
# no pinned checksum is reported with its sum so it can be pinned.
fetch() {
    out="$DEST/download/$2"
    if [ ! -s "$out" ]; then
        echo "fetch: $1"
        curl -fsSL --retry 2 -A "$UA" -o "$out.part" "$1"
        mv "$out.part" "$out"
    fi
    want=$(awk -v f="$2" '$2 == f {print $1}' "$SUMS")
    got=$(sha256sum "$out" | cut -d' ' -f1)
    if [ -z "$want" ]; then
        echo "fetch: WARNING $2 has no pinned checksum; sha256 $got"
    elif [ "$want" != "$got" ]; then
        echo "fetch: checksum mismatch for $2 (want $want, got $got); delete it and retry" >&2
        exit 1
    else
        echo "fetch: ok $2"
    fi
}

# unpack ARCHIVE DIR: into its own directory, without owners or modes from
# the archive.
unpack() {
    [ -d "$2" ] && return 0
    mkdir -p "$2.tmp"
    tar -xf "$DEST/download/$1" -C "$2.tmp" --no-same-owner --no-same-permissions
    mv "$2.tmp" "$2"
}

for f in 20030228_easy_ham.tar.bz2 20030228_easy_ham_2.tar.bz2 20030228_hard_ham.tar.bz2 \
         20030228_spam.tar.bz2 20050311_spam_2.tar.bz2; do
    fetch "$SA/$f" "$f"
    unpack "$f" "$DEST/spamassassin/${f%.tar.bz2}"
done

# Nazario: one mbox per year; the most recent years are the closest to
# today's phishing.
mkdir -p "$DEST/nazario"
for y in 2023 2024 2025; do
    fetch "$NAZ/phishing-$y" "phishing-$y.mbox"
    cp -n "$DEST/download/phishing-$y.mbox" "$DEST/nazario/" 2>/dev/null || true
done

if [ $with_enron = 1 ]; then
    fetch "$ENRON" enron_mail_20150507.tar.gz
    unpack enron_mail_20150507.tar.gz "$DEST/enron"
fi

date -u +%Y-%m-%dT%H:%M:%SZ > "$DEST/FETCHED"
echo "fetch: corpora in eval/$DEST (fetched $(cat "$DEST/FETCHED"))"
