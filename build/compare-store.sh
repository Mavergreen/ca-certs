#!/bin/sh
# platform: host-agnostic -- POSIX tar, awk, sort, cmp and diff, with base64 --decode and shasum; runs on the 10.9 guest and on Linux
#   usage: compare-store.sh --sets|--exact A B
#          A and B are each a standalone archive (ca-certs-V-macos-universal.tar.gz) or a directory
#          holding a store's files (an installed var/trust/system/current). An archive is judged by
#          its ca-certs-V/var/trust/system/current. --exact compares all five files (format, deny,
#          keychain-anchors.pem, bundle-anchors.pem, inputs) byte for byte. --sets compares what a
#          consumer trusts: format byte for byte, deny as a set of lines, and the anchors as one set
#          of certificates, keychain-anchors.pem and bundle-anchors.pem together, each certificate
#          named by the SHA-256 of its DER. An installed store's compile may order the lines
#          differently, and on 10.9 the apply's admin trustRoot moves bundle roots into the keychain
#          file, so --sets ignores order, duplicates and which of the two files holds a certificate.
#          A difference is shown on stdout and exits 1; exit 2 on a usage error or a store that
#          cannot be read (a certificate that does not decode).
# spec: tests/compare-store.sh
set -eu
usage="usage: compare-store.sh --sets|--exact A B"
[ $# -eq 3 ] || { echo "$usage" >&2; exit 2; }
mode="$1"; A="$2"; B="$3"
case "$mode" in --sets|--exact) ;; *) echo "$usage" >&2; exit 2 ;; esac
W="$(mktemp -d "${TMPDIR:-/tmp}/casetcmp.XXXXXX")"
trap 'rm -rf "$W"' EXIT
resolve() {  # $1=archive or directory, $2=scratch name: print the store directory
  if [ -d "$1" ]; then (cd "$1" && pwd -P) || return 1; return; fi
  [ -f "$1" ] || { echo "compare-store: no $1" >&2; exit 2; }
  mkdir "$W/$2"
  tar -xzf "$1" -C "$W/$2" || { echo "compare-store: could not unpack $1" >&2; exit 2; }
  set -- "$W/$2"/ca-certs-*/var/trust/system/current
  [ -d "$1" ] || { echo "compare-store: the archive has no ca-certs-V/var/trust/system/current" >&2; exit 2; }
  (cd "$1" && pwd -P)
}
SA="$(resolve "$A" a)"; SB="$(resolve "$B" b)"
anchors() {  # $1=store dir, $2=output file: the sorted set of the store's anchors, by DER SHA-256
  rm -rf "$W/split"; mkdir "$W/split"
  cat "$1/keychain-anchors.pem" "$1/bundle-anchors.pem" | awk -v d="$W/split" '
    /-----BEGIN CERTIFICATE-----/ { n++; f = sprintf("%s/%05d.pem", d, n); next }
    /-----END CERTIFICATE-----/ { if (f) close(f); f = ""; next }
    f { print > f }'
  : > "$W/fp"
  for p in "$W"/split/*.pem; do
    [ -f "$p" ] || continue
    base64 --decode < "$p" > "$W/der" 2> /dev/null && [ -s "$W/der" ] \
      || { echo "compare-store: a certificate in $1 does not decode" >&2; exit 2; }
    echo "sha256 $(shasum -a 256 < "$W/der" | cut -d' ' -f1)" >> "$W/fp"
  done
  LC_ALL=C sort -u "$W/fp" > "$2"
}
missing() {  # $1=file: report it if either store lacks it
  [ -f "$SA/$1" ] && [ -f "$SB/$1" ] && return 1
  echo "compare-store: $1 is missing from $([ -f "$SA/$1" ] && echo "$B" || echo "$A")"
}
status=0
if [ "$mode" = --exact ]; then
  files="format deny keychain-anchors.pem bundle-anchors.pem inputs"
  for f in $files; do
    if missing "$f"; then status=1; continue; fi
    cmp -s "$SA/$f" "$SB/$f" && continue
    echo "compare-store: $f differs:"
    diff "$SA/$f" "$SB/$f" | head -40 || :
    status=1
  done
  exit "$status"
fi
if missing format; then status=1
elif ! cmp -s "$SA/format" "$SB/format"; then
  echo "compare-store: format differs (< $A, > $B):"; diff "$SA/format" "$SB/format" | head -5 || :
  status=1
fi
if missing deny; then status=1; else
  LC_ALL=C sort -u "$SA/deny" > "$W/sa"; LC_ALL=C sort -u "$SB/deny" > "$W/sb"
  if ! cmp -s "$W/sa" "$W/sb"; then
    echo "compare-store: deny differs as a set of lines (< $A, > $B):"
    diff "$W/sa" "$W/sb" | head -40 || :
    status=1
  fi
fi
ma=0; missing keychain-anchors.pem && ma=1
missing bundle-anchors.pem && ma=1
if [ "$ma" = 1 ]; then status=1; else
  anchors "$SA" "$W/sa"; anchors "$SB" "$W/sb"
  if ! cmp -s "$W/sa" "$W/sb"; then
    echo "compare-store: the anchors (keychain-anchors.pem and bundle-anchors.pem together) differ as a set of certificates (< $A, > $B):"
    diff "$W/sa" "$W/sb" | head -40 || :
    status=1
  fi
fi
exit "$status"
