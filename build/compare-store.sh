#!/bin/sh
# platform: host-agnostic -- POSIX tar, sort, cmp and diff; runs on the 10.9 guest and on Linux
#   usage: compare-store.sh --sets|--exact A B
#          A and B are each a standalone archive (ca-certs-V-macos-universal.tar.gz) or a directory
#          holding a store's files (an installed var/trust/system/current). An archive is judged by
#          its ca-certs-V/var/trust/system/current. --exact compares all five files (format, deny,
#          keychain-anchors.pem, bundle-anchors.pem, inputs) byte for byte. --sets compares
#          keychain-anchors.pem, bundle-anchors.pem and deny as sorted sets of lines, since an
#          installed store's compile may order them differently. A difference is shown on stdout
#          and exits 1; exit 2 on a usage error or a store that cannot be read.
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
status=0
if [ "$mode" = --exact ]; then files="format deny keychain-anchors.pem bundle-anchors.pem inputs"
else files="keychain-anchors.pem bundle-anchors.pem deny"; fi
for f in $files; do
  [ -f "$SA/$f" ] && [ -f "$SB/$f" ] || { echo "compare-store: $f is missing from $([ -f "$SA/$f" ] && echo "$B" || echo "$A")"; status=1; continue; }
  if [ "$mode" = --exact ]; then
    cmp -s "$SA/$f" "$SB/$f" && continue
    echo "compare-store: $f differs:"
    diff "$SA/$f" "$SB/$f" | head -40 || :
  else
    LC_ALL=C sort -u "$SA/$f" > "$W/sa"; LC_ALL=C sort -u "$SB/$f" > "$W/sb"
    cmp -s "$W/sa" "$W/sb" && continue
    echo "compare-store: $f differs as a set of lines (< $A, > $B):"
    diff "$W/sa" "$W/sb" | head -40 || :
  fi
  status=1
done
exit "$status"
