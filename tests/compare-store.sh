#!/bin/sh
# platform: host-agnostic
# spec: build/compare-store.sh
set -eu
R="$(cd "$(dirname "$0")/.." && pwd)"
. "$R/tests/lib/assert.sh"
C="$R/build/compare-store.sh"
T="$(mktemp -d "${TMPDIR:-/tmp}/cacmp.XXXXXX")"
trap 'rm -rf "$T"' EXIT
mkstore() {  # $1=dir
  mkdir -p "$1"
  echo "mavergreen-trust 2" > "$1/format"
  printf 'sha1 bb\nsha1 aa\n' > "$1/deny"
  printf 'cert-two\ncert-one\n' > "$1/keychain-anchors.pem"
  printf 'cert-three\n' > "$1/bundle-anchors.pem"
  printf 'share/x 1\n' > "$1/inputs"
}
mkarchive() {  # $1=store dir to copy as build-0, $2=archive
  rm -rf "$T/pk"; mkdir -p "$T/pk/ca-certs-1.0/var/trust/system"
  cp -R "$1" "$T/pk/ca-certs-1.0/var/trust/system/build-0"
  ln -s build-0 "$T/pk/ca-certs-1.0/var/trust/system/current"
  tar -czf "$2" -C "$T/pk" ca-certs-1.0
}
mkstore "$T/s1"; mkstore "$T/s2"
mkarchive "$T/s1" "$T/a1.tar.gz"; mkarchive "$T/s2" "$T/a2.tar.gz"

scenario "identical archives and an archive against a directory match, exactly and as sets"
sh "$C" --exact "$T/a1.tar.gz" "$T/a2.tar.gz" || fail "identical archives differ"
sh "$C" --exact "$T/a1.tar.gz" "$T/s2" || fail "an archive and its store directory differ"
sh "$C" --sets "$T/a1.tar.gz" "$T/s2" || fail "an archive and its store directory differ as sets"

scenario "reordered lines match as sets and differ exactly"
printf 'cert-one\ncert-two\n' > "$T/s2/keychain-anchors.pem"; printf 'sha1 aa\nsha1 bb\n' > "$T/s2/deny"
sh "$C" --sets "$T/a1.tar.gz" "$T/s2" || fail "reordered lines must match as sets"
rc=0; sh "$C" --exact "$T/a1.tar.gz" "$T/s2" > "$T/out" || rc=$?
[ "$rc" -eq 1 ] || fail "reordered lines must differ exactly, exit $rc"

scenario "a different line fails with the difference shown"
printf 'cert-one\ncert-FOUR\n' > "$T/s2/keychain-anchors.pem"
rc=0; sh "$C" --sets "$T/a1.tar.gz" "$T/s2" > "$T/out" || rc=$?
[ "$rc" -eq 1 ] || fail "a different line must fail, exit $rc"
grep -q 'keychain-anchors.pem differs' "$T/out" && grep -q 'cert-FOUR' "$T/out" && grep -q 'cert-two' "$T/out" \
  || fail "the difference must be shown: $(cat "$T/out")"

scenario "a missing file, a missing archive and a bad mode fail"
rm "$T/s2/inputs"
rc=0; sh "$C" --exact "$T/a1.tar.gz" "$T/s2" > "$T/out" || rc=$?
[ "$rc" -eq 1 ] || fail "a missing inputs must fail, exit $rc"
rc=0; sh "$C" --sets "$T/none.tar.gz" "$T/s2" > /dev/null 2>&1 || rc=$?
[ "$rc" -eq 2 ] || fail "a missing archive must exit 2, got $rc"
rc=0; sh "$C" --bogus "$T/a1.tar.gz" "$T/s2" > /dev/null 2>&1 || rc=$?
[ "$rc" -eq 2 ] || fail "a bad mode must exit 2, got $rc"
echo "ok compare_store"
