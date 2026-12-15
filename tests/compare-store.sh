#!/bin/sh
# platform: host-agnostic
# spec: build/compare-store.sh
set -eu
R="$(cd "$(dirname "$0")/.." && pwd)"
. "$R/tests/lib/assert.sh"
C="$R/build/compare-store.sh"
T="$(mktemp -d "${TMPDIR:-/tmp}/cacmp.XXXXXX")"
trap 'rm -rf "$T"' EXIT
pem() {  # $@=certificate contents: one PEM block each, its body the base64 of the content
  for c in "$@"; do
    printf -- '-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n' "$(printf '%s' "$c" | base64)"
  done
}
fp() { printf '%s' "$1" | shasum -a 256 | cut -d' ' -f1; }
mkstore() {  # $1=dir
  mkdir -p "$1"
  echo "mavergreen-trust 2" > "$1/format"
  printf 'sha1 bb\nsha1 aa\n' > "$1/deny"
  pem cert-two cert-one > "$1/keychain-anchors.pem"
  pem cert-three > "$1/bundle-anchors.pem"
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

scenario "reordered certificates and deny lines match as sets and differ exactly"
pem cert-one cert-two > "$T/s2/keychain-anchors.pem"; printf 'sha1 aa\nsha1 bb\n' > "$T/s2/deny"
sh "$C" --sets "$T/a1.tar.gz" "$T/s2" || fail "reordered certificates must match as sets"
rc=0; sh "$C" --exact "$T/a1.tar.gz" "$T/s2" > "$T/out" || rc=$?
[ "$rc" -eq 1 ] || fail "reordered certificates must differ exactly, exit $rc"

scenario "certificates moved between keychain-anchors.pem and bundle-anchors.pem match as sets"
pem cert-one > "$T/s2/keychain-anchors.pem"; pem cert-three cert-two > "$T/s2/bundle-anchors.pem"
sh "$C" --sets "$T/a1.tar.gz" "$T/s2" || fail "a certificate moved to bundle-anchors.pem must match as a set"
pem cert-one cert-two cert-three > "$T/s2/keychain-anchors.pem"; : > "$T/s2/bundle-anchors.pem"
sh "$C" --sets "$T/a1.tar.gz" "$T/s2" || fail "every certificate in keychain-anchors.pem must match as a set"
rc=0; sh "$C" --exact "$T/a1.tar.gz" "$T/s2" > "$T/out" || rc=$?
[ "$rc" -eq 1 ] || fail "moved certificates must differ exactly, exit $rc"

scenario "certificates are compared whole: a rewrapped body matches, the same lines in other blocks do not"
two() {  # $1 $2 ...=pairs of 3-byte halves: one PEM block per pair, one body line per half
  while [ $# -ge 2 ]; do
    printf -- '-----BEGIN CERTIFICATE-----\n%s\n%s\n-----END CERTIFICATE-----\n' \
      "$(printf '%s' "$1" | base64)" "$(printf '%s' "$2" | base64)"; shift 2
  done
}
two aaa bbb ccc ddd > "$T/s2/keychain-anchors.pem"; : > "$T/s2/bundle-anchors.pem"
mkstore "$T/s3"; two ccc ddd > "$T/s3/keychain-anchors.pem"; pem aaabbb > "$T/s3/bundle-anchors.pem"
sh "$C" --sets "$T/s2" "$T/s3" || fail "the same certificate wrapped differently must match"
two aaa ddd ccc bbb > "$T/s3/keychain-anchors.pem"; : > "$T/s3/bundle-anchors.pem"
rc=0; sh "$C" --sets "$T/s2" "$T/s3" > "$T/out" || rc=$?
[ "$rc" -eq 1 ] || fail "the same body lines regrouped into other certificates must differ, exit $rc"

scenario "a different certificate fails with its fingerprint shown"
pem cert-one cert-FOUR > "$T/s2/keychain-anchors.pem"; pem cert-three > "$T/s2/bundle-anchors.pem"
rc=0; sh "$C" --sets "$T/a1.tar.gz" "$T/s2" > "$T/out" || rc=$?
[ "$rc" -eq 1 ] || fail "a different certificate must fail, exit $rc"
grep -q 'anchors .* differ as a set of certificates' "$T/out" && grep -q "> sha256 $(fp cert-FOUR)" "$T/out" \
  && grep -q "< sha256 $(fp cert-two)" "$T/out" || fail "the difference must be shown: $(cat "$T/out")"

scenario "a different deny line or format fails under --sets"
pem cert-two cert-one > "$T/s2/keychain-anchors.pem"
sh "$C" --sets "$T/a1.tar.gz" "$T/s2" || fail "the restored store must match"
printf 'sha1 aa\nsha1 cc\n' > "$T/s2/deny"
rc=0; sh "$C" --sets "$T/a1.tar.gz" "$T/s2" > "$T/out" || rc=$?
[ "$rc" -eq 1 ] && grep -q 'deny differs' "$T/out" && grep -q '> sha1 cc' "$T/out" \
  || fail "a different deny line must fail and be shown, exit $rc: $(cat "$T/out")"
printf 'sha1 bb\nsha1 aa\n' > "$T/s2/deny"; echo "mavergreen-trust 3" > "$T/s2/format"
rc=0; sh "$C" --sets "$T/a1.tar.gz" "$T/s2" > "$T/out" || rc=$?
[ "$rc" -eq 1 ] && grep -q 'format differs' "$T/out" || fail "a different format must fail under --sets, exit $rc: $(cat "$T/out")"
echo "mavergreen-trust 2" > "$T/s2/format"

scenario "a certificate that does not decode cannot be read"
printf -- '-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n' > "$T/s2/bundle-anchors.pem"
rc=0; sh "$C" --sets "$T/a1.tar.gz" "$T/s2" > /dev/null 2>&1 || rc=$?
[ "$rc" -eq 2 ] || fail "an undecodable certificate must exit 2, got $rc"
pem cert-three > "$T/s2/bundle-anchors.pem"

scenario "a missing file, a missing archive and a bad mode fail"
rm "$T/s2/inputs"
rc=0; sh "$C" --exact "$T/a1.tar.gz" "$T/s2" > "$T/out" || rc=$?
[ "$rc" -eq 1 ] || fail "a missing inputs must fail, exit $rc"
rc=0; sh "$C" --sets "$T/none.tar.gz" "$T/s2" > /dev/null 2>&1 || rc=$?
[ "$rc" -eq 2 ] || fail "a missing archive must exit 2, got $rc"
rc=0; sh "$C" --bogus "$T/a1.tar.gz" "$T/s2" > /dev/null 2>&1 || rc=$?
[ "$rc" -eq 2 ] || fail "a bad mode must exit 2, got $rc"
echo "ok compare_store"
