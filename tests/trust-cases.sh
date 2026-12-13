#!/bin/sh
# platform: host-agnostic
# spec: .superpowers/specs/2026-12-13-trust-cases-design.md -- the shared trust case tables hold together: their certificates are what certs/SUMS says
set -eu
R="$(cd "$(dirname "$0")/.." && pwd)"
. "$R/tests/lib/assert.sh"
TC="$R/tests/trust-cases"
[ -f "$TC/lib.sh" ] || fail "no $TC/lib.sh"
. "$TC/lib.sh"
OPENSSL="$(tc_openssl)" || fail "no OpenSSL 3 to check the tables with"
T="$(mktemp -d "${TMPDIR:-/tmp}/trust-cases.XXXXXX")"; trap 'chmod -R u+rwx "$T" 2>/dev/null; rm -rf "$T"' EXIT

scenario "certs/SUMS names each certificate, its digests and its issuer"
C="$TC/certs"
[ -f "$C/SUMS" ] || fail "no certs/SUMS"
n=0
while read -r name k1 sha256 k2 sha1 iss; do
  [ "$k1" = sha256 ] && [ "$k2" = sha1 ] || fail "certs/SUMS: malformed line for $name"
  [ -f "$C/$name.der" ] && [ -f "$C/$name.pem" ] || fail "certs/SUMS names $name, but $name.der or $name.pem is missing"
  "$OPENSSL" x509 -inform DER -in "$C/$name.der" -outform PEM -out "$T/a.pem" 2> /dev/null || fail "$name.der does not parse"
  "$OPENSSL" x509 -in "$C/$name.pem" -outform PEM -out "$T/b.pem" 2> /dev/null || fail "$name.pem does not parse"
  cmp -s "$T/a.pem" "$T/b.pem" || fail "$name.der and $name.pem are different certificates"
  got="$("$OPENSSL" dgst -sha256 -r "$C/$name.der" | cut -d' ' -f1)"
  [ "$got" = "$sha256" ] || fail "$name: SUMS says sha256 $sha256, the file is $got"
  got="$("$OPENSSL" dgst -sha1 -r "$C/$name.der" | cut -d' ' -f1)"
  [ "$got" = "$sha1" ] || fail "$name: SUMS says sha1 $sha1, the file is $got"
  subj="$("$OPENSSL" x509 -in "$C/$name.pem" -noout -subject -nameopt RFC2253 | sed 's/^subject=//')"
  issr="$("$OPENSSL" x509 -in "$C/$name.pem" -noout -issuer -nameopt RFC2253 | sed 's/^issuer=//')"
  case "$iss" in
    self-signed)
      [ "$subj" = "$issr" ] || fail "$name: SUMS says self-signed, but its issuer is $issr"
      "$OPENSSL" verify -CAfile "$C/$name.pem" "$C/$name.pem" > /dev/null 2>&1 || fail "$name does not verify as its own root" ;;
    issued-by:*)
      by="${iss#issued-by:}"
      [ "$subj" != "$issr" ] || fail "$name: SUMS says issued by $by, but it is self-issued"
      "$OPENSSL" verify -partial_chain -CAfile "$C/$by.pem" "$C/$name.pem" > /dev/null 2>&1 || fail "$name does not verify under $by" ;;
    *) fail "certs/SUMS: $name has no self-signed or issued-by:" ;;
  esac
  n=$((n + 1))
done < "$C/SUMS"
[ "$n" -ge 6 ] || fail "certs/SUMS lists $n certificates, fewer than the six the tables use"
[ "$(cat "$C/junk.der")" = "not a certificate" ] || fail "certs/junk.der is not the agreed unparseable blob"
if "$OPENSSL" x509 -inform DER -in "$C/junk.der" -noout 2> /dev/null; then fail "certs/junk.der parses"; fi

scenario "the user trust-settings plists parse and are keyed by uppercase SHA-1"
found=0
for x in "$C"/user-*.xml; do
  [ -f "$x" ] || continue
  found=$((found + 1))
  python3 -I -c 'import plistlib,sys; plistlib.load(open(sys.argv[1],"rb"))' "$x" || fail "$x does not parse as a plist"
  keys="$(python3 -I -c 'import plistlib,sys; print("\n".join(plistlib.load(open(sys.argv[1],"rb"))["trustList"]))' "$x")"
  echo "$keys" | grep -qvE '^[0-9A-F]{40}$' && fail "$x has a trustList key that is not 40 uppercase hex"
  [ -n "$keys" ] || fail "$x has an empty trustList"
done
[ "$found" -eq 5 ] || fail "expected 5 user-*.xml plists, found $found"

echo "trust-cases: ok"
