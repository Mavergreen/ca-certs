#!/bin/sh
# platform: macOS-only -- reads this Mac's trust settings; run as root on the 10.9 VM and the booked macOS runners
# spec: .superpowers/specs/2026-12-13-trust-compiler-design.md "Inputs", "Resolution", "Outputs", "Tests" (on-box)
#   usage: CA_CERTS_ONBOX=1 compile-onbox.sh
#          Builds ca-certs-compile with the host cc (or uses $CA_CERTS_COMPILE) and runs its production
#          mode against this Mac's trust settings, with a temporary tree standing in for the installed
#          one (CA_CERTS_TREE). On 10.9 it adds, then removes, an admin Deny of a throwaway root.
set -eu
[ "${CA_CERTS_ONBOX:-}" = 1 ] || { echo "SKIP compile-onbox: set CA_CERTS_ONBOX=1 on a Mac whose trust settings it may change"; exit 77; }
R="$(cd "$(dirname "$0")/.." && pwd)"
. "$R/tests/lib/assert.sh"
CA_ROOT="" . "$R/payload/libexec/ca-certs-lib.sh"
T="$(mktemp -d "${TMPDIR:-/tmp}/caonbox-compile.XXXXXX")"
added=no
cleanup() {
  if [ "$added" = yes ]; then
    security remove-trusted-cert -d "$T/test.pem" || echo "compile-onbox: could not remove the test root's admin deny" >&2
    security delete-certificate -Z "$TESTSHA1" /Library/Keychains/System.keychain >/dev/null 2>&1 || :
  fi
  rm -rf "$T"
}
trap cleanup EXIT

B="${CA_CERTS_COMPILE:-}"
if [ -z "$B" ]; then
  B="$T/ca-certs-compile"
  ${CC:-cc} -std=c99 -Wall -Werror -o "$B" "$R"/src/compile/*.c -framework Security -framework CoreFoundation \
    || fail "ca-certs-compile did not build"
fi

# A stand-in installed tree: a bundle of one fixture root, one fixture withdrawn, nothing blocked.
FX="$R/tests/fixtures/compile"
TREE="$T/tree"
mkdir -p "$TREE/share/ca-certs/distrust" "$TREE/share/ca-certs/blocked"
openssl x509 -inform DER -in "$FX/root2.der" > "$TREE/share/ca-certs/ca-certificates.crt"
openssl x509 -inform DER -in "$FX/inter.der" > "$TREE/share/ca-certs/distrust/inter.pem"
OUT="$T/out"

compile() {
  CA_CERTS_TREE="$TREE" CA_CERTS_COMPILE_DEBUG=1 "$B" --out "$OUT" 2> "$T/err" || { cat "$T/err" >&2; fail "production mode failed"; }
  # grep: 0 found unexpected lines, 1 found none, anything else is grep's own failure
  rc=0; grep -v '^admin \|^ca-certs-compile: debug: ' "$T/err" >&2 || rc=$?
  case "$rc" in
    0) fail "production mode wrote unexpected stderr (above)" ;;
    1) ;;
    *) fail "could not check production mode's stderr (grep exit $rc)" ;;
  esac
}
admin_xml() {
  rm -f "$T/admin.plist"
  if security trust-settings-export -d "$T/admin.plist" >/dev/null 2>&1; then
    plutil -convert xml1 -o - "$T/admin.plist"
  fi
}

# Since the admin domain is read through its external representation ("Amendment (2026-12-13)"),
# the debug lines cover every one of the export's entries, whether or not its certificate is in a
# keychain: every SHA-1, and whether it is TLS-denied by ca_ssl_denied_in_xml's rules.
scenario "admin_matches_security: the reader's admin results agree with all of trust-settings-export and today's shell rules"
compile
admin_xml > "$T/admin.xml"
grep -o '<key>[0-9A-F]\{40\}</key>' "$T/admin.xml" | sed 's/<key>//; s/<\/key>//' | tr 'A-F' 'a-f' | LC_ALL=C sort > "$T/want-certs"
ca_ssl_denied_in_xml < "$T/admin.xml" | tr 'A-F' 'a-f' | LC_ALL=C sort > "$T/want-denied"
sed -n 's/^admin \([0-9a-f]\{40\}\) [0-9]*$/\1/p' "$T/err" | LC_ALL=C sort > "$T/got-certs"
sed -n 's/^admin \([0-9a-f]\{40\}\) 3$/\1/p' "$T/err" | LC_ALL=C sort > "$T/got-denied"
diff "$T/want-certs" "$T/got-certs" >&2 || fail "the reader's admin certificates are not trust-settings-export's (diff above)"
diff "$T/want-denied" "$T/got-denied" >&2 || fail "the reader's admin TLS denies are not ca_ssl_denied_in_xml's (diff above)"
[ "$(wc -l < "$T/got-certs")" = "$(wc -l < "$T/want-certs")" ] || fail "the reader's admin entry count is not the export's"
echo "    $(wc -l < "$T/got-certs" | tr -d ' ') admin certificates, $(wc -l < "$T/got-denied" | tr -d ' ') denied for TLS"

scenario "system_output_has_apple_roots: keychain-anchors.pem holds the system roots"
n="$(grep -c 'BEGIN CERTIFICATE' "$OUT/system/current/keychain-anchors.pem" || :)"
[ "${n:-0}" -ge 100 ] || fail "keychain-anchors.pem holds ${n:-0} certificates, expected at least 100"
grep -qx 'mavergreen-trust 1' "$OUT/system/current/format" || fail "format is not mavergreen-trust 1"
grep -q '^/Library/Keychains/System.keychain ' "$OUT/system/current/inputs" || fail "inputs lacks the System keychain"
grep -q '^/System/Library/Keychains/' "$OUT/system/current/inputs" || fail "inputs lacks /System/Library/Keychains"
grep -q "^$TREE/share/ca-certs/ca-certificates.crt " "$OUT/system/current/inputs" || fail "inputs lacks the bundle"

case "$(sw_vers -productVersion)" in
10.9|10.9.*)
  scenario "never_trust_reaches_deny: an admin Deny for SSL of a test root lands in deny"
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "$T/key.pem" -out "$T/test.pem" -days 2 \
    -subj "/CN=ca-certs-compile onbox test $$" >/dev/null 2>&1 || fail "could not make a test root"
  TESTSHA1="$(openssl x509 -in "$T/test.pem" -noout -fingerprint -sha1 | sed 's/.*=//' | tr -d :)"
  sha256="$(openssl x509 -in "$T/test.pem" -outform DER | openssl dgst -sha256 | sed 's/.*= *//; s/.* //' | tr 'A-F' 'a-f')"
  added=yes
  security add-trusted-cert -d -r deny -p ssl -k /Library/Keychains/System.keychain "$T/test.pem" \
    || fail "could not add the test root's admin deny"
  compile
  grep -qx "sha256 $sha256" "$OUT/system/current/deny" || fail "deny lacks the test root's sha256 $sha256"
  grep -qx "admin $(echo "$TESTSHA1" | tr 'A-F' 'a-f') 3" "$T/err" || fail "the reader did not see the test root's Deny"
  security remove-trusted-cert -d "$T/test.pem" || fail "could not remove the test root's admin deny"
  security delete-certificate -Z "$TESTSHA1" /Library/Keychains/System.keychain >/dev/null 2>&1 || :
  added=no
  compile
  if grep -qx "sha256 $sha256" "$OUT/system/current/deny"; then fail "deny keeps the test root after its setting was removed"; fi
  ;;
*) echo "    never_trust_reaches_deny: 10.9 only -- skipped on $(sw_vers -productVersion)" ;;
esac
echo "compile-onbox: ok"
