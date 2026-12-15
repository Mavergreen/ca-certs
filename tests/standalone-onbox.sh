#!/bin/sh
# platform: macOS-only -- runs the archive's compiler against this Mac's admin and user trust domains; for the 10.9 guest and modern-smoke
# spec: src/compile/main.c standalone -- --standalone held against Security.framework on a real Mac
#   usage: CA_CERTS_ONBOX=1 standalone-onbox.sh ARCHIVE
#          Unpacks ARCHIVE (ca-certs-<VERSION>-macos-universal.tar.gz) under a directory whose name has a
#          space, runs its libexec/ca-certs-compile --standalone as the job's user, and checks
#          var/trust/uid/<uid>/current: complete, its keychain-anchors.pem holding every anchor of
#          system/current's that its deny does not deny, and its deny holding the SHA-1 of every
#          admin-domain Deny for every use on this Mac (the guest's AquaTransport denials). It changes no
#          trust setting, but reads this Mac's, so it runs only where CA_CERTS_ONBOX=1 says so.
set -eu
[ "${CA_CERTS_ONBOX:-}" = 1 ] || { echo "SKIP standalone-onbox: set CA_CERTS_ONBOX=1 on a guest or CI Mac"; exit 77; }
R="$(cd "$(dirname "$0")/.." && pwd)"
. "$R/tests/lib/assert.sh"
A="${1:?usage: standalone-onbox.sh ARCHIVE}"
[ -f "$A" ] || fail "no archive at $A"
[ "$(id -u)" != 0 ] || fail "run as the job's user, not root: --standalone refuses root"
T="$(mktemp -d "${TMPDIR:-/tmp}/castandalone.XXXXXX")"
trap 'rm -rf "$T"' EXIT
D="$T/a b"
mkdir "$D"
( umask 022; tar -xzf "$A" -C "$D" ) || fail "could not unpack $A"
set -- "$D"/ca-certs-*
[ $# -eq 1 ] && [ -d "$1" ] || fail "the archive's top is not one ca-certs-<VERSION>/ directory: $*"
TREE="$1"
me="$(id -u)"
S="$TREE/var/trust/system/current"
U="$TREE/var/trust/uid/$me/current"

scenario "the archive's compiler, run as $(id -un) from $TREE, writes uid/$me/current, and leaves system/current alone"
cp -R "$TREE/var/trust/system" "$T/seed"
rc=0; "$TREE/libexec/ca-certs-compile" --standalone > "$T/out" 2> "$T/err" || rc=$?
[ "$rc" = 0 ] || fail "--standalone exit $rc: $(cat "$T/err")"
[ ! -s "$T/out" ] || fail "--standalone wrote to stdout: $(cat "$T/out")"
for f in format keychain-anchors.pem bundle-anchors.pem deny inputs; do
  [ -f "$U/$f" ] || fail "uid/$me/current lacks $f"
done
diff -r "$T/seed" "$TREE/var/trust/system" > /dev/null || fail "system/ changed"
if grep -q '^/' "$U/inputs"; then fail "inputs name an absolute path: $(grep '^/' "$U/inputs" | head -3)"; fi
echo "ok standalone_onbox_writes_uid"

scenario "uid/$me's keychain anchors are system/current's, less what its deny denies"
blocks() { awk '/-----BEGIN CERTIFICATE-----/ { b = "" } { b = b $0 "\n" } /-----END CERTIFICATE-----/ { f = d "/" ++n ".pem"; printf "%s", b > f; close(f) }' d="$2" "$1"; }
mkdir "$T/sys" "$T/usr"
blocks "$S/keychain-anchors.pem" "$T/sys"
blocks "$U/keychain-anchors.pem" "$T/usr"
cat "$T"/usr/*.pem > "$T/usr-all" 2>/dev/null || : > "$T/usr-all"
missing=0
for c in "$T"/sys/*.pem; do
  [ -f "$c" ] || continue
  if grep -qF "$(sed -n 2p "$c")" "$T/usr-all"; then continue; fi
  h="$(openssl x509 -in "$c" -outform DER | shasum -a 256 | cut -d' ' -f1)"
  grep -qx "sha256 $h" "$U/deny" || fail "a system anchor is neither in uid/$me's anchors nor denied there: sha256 $h"
  missing=$((missing + 1))
done
echo "ok standalone_onbox_superset ($missing system anchors denied for this user)"

scenario "every admin Deny for every use on this Mac is in uid/$me's deny"
if security trust-settings-export -d "$T/admin.plist" > /dev/null 2>&1; then
  plutil -convert xml1 -o "$T/admin.xml" "$T/admin.plist" || fail "plutil could not read the admin export"
  # platform: one record per 40-hex <key> in trustList; a Deny (Result 3) with no kSecTrustSettingsPolicy is for every use
  awk '
    function done() { if (cur != "" && deny && !policy) print tolower(cur) }
    /<key>[0-9A-Fa-f]+<\/key>/ { k = $0; gsub(/.*<key>|<\/key>.*/, "", k)
      if (length(k) == 40) { done(); cur = k; deny = 0; policy = 0; next } }
    /kSecTrustSettingsPolicy</ { policy = 1 }
    /kSecTrustSettingsResult</ { want = 1; next }
    want { if ($0 ~ /<integer>3<\/integer>/) deny = 1; want = 0 }
    END { done() }' "$T/admin.xml" > "$T/admin-denies"
else
  : > "$T/admin-denies"
fi
if [ -s "$T/admin-denies" ]; then
  while IFS= read -r h; do
    grep -qx "sha1 $h" "$U/deny" || fail "the admin domain denies $h for every use, but uid/$me's deny lacks it"
  done < "$T/admin-denies"
  echo "ok standalone_onbox_admin_denies ($(wc -l < "$T/admin-denies" | tr -d ' ') admin Deny records)"
else
  echo "skip: standalone_onbox_admin_denies: this Mac's admin domain holds no Deny for every use"
fi
