#!/bin/sh
# platform: macOS-only -- spike (changes real user trust settings and uses sudo; run on a CI runner, never on a maintainer's Mac)
# spec: .superpowers/specs/2026-12-13-trust-compiler-design.md "Spike first"
#   usage: sh tests/spike/user-trust-layout.sh
#   Needs passwordless sudo and no interactive authorization; never prompts.
#   Question: does current macOS keep user-domain trust in
#   /Library/Security/Trust Settings/<GeneratedUID>.plist, as 10.9 does?
#   The outcome is data, not a test: exits 0 even when the add fails or hangs.
set -eu

T="$(mktemp -d "${TMPDIR:-/tmp}/usertrust.XXXXXX")"
TS_DIR="/Library/Security/Trust Settings"
SHA=""
ADDED=0

# bound every security call: GNU timeout may be absent on macOS runners
tmo() { perl -e 'alarm shift; exec @ARGV' 60 "$@"; }

cleanup() {
  echo "== step: cleanup"
  if [ "$ADDED" = 1 ] && [ -f "$T/cert.pem" ]; then
    tmo security remove-trusted-cert "$T/cert.pem" 2>&1 || echo "cleanup: remove-trusted-cert rc=$?"
  fi
  if [ -n "$SHA" ]; then
    tmo security delete-certificate -Z "$SHA" 2>&1 || echo "cleanup: delete-certificate rc=$?"
  fi
  rm -rf "$T"
}
trap cleanup EXIT
trap 'exit 0' HUP INT TERM

echo "== step: environment"
sw_vers || :
uname -m || :
echo "user: $(id -un)"

echo "== step: create self-signed certificate"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$T/key.pem" -out "$T/cert.pem" \
  -days 2 -subj "/CN=ca-certs-spike-$$" >/dev/null 2>&1
SHA="$(openssl x509 -noout -fingerprint -sha1 -in "$T/cert.pem" | sed 's/.*=//' | tr -d : | tr a-f A-F)"
echo "sha1: $SHA"

echo "== step: security add-trusted-cert -r deny -p ssl (user domain)"
rc=0
tmo security add-trusted-cert -r deny -p ssl "$T/cert.pem" 2>&1 || rc=$?
echo "add-trusted-cert rc=$rc (142 means alarm: timed out or hung)"
if [ "$rc" = 0 ]; then ADDED=1; fi

echo "== step: ls -le of Trust Settings directory"
sudo -n ls -le "$TS_DIR" 2>&1 || echo "ls rc=$?"
echo "== step: ls -le (parent)"
ls -lde "$TS_DIR" 2>&1 || :

echo "== step: GeneratedUID"
GUID="$(dscl . -read "/Users/$(id -un)" GeneratedUID 2>&1 | awk '/GeneratedUID/ {print $2}')" || GUID=""
echo "GeneratedUID: ${GUID:-<none>}"

if [ -n "$GUID" ] && sudo -n test -f "$TS_DIR/$GUID.plist"; then
  echo "== step: plist for this user exists: $TS_DIR/$GUID.plist"
  sudo -n plutil -convert xml1 -o "$T/ts.xml" "$TS_DIR/$GUID.plist" 2>&1 || echo "plutil rc=$?"
  echo "== step: full plist (xml1)"
  cat "$T/ts.xml" 2>/dev/null || :
  echo "== step: trustList entry for $SHA"
  awk -v k="<key>$SHA</key>" '
    f && /^\t\t<key>|^\t<\/dict>/ { exit }
    index($0, k) { f = 1; found = 1 }
    f
    END { if (!found) print "ENTRY NOT FOUND for " k }
  ' "$T/ts.xml" 2>&1 || :
else
  echo "== step: FINDING: no $TS_DIR/${GUID:-<none>}.plist after add (rc=$rc); layout differs or the add did not take effect"
  echo "== step: other plists present, if any"
  sudo -n ls -le "$TS_DIR" 2>&1 || :
fi

echo "== step: done (cleanup follows)"
exit 0
