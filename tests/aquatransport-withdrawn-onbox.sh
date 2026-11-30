#!/bin/sh
# platform: macOS-only -- installs packages and reads the admin trust domain on a real 10.9
#   usage: CA_CERTS_ONBOX=1 aquatransport-withdrawn-onbox.sh OLD_DMG NEW_DMG PKG
#          Reproduces the AquaTransport deny that broke push notifications, then checks ca-certs
#          removes it: OLD_DMG's root component (2026.10.21, which denied AAA Certificate Services),
#          then NEW_DMG's (which no longer does, but leaves the deny), then PKG; the deny is gone
#          after install and stays gone after uninstall.
# spec: docs/TRUST-POLICY.md #12 -- run once on mavericks-vm (ca-certs run 46507981001); kept to rerun by hand
set -eu
[ "${CA_CERTS_ONBOX:-}" = 1 ] || { echo "aquatransport-withdrawn-onbox: set CA_CERTS_ONBOX=1 on a Mac whose trust settings it may change -- skipping"; exit 77; }
R="$(cd "$(dirname "$0")/.." && pwd)"
. "$R/tests/lib/assert.sh"
OLD="${1:?usage}"; NEW="${2:?usage}"; PKG="${3:?usage}"
AAA=D1EB23A46D17D68FD92564C2F1F1601764D8E349
T="$(mktemp -d "${TMPDIR:-/tmp}/at-withdrawn.XXXXXX")"
trap 'hdiutil detach "$T/mnt" >/dev/null 2>&1 || :; rm -rf "$T"' EXIT
# platform: only the root component goes in, as a user who unchecked the rest would install it
install_roots() {
  mkdir -p "$T/mnt"; rm -rf "$T/x" "$T/roots.pkg"
  hdiutil attach -nobrowse -readonly -mountpoint "$T/mnt" "$1" >/dev/null
  pkgutil --expand "$T/mnt/AquaTransport.pkg" "$T/x"
  hdiutil detach "$T/mnt" >/dev/null
  pkgutil --flatten "$T/x/Modern_Root_Certificates.pkg" "$T/roots.pkg"
  sudo installer -pkg "$T/roots.pkg" -target /
}
aaa_setting() {
  security trust-settings-export -d "$T/admin.plist" >/dev/null 2>&1 || { : > "$T/admin.xml"; return 0; }
  plutil -convert xml1 -o "$T/admin.xml" "$T/admin.plist"
  grep -A20 "<key>$AAA</key>" "$T/admin.xml" | sed -n '1,/^\t\t<\/dict>/p'
}

scenario "AquaTransport's 2026.10.21 root component denies AAA Certificate Services for every use"
install_roots "$OLD"
aaa_setting > "$T/old"
grep -q "<integer>3</integer>" "$T/old" || fail "the old root component must deny AAA: $(cat "$T/old")"
if grep -q kSecTrustSettingsPolicy "$T/old"; then fail "the old deny must be for every use: $(cat "$T/old")"; fi

scenario "its newer root component leaves that deny in place"
install_roots "$NEW"
aaa_setting > "$T/new"
grep -q "<integer>3</integer>" "$T/new" || fail "the reproduction needs the deny to survive the newer component: $(cat "$T/new")"

scenario "installing ca-certs removes it, records it, and restarts apsd"
pid_before="$(pgrep -x apsd || :)"
sudo installer -pkg "$PKG" -target /
aaa_setting > "$T/after"
[ ! -s "$T/after" ] || fail "AAA must have no admin setting after install: $(cat "$T/after")"
grep -qx "aquatransport-withdrawn $AAA" /usr/local/mavergreen/var/ca-certs/receipt || fail "the receipt must record the removal"
# platform: launchd starts apsd again when a client asks for it or its KeepAlive path holds, which a
#           headless guest may not do at once; what ca-certs owes is the stop, with the job still loaded
pid_after="$(pgrep -x apsd || :)"
[ -n "$pid_before" ] || fail "the guest must have apsd running before install, or the restart proves nothing"
[ "$pid_after" != "$pid_before" ] || fail "apsd must have been stopped (still pid $pid_before)"
sudo launchctl list com.apple.apsd >/dev/null || fail "apsd must still be loaded so launchd starts it again"
security verify-cert -c "$(security find-certificate -c 'AAA Certificate Services' -p /System/Library/Keychains/SystemRootCertificates.keychain > "$T/aaa.pem"; echo "$T/aaa.pem")" -p ssl \
  || fail "AAA Certificate Services must verify again for TLS"

scenario "uninstall leaves it removed"
sudo /usr/local/bin/mavergreen uninstall ca-certs
aaa_setting > "$T/gone"
[ ! -s "$T/gone" ] || fail "uninstall must not put the withdrawn deny back: $(cat "$T/gone")"

echo "aquatransport-withdrawn-onbox: ok"
