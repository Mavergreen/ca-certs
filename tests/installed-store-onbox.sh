#!/bin/sh
# platform: macOS-only -- installs the pkg with installer(8) and uninstalls it again; for the 10.9 guest
# spec: build/compare-store.sh -- the store the pkg's postinstall compiles on a real Mac trusts what the archive's does
#   usage: CA_CERTS_ONBOX=1 installed-store-onbox.sh PKG ARCHIVE
#          Installs PKG over a system without it, then compares the installed system/current with
#          ARCHIVE's (the store compiled at build time from the Mavericks fixture) by compare-store
#          --sets: format exactly, deny as a set of lines, and keychain-anchors.pem and
#          bundle-anchors.pem together as one set of certificates by SHA-256 (10.9's apply gives the
#          bundle's roots admin trustRoot, which moves them into the installed keychain file). It
#          uninstalls whatever the result, and a failed uninstall fails the run. The fixture is the
#          guest's own system, so a difference means the archive does not stand in for it.
#          Runs sudo; set CA_CERTS_ONBOX=1 only on a guest or CI Mac.
set -eu
[ "${CA_CERTS_ONBOX:-}" = 1 ] || { echo "SKIP installed-store-onbox: set CA_CERTS_ONBOX=1 on a guest or CI Mac"; exit 77; }
R="$(cd "$(dirname "$0")/.." && pwd)"
. "$R/tests/lib/assert.sh"
PKG="${1:?usage: installed-store-onbox.sh PKG ARCHIVE}"
ARCHIVE="${2:?usage: installed-store-onbox.sh PKG ARCHIVE}"
[ -f "$PKG" ] && [ -f "$ARCHIVE" ] || fail "need a pkg and an archive: $PKG $ARCHIVE"
installed=0
cleanup() {
  if [ "$installed" = 1 ]; then
    sudo /usr/local/bin/mavergreen uninstall ca-certs > /dev/null || { echo "FAIL: uninstall failed" >&2; exit 1; }
  fi
}
trap cleanup EXIT
scenario "the installed system/current trusts the archive's anchors and denies its deny, as sets"
installed=1
sudo installer -pkg "$PKG" -target / > /dev/null || fail "installer could not install $PKG"
sh "$R/build/compare-store.sh" --sets "$ARCHIVE" /usr/local/mavergreen/ca-certs/var/trust/system/current \
  || fail "the installed store differs from the archive's"
echo "ok installed_store_matches_archive"
