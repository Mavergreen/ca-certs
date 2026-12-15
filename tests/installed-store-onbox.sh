#!/bin/sh
# platform: macOS-only -- installs the pkg with installer(8) and uninstalls it again; for the 10.9 guest
# spec: build/compare-store.sh -- the store the pkg's postinstall compiles on a real Mac is the archive's, as sets of lines
#   usage: CA_CERTS_ONBOX=1 installed-store-onbox.sh PKG ARCHIVE
#          Installs PKG over a system without it, then compares the installed system/current's
#          keychain-anchors.pem, bundle-anchors.pem and deny with ARCHIVE's (the store compiled at build time
#          from the Mavericks fixture) as sorted sets of lines, and uninstalls whatever the result. The
#          fixture is the guest's own system, so a difference means the archive does not stand in for it.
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
    sudo /usr/local/bin/mavergreen uninstall ca-certs > /dev/null || echo "FAIL: uninstall failed" >&2
  fi
}
trap cleanup EXIT
scenario "the installed system/current holds the archive's anchors, bundle and deny, as sets of lines"
installed=1
sudo installer -pkg "$PKG" -target / > /dev/null || fail "installer could not install $PKG"
sh "$R/build/compare-store.sh" --sets "$ARCHIVE" /usr/local/mavergreen/ca-certs/var/trust/system/current \
  || fail "the installed store differs from the archive's"
echo "ok installed_store_matches_archive"
