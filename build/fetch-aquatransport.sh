#!/bin/sh
# platform: host-agnostic
#   usage: fetch-aquatransport.sh [PIN]
#          Prints the path of the AquaTransport.dmg PIN (default components/aquatransport/version)
#          names, fetched from Mavergreen/aquatransport-mirror and verified against the pin's SHA-256.
#          fetch-aquatransport.sh --url [PIN]
#          Prints the mirror URL and fetches nothing.
# spec: tests/fetch-aquatransport.sh, docs/TRUST-POLICY.md #12
set -eu
url_only=no
if [ "${1:-}" = --url ]; then url_only=yes; shift; fi
R="$(cd "$(dirname "$0")/.." && pwd)"
pin="${1:-$R/components/aquatransport/version}"
die() { echo "fetch-aquatransport: $*" >&2; exit 1; }
[ -f "$pin" ] || die "no pin at $pin"
ver="$(sed -n 's/^VERSION=//p' "$pin")"
sha="$(sed -n 's/^SHA256=//p' "$pin")"
case "$ver" in [0-9][0-9][0-9][0-9].[0-9][0-9].[0-9][0-9]) ;; *) die "$pin: VERSION='$ver' is not YYYY.MM.DD" ;; esac
case "$sha" in *[!0-9a-f]*|'') die "$pin: SHA256='$sha' is not a SHA-256" ;; esac
[ "${#sha}" -eq 64 ] || die "$pin: SHA256='$sha' is not a SHA-256"
short="$(printf '%s' "$sha" | cut -c1-12)"
url="https://github.com/Mavergreen/aquatransport-mirror/releases/download/$ver-$short/AquaTransport.dmg"
if [ "$url_only" = yes ]; then printf '%s\n' "$url"; exit 0; fi
. "$R/build/lib.sh"
cache="$MAVERICKS_BUILD_ROOT/ca-certs-cache/aquatransport/$ver-$short"
mkdir -p "$cache"
. "$SHIPYARD/mavericks_fetch.sh"
shipyard_fetch_verified "$url" "$sha" "$cache" AquaTransport.dmg >&2 || die "fetching $url failed"
printf '%s\n' "$cache/AquaTransport.dmg"
