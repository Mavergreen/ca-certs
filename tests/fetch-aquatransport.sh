#!/bin/sh
# platform: host-agnostic
# spec: docs/TRUST-POLICY.md #12, INGREDIENTS.md -- the AquaTransport download is pinned by version and SHA-256 and fetched from its mirror
set -eu
R="$(cd "$(dirname "$0")/.." && pwd)"
. "$R/tests/lib/assert.sh"
T="$(mktemp -d "${TMPDIR:-/tmp}/cafetchat.XXXXXX")"
trap 'rm -rf "$T"' EXIT
F="$R/build/fetch-aquatransport.sh"
P="$R/components/aquatransport/version"

scenario "the committed pin names a version and the download's SHA-256, nothing else"
[ -f "$P" ] || fail "components/aquatransport/version is missing"
bad="$(awk '!/^VERSION=[0-9][0-9][0-9][0-9]\.[0-9][0-9]\.[0-9][0-9]$/ && !/^SHA256=[0-9a-f]+$/ { print NR ": " $0 }' "$P")"
[ -z "$bad" ] || fail "components/aquatransport/version has lines that are neither VERSION= nor SHA256=:
$bad"
[ "$(grep -c '^VERSION=' "$P")" = 1 ] && [ "$(grep -c '^SHA256=' "$P")" = 1 ] || fail "the pin needs exactly one VERSION= and one SHA256="
sha="$(sed -n 's/^SHA256=//p' "$P")"
[ "${#sha}" -eq 64 ] || fail "SHA256= must be a whole SHA-256, got ${#sha} hex digits"
awk '/^VERSION=/ { v = NR } /^SHA256=/ { s = NR } END { exit !(v < s) }' "$P" || fail "VERSION= must come before SHA256=: Renovate's one match captures them in that order"

scenario "--url names the mirror release for that version and digest"
printf 'VERSION=2026.11.21\nSHA256=9e6624a30d3913f5427df302317f49a1f52a7a675b1a3a0d417e319299b709a7\n' > "$T/pin"
url="$(sh "$F" --url "$T/pin")" || fail "--url failed on a well-formed pin"
want=https://github.com/Mavergreen/aquatransport-mirror/releases/download/2026.11.21-9e6624a30d39/AquaTransport.dmg
[ "$url" = "$want" ] || fail "--url: want $want, got $url"

scenario "a malformed pin is refused before anything is fetched"
for bad in 'VERSION=2026.11.21' 'SHA256=9e6624a30d3913f5427df302317f49a1f52a7a675b1a3a0d417e319299b709a7' \
           'VERSION=2026.11.21
SHA256=9e6624a3' 'VERSION=latest
SHA256=9e6624a30d3913f5427df302317f49a1f52a7a675b1a3a0d417e319299b709a7'; do
  printf '%s\n' "$bad" > "$T/pin"
  rc=0; sh "$F" --url "$T/pin" > "$T/o" 2>&1 || rc=$?
  [ "$rc" -ne 0 ] || fail "a pin of '$bad' must be refused, printed: $(cat "$T/o")"
done

echo "fetch-aquatransport: ok"
