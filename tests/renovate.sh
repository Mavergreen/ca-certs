#!/bin/sh
# platform: host-agnostic
# spec: INGREDIENTS.md -- Renovate orders NSS_x_y[_z]_RTM tags only with this regex versioning
set -eu
R="$(cd "$(dirname "$0")/.." && pwd)"
. "$R/tests/lib/assert.sh"
J="$R/.github/renovate.json"
[ -f "$J" ] || fail "no .github/renovate.json"
if command -v python3 >/dev/null 2>&1; then
  python3 -c 'import sys,json; json.load(open(sys.argv[1]))' "$J" || fail "renovate.json is not valid JSON"
fi
grep -q '"github>Mavergreen/shipyard"' "$J" || fail "must extend the shipyard preset"
grep -q '"/^NSS_TAG\$/"' "$J" || fail "must match the NSS_TAG file"
grep -q '"datasourceTemplate": "custom.nss-releases"' "$J" || fail "must track Mozilla's release directory, not mozilla/nss's tags: a tag can precede its SHA256SUMS by hours, and a bump proposed then fails its build with nothing to re-run it"
grep -q '"defaultRegistryUrlTemplate": "https://ftp.mozilla.org/pub/security/nss/releases/"' "$J" || fail "nss-releases must read the directory fetch-certdata.sh downloads from"
grep -q '"format": "html"' "$J" || fail "nss-releases must read the directory listing as html links"
grep -q 'regex:^NSS_(?<major>' "$J" || fail "must order tags with regex versioning, or NSS_3_126_1_RTM and NSS_3_130_RTM compare as strings"
grep -q '"defaultRegistryUrlTemplate": "https://raw.githubusercontent.com/Mavergreen/packer-plugin-macosx/aquatransport-observed/aquatransport.json"' "$J" \
  || fail "the aquatransport datasource must read the observer's record of each mirrored download, which carries its SHA-256"
grep -q '"/^components/aquatransport/version\$/"' "$J" || fail "must match components/aquatransport/version"
grep -q 'VERSION=(?<currentValue>' "$J" && grep -q 'SHA256=(?<currentDigest>\[0-9a-f\]{64})' "$J" \
  || fail "the aquatransport manager must capture VERSION and SHA256 in one match, so they move together"
grep -q '"datasourceTemplate": "custom.aquatransport"' "$J" || fail "the aquatransport pin must follow the mirror through the custom datasource"
grep -q 'regex:^(?<major>\\\\d{4})\\\\.(?<minor>\\\\d{2})\\\\.(?<patch>\\\\d{2})\$' "$J" || fail "must order AquaTransport's YYYY.MM.DD versions with regex versioning"
if grep -q -E '"ignoreTests"|"automerge"' "$J"; then fail "the shipyard preset sets automerge and ignoreTests; restating them is check 4's failure"; fi
echo "renovate: ok"
