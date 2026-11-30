#!/bin/sh
# platform: macOS-only -- builds a fixture DMG with pkgbuild, productbuild and hdiutil, as the generator reads one
# spec: docs/TRUST-POLICY.md #12
set -eu
R="$(cd "$(dirname "$0")/.." && pwd)"
. "$R/tests/lib/assert.sh"
T="$(mktemp -d "${TMPDIR:-/tmp}/caatroots.XXXXXX")"
trap 'rm -rf "$T"' EXIT
G="$R/build/aquatransport-roots.sh"
C="$R/build/aquatransport-conflicts.sh"
L="$R/aquatransport-roots.txt"

scenario "the committed list: a header, then trust and distrust lines with a SHA-1 and a label"
[ -f "$L" ] || fail "aquatransport-roots.txt is missing"
bad="$(awk '!/^#/ && !(($1 == "trust" || $1 == "distrust") && $2 ~ /^[0-9A-F]+$/ && length($2) == 40 && NF >= 3) { print NR ": " $0 }' "$L")"
[ -z "$bad" ] || fail "aquatransport-roots.txt has lines that are neither a comment nor 'trust|distrust SHA1 label':
$bad"
grep -q '^trust ' "$L" && grep -q '^distrust ' "$L" || fail "aquatransport-roots.txt must list both trusted and distrusted roots"
grep -q '^# .*Wowfunhappy.AquaTransport.ModernRootCertificates [0-9]' "$L" || fail "aquatransport-roots.txt's header must name the component and its version"

mkcert() {
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "$T/key" -out "$2" -days 2 -subj "/CN=$1" >/dev/null 2>&1
  openssl x509 -noout -fingerprint -sha1 -in "$2" | sed 's/.*=//' | tr -d :
}
fixture() {  # $1=DMG to write; trusts "Root One", distrusts "Old Root"
  rm -rf "$T/s" "$T/img"; mkdir -p "$T/s/trust" "$T/s/distrust" "$T/img"
  printf '#!/bin/sh\nexit 0\n' > "$T/s/postinstall"; chmod 755 "$T/s/postinstall"
  ONE="$(mkcert one "$T/s/trust/Root One.pem")"
  OLD="$(mkcert old "$T/s/distrust/Old Root.pem")"
  pkgbuild --nopayload --scripts "$T/s" --identifier Wowfunhappy.AquaTransport.ModernRootCertificates \
    --version 2026.09.03 "$T/mrc.pkg" >/dev/null 2>&1 || fail "pkgbuild failed"
  productbuild --package "$T/mrc.pkg" "$T/img/AquaTransport.pkg" >/dev/null 2>&1 || fail "productbuild failed"
  rm -f "$1"
  hdiutil create -quiet -srcfolder "$T/img" -format UDZO "$1" || fail "hdiutil create failed"
}

scenario "the generator reads the component's trust and distrust certificates out of the DMG"
fixture "$T/at.dmg"
sh "$G" "$T/at.dmg" > "$T/out" || fail "the generator failed on the fixture DMG"
grep -q '^# .*Wowfunhappy.AquaTransport.ModernRootCertificates 2026.09.03' "$T/out" || fail "the header must name the component's version: $(cat "$T/out")"
grep -qx "trust $ONE Root One" "$T/out" || fail "want 'trust $ONE Root One' in: $(cat "$T/out")"
grep -qx "distrust $OLD Old Root" "$T/out" || fail "want 'distrust $OLD Old Root' in: $(cat "$T/out")"
[ "$(grep -vc '^#' "$T/out")" = 2 ] || fail "the fixture has two roots: $(cat "$T/out")"

scenario "--check passes on the list the generator wrote, and fails, showing the difference, when a root differs"
sh "$G" --check "$T/out" "$T/at.dmg" >/dev/null 2>&1 || fail "--check must pass on the generator's own output"
grep -v "^distrust " "$T/out" > "$T/fewer"
rc=0; sh "$G" --check "$T/fewer" "$T/at.dmg" > "$T/diff" 2>&1 || rc=$?
[ "$rc" -eq 1 ] || fail "--check must exit 1 when the DMG distrusts a root the list lacks, exited $rc"
grep -q "Old Root" "$T/diff" || fail "--check must show the root that differs: $(cat "$T/diff")"

scenario "--check fails when only the component's version differs, so the list never names an older component than the pin"
sed 's/ModernRootCertificates 2026.09.03,/ModernRootCertificates 2026.08.01,/' "$T/out" > "$T/older"
if cmp -s "$T/out" "$T/older"; then fail "the fixture's header must carry the version this scenario rewrites"; fi
rc=0; sh "$G" --check "$T/older" "$T/at.dmg" > "$T/diff" 2>&1 || rc=$?
[ "$rc" -eq 1 ] || fail "--check must exit 1 when the list names another component version, exited $rc"
grep -q "2026.09.03" "$T/diff" || fail "--check must show the version that differs: $(cat "$T/diff")"

scenario "aquatransport-conflicts.sh fails when AquaTransport trusts a root we distrust, or the other way round"
mkdir -p "$T/ours/trusted" "$T/ours/distrust" "$T/ours/blocked"
: > "$T/none"
cp "$T/s/trust/Root One.pem" "$T/ours/trusted/$ONE.pem"; cp "$T/s/distrust/Old Root.pem" "$T/ours/distrust/$OLD.pem"
sh "$C" "$T/out" "$T/ours/trusted" "$T/ours/distrust" "$T/ours/blocked" "$T/none" >/dev/null 2>&1 || fail "aquatransport-conflicts.sh must pass when we agree"
mv "$T/ours/distrust/$OLD.pem" "$T/ours/trusted/$OLD.pem"
rc=0; sh "$C" "$T/out" "$T/ours/trusted" "$T/ours/distrust" "$T/ours/blocked" "$T/none" > "$T/c" 2>&1 || rc=$?
[ "$rc" -ne 0 ] || fail "aquatransport-conflicts.sh must fail when AquaTransport distrusts a root we trust"
grep -q "$OLD" "$T/c" || fail "aquatransport-conflicts.sh must name the root: $(cat "$T/c")"
mv "$T/ours/trusted/$ONE.pem" "$T/ours/distrust/$ONE.pem"; mv "$T/ours/trusted/$OLD.pem" "$T/ours/distrust/$OLD.pem"
rc=0; sh "$C" "$T/out" "$T/ours/trusted" "$T/ours/distrust" "$T/ours/blocked" "$T/none" > "$T/c" 2>&1 || rc=$?
[ "$rc" -ne 0 ] || fail "aquatransport-conflicts.sh must fail when AquaTransport trusts a root we distrust"
grep -q "$ONE" "$T/c" || fail "aquatransport-conflicts.sh must name the root: $(cat "$T/c")"

scenario "aquatransport-conflicts.sh fails when AquaTransport trusts or distrusts a root we have no position on"
rm -rf "$T/ours"; mkdir -p "$T/ours/trusted" "$T/ours/distrust" "$T/ours/blocked"
cp "$T/s/distrust/Old Root.pem" "$T/ours/distrust/$OLD.pem"
rc=0; sh "$C" "$T/out" "$T/ours/trusted" "$T/ours/distrust" "$T/ours/blocked" "$T/none" > "$T/c" 2>&1 || rc=$?
[ "$rc" -eq 1 ] || fail "aquatransport-conflicts.sh must fail when AquaTransport trusts a root we don't, exited $rc"
grep -q "$ONE" "$T/c" || fail "aquatransport-conflicts.sh must name the root we don't trust: $(cat "$T/c")"
rm -rf "$T/ours"; mkdir -p "$T/ours/trusted" "$T/ours/distrust" "$T/ours/blocked"
cp "$T/s/trust/Root One.pem" "$T/ours/trusted/$ONE.pem"
rc=0; sh "$C" "$T/out" "$T/ours/trusted" "$T/ours/distrust" "$T/ours/blocked" "$T/none" > "$T/c" 2>&1 || rc=$?
[ "$rc" -eq 1 ] || fail "aquatransport-conflicts.sh must fail when AquaTransport distrusts a root we don't, exited $rc"
grep -q "$OLD" "$T/c" || fail "aquatransport-conflicts.sh must name the root we don't distrust: $(cat "$T/c")"

scenario "a declared difference, with its reason, excuses only the root it names"
printf '# why\ndistrust %s we leave it alone for a reason\n' "$OLD" > "$T/diffs"
sh "$C" "$T/out" "$T/ours/trusted" "$T/ours/distrust" "$T/ours/blocked" "$T/diffs" > "$T/c" 2>&1 || fail "a declared difference must excuse its root: $(cat "$T/c")"
printf 'trust %s the wrong kind\n' "$OLD" > "$T/diffs"
rc=0; sh "$C" "$T/out" "$T/ours/trusted" "$T/ours/distrust" "$T/ours/blocked" "$T/diffs" > "$T/c" 2>&1 || rc=$?
[ "$rc" -eq 1 ] || fail "a 'trust' difference must not excuse a root AquaTransport distrusts, exited $rc"
grep -q "AquaTransport distrusts $OLD" "$T/c" || fail "a 'trust' difference must leave the distrusted root unexcused: $(cat "$T/c")"
printf 'distrust %s\n' "$OLD" > "$T/diffs"
rc=0; sh "$C" "$T/out" "$T/ours/trusted" "$T/ours/distrust" "$T/ours/blocked" "$T/diffs" > "$T/c" 2>&1 || rc=$?
[ "$rc" -ne 0 ] || fail "a declared difference with no reason must fail"
grep -q "reason" "$T/c" || fail "a difference with no reason must say so: $(cat "$T/c")"

scenario "a declared difference that excuses nothing fails, so none outlives its reason"
cp "$T/s/distrust/Old Root.pem" "$T/ours/distrust/$OLD.pem"
printf 'distrust %s we leave it alone for a reason\n' "$OLD" > "$T/diffs"
rc=0; sh "$C" "$T/out" "$T/ours/trusted" "$T/ours/distrust" "$T/ours/blocked" "$T/diffs" > "$T/c" 2>&1 || rc=$?
[ "$rc" -eq 1 ] || fail "a difference for a root we now distrust too must fail, exited $rc"
grep -q "$OLD" "$T/c" || fail "a stale difference must name its root: $(cat "$T/c")"

scenario "a declared difference never excuses a contradiction"
mv "$T/ours/distrust/$OLD.pem" "$T/ours/trusted/$OLD.pem"
rc=0; sh "$C" "$T/out" "$T/ours/trusted" "$T/ours/distrust" "$T/ours/blocked" "$T/diffs" > "$T/c" 2>&1 || rc=$?
[ "$rc" -eq 1 ] || fail "a difference must not excuse AquaTransport distrusting a root we trust, exited $rc"

# spec: docs/TRUST-POLICY.md #12 and #14 -- a blocked certificate is distrusted for TLS, as a withdrawn root is, so
#       AquaTransport trusting one is a contradiction no difference excuses, and distrusting one agrees with us
scenario "aquatransport-conflicts.sh fails when AquaTransport trusts a certificate we block, whatever the differences say"
rm -rf "$T/ours"; mkdir -p "$T/ours/trusted" "$T/ours/distrust" "$T/ours/blocked"
cp "$T/s/trust/Root One.pem" "$T/ours/blocked/$ONE.pem"; cp "$T/s/distrust/Old Root.pem" "$T/ours/distrust/$OLD.pem"
printf 'trust %s we leave it alone for a reason\n' "$ONE" > "$T/diffs"
for d in "$T/none" "$T/diffs"; do
  rc=0; sh "$C" "$T/out" "$T/ours/trusted" "$T/ours/distrust" "$T/ours/blocked" "$d" > "$T/c" 2>&1 || rc=$?
  [ "$rc" -eq 1 ] || fail "aquatransport-conflicts.sh must fail when AquaTransport trusts a certificate we block, exited $rc"
  grep -q "AquaTransport trusts $ONE (Root One), which we block" "$T/c" || fail "aquatransport-conflicts.sh must name the blocked certificate it trusts: $(cat "$T/c")"
done

scenario "aquatransport-conflicts.sh agrees when AquaTransport distrusts a certificate we block, and a difference for it is stale"
rm -rf "$T/ours"; mkdir -p "$T/ours/trusted" "$T/ours/distrust" "$T/ours/blocked"
cp "$T/s/trust/Root One.pem" "$T/ours/trusted/$ONE.pem"; cp "$T/s/distrust/Old Root.pem" "$T/ours/blocked/$OLD.pem"
sh "$C" "$T/out" "$T/ours/trusted" "$T/ours/distrust" "$T/ours/blocked" "$T/none" > "$T/c" 2>&1 \
  || fail "AquaTransport distrusting a certificate we block is agreement: $(cat "$T/c")"
printf 'distrust %s we leave it alone for a reason\n' "$OLD" > "$T/diffs"
rc=0; sh "$C" "$T/out" "$T/ours/trusted" "$T/ours/distrust" "$T/ours/blocked" "$T/diffs" > "$T/c" 2>&1 || rc=$?
[ "$rc" -eq 1 ] || fail "a distrust difference for a certificate we block excuses nothing and must fail, exited $rc"
grep -q "distrust $OLD no longer differs" "$T/c" || fail "the stale difference must be named: $(cat "$T/c")"

scenario "the committed differences each name a root and give a reason"
Df="$R/aquatransport-differences.txt"
[ -f "$Df" ] || fail "aquatransport-differences.txt is missing"
bad="$(awk '!/^#/ && NF && !(($1 == "trust" || $1 == "distrust") && $2 ~ /^[0-9A-F]+$/ && length($2) == 40 && NF >= 3) { print NR ": " $0 }' "$Df")"
[ -z "$bad" ] || fail "aquatransport-differences.txt has lines that are neither a comment nor 'trust|distrust SHA1 reason':
$bad"

scenario "every build checks the committed list against the pinned download, and nothing reads the live one"
Rf="$R/.github/workflows/release.yml"
grep -q 'sh build/aquatransport-roots.sh --check aquatransport-roots.txt "$(sh build/fetch-aquatransport.sh)"' "$Rf" \
  || fail "release.yml must run --check against the DMG components/aquatransport/version pins"
[ ! -f "$R/.github/workflows/aquatransport-roots.yml" ] || fail "aquatransport-roots.yml is retired: Renovate follows the mirror, and a bump's build runs --check"
if grep -rq 'mavericksforever.com/downloads' "$R/.github/workflows" "$R/build"; then fail "nothing may read the live DMG: its URL is overwritten in place, so a build reading it is not reproducible"; fi

scenario "each certificate in aquatransport-withdrawn is named by its SHA-1, and AquaTransport no longer distrusts it"
for w in "$R"/aquatransport-withdrawn/*.pem; do
  s="$(openssl x509 -noout -fingerprint -sha1 -in "$w" | sed 's/.*=//' | tr -d :)"
  [ "${w##*/}" = "$s.pem" ] || fail "${w##*/} must be named for its SHA-1, $s: the applier removes the setting of that SHA-1"
  if grep -q "^distrust $s " "$R/aquatransport-roots.txt"; then fail "AquaTransport distrusts $s again: removing its deny would undo its current choice"; fi
done

echo "aquatransport-roots: ok"
