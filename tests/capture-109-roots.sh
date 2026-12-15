#!/bin/sh
# platform: host-agnostic -- fakes security and sw_vers on PATH; needs openssl and shasum
# spec: build/capture-109-roots.sh
set -eu
R="$(cd "$(dirname "$0")/.." && pwd)"
. "$R/tests/lib/assert.sh"
for tool in openssl shasum; do
  command -v "$tool" >/dev/null 2>&1 || { echo "capture-109-roots: no $tool, skipping"; exit 77; }
done
T="$(mktemp -d "${TMPDIR:-/tmp}/cap109t.XXXXXX")"
trap 'rm -rf "$T"' EXIT
G="$R/build/capture-109-roots.sh"

mkdir -p "$T/bin" "$T/kc"
cat > "$T/bin/security" <<'FAKE'
#!/bin/sh
[ "$1 $2 $3" = "find-certificate -a -p" ] && [ "$4" = "$CAPTURE_109_KEYCHAIN_DIR/SystemRootCertificates.keychain" ] || exit 1
cat "$CAPTURE_109_KEYCHAIN_DIR/live.pem"
FAKE
cat > "$T/bin/sw_vers" <<'FAKE'
#!/bin/sh
case "$1" in
  -productVersion) echo "${FAKE_PRODUCT_VERSION:-10.9.5}" ;;
  -buildVersion) echo 13F1911 ;;
  *) exit 1 ;;
esac
FAKE
chmod 755 "$T/bin/security" "$T/bin/sw_vers"
PATH="$T/bin:$PATH"; export PATH
CAPTURE_109_KEYCHAIN_DIR="$T/kc"; export CAPTURE_109_KEYCHAIN_DIR

mkcert() { openssl req -x509 -newkey rsa:2048 -nodes -keyout "$T/key" -out "$2" -days 2 -subj "/CN=$1" >/dev/null 2>&1; }
mkcert one "$T/one.pem"; mkcert two "$T/two.pem"
for n in one two; do
  openssl x509 -in "$T/$n.pem" -outform DER -out "$T/$n.der"
  eval "$n=\$(shasum -a 256 \"\$T/$n.der\" | awk '{ print \$1 }')"
done
cat "$T/one.pem" "$T/two.pem" > "$T/kc/live.pem"
: > "$T/kc/SystemRootCertificates.keychain"
printf '<?xml version="1.0"?>\n<plist version="1.0"><dict/></plist>\n' > "$T/kc/SystemTrustSettings.plist"

scenario "the capture writes certs/<sha256>.der per certificate and nothing else under certs"
sh "$G" "$T/fx" || fail "the capture failed"
[ "$(ls "$T/fx/certs" | LC_ALL=C sort | tr '\n' ' ')" = "$(printf '%s.der\n%s.der\n' "$one" "$two" | LC_ALL=C sort | tr '\n' ' ')" ] \
  || fail "certs/ must hold exactly $one.der and $two.der: $(ls "$T/fx/certs")"
cmp -s "$T/fx/certs/$one.der" "$T/one.der" || fail "certs/$one.der must be the certificate's DER"

scenario "the plist is copied byte for byte"
cmp -s "$T/fx/SystemTrustSettings.plist" "$T/kc/SystemTrustSettings.plist" || fail "the plist must be unchanged"

scenario "PROVENANCE names the build, the date, both source hashes and every file"
P="$T/fx/PROVENANCE"
grep -qx 'os-build 13F1911' "$P" || fail "os-build line missing: $(cat "$P")"
grep -qE '^captured [0-9]{4}-[0-9]{2}-[0-9]{2}$' "$P" || fail "captured line missing: $(cat "$P")"
[ "$(grep -c '^sha256 [0-9a-f]\{64\} ' "$P")" = 2 ] || fail "want two sha256 lines: $(cat "$P")"
grep -q "^sha256 .* $T/kc/SystemRootCertificates.keychain\$" "$P" || fail "the keychain's sha256 line is missing: $(cat "$P")"
grep -q "^sha256 .* $T/kc/SystemTrustSettings.plist\$" "$P" || fail "the plist's sha256 line is missing: $(cat "$P")"
grep -qx "file certs/$one.der" "$P" && grep -qx 'file SystemTrustSettings.plist' "$P" || fail "file lines missing: $(cat "$P")"
[ "$(grep '^file ' "$P")" = "$(grep '^file ' "$P" | LC_ALL=C sort)" ] || fail "file lines must be sorted"

scenario "--check passes on the capture's own output, and ignores the captured and checked-in lines"
sh "$G" --check "$T/fx" >/dev/null 2>&1 || fail "--check must pass on the capture's own output"
sed -e 's/^captured .*/captured 2001-01-01/' "$P" > "$T/p2"; echo 'checked-in https://example.invalid/run/1' >> "$T/p2"
cp "$T/p2" "$P"
sh "$G" --check "$T/fx" >/dev/null 2>&1 || fail "--check must ignore captured and checked-in"

scenario "--check fails, naming the file, when the fixture has a certificate the live keychain lacks"
cp "$T/one.pem" "$T/kc/live.pem"
rc=0; sh "$G" --check "$T/fx" > "$T/out" 2>&1 || rc=$?
[ "$rc" -eq 1 ] || fail "--check must exit 1, exited $rc"
grep -q "$two.der" "$T/out" || fail "--check must name the extra $two.der: $(cat "$T/out")"

scenario "--check fails, naming the file, when the live keychain has a certificate the fixture lacks"
cat "$T/one.pem" "$T/two.pem" > "$T/kc/live.pem"
sh "$G" "$T/fx1" >/dev/null || fail "the capture failed"
rm "$T/fx1/certs/$one.der"
rc=0; sh "$G" --check "$T/fx1" > "$T/out" 2>&1 || rc=$?
[ "$rc" -eq 1 ] || fail "--check must exit 1, exited $rc"
grep -q "$one.der" "$T/out" || fail "--check must name the missing $one.der: $(cat "$T/out")"

scenario "--check fails when the plist differs"
echo '<!-- changed -->' >> "$T/kc/SystemTrustSettings.plist"
rc=0; sh "$G" --check "$T/fx" > "$T/out" 2>&1 || rc=$?
[ "$rc" -eq 1 ] || fail "--check must exit 1 when the plist differs, exited $rc"

scenario "the capture refuses any system but 10.9.5"
rc=0; FAKE_PRODUCT_VERSION=10.9.4 sh "$G" "$T/fx2" > "$T/out" 2>&1 || rc=$?
[ "$rc" -ne 0 ] || fail "the capture must refuse 10.9.4"
[ ! -e "$T/fx2" ] || fail "a refused capture must write nothing"

scenario "the committed fixture matches its PROVENANCE: every file listed is there, nothing else is, each DER hashes to its name, and the plist to its sha256 line"
# spec: ingredients/mavericks-109-roots/PROVENANCE -- declared state covers the whole fixture only if a content
#       change must move PROVENANCE; a hand edit of the plist or of a DER's bytes does not, so this holds it offline
consistent() {  # $1=fixture dir: prints the first inconsistency and returns 1, or returns 0
  P1="$1/PROVENANCE"
  [ -f "$P1" ] || { echo "no PROVENANCE"; return 1; }
  sed -n 's/^file //p' "$P1" | LC_ALL=C sort > "$T/listed"
  [ -s "$T/listed" ] || { echo "PROVENANCE lists no file"; return 1; }
  ( cd "$1" && find . -type f ! -name PROVENANCE | sed 's|^\./||' | LC_ALL=C sort ) > "$T/present" || return 1
  cmp -s "$T/listed" "$T/present" || { echo "listed and present files differ: $(LC_ALL=C diff "$T/listed" "$T/present" | grep '^[<>]' | head -3 | tr '\n' ' ')"; return 1; }
  while IFS= read -r f; do
    case "$f" in
      certs/*.der) h="${f#certs/}"; h="${h%.der}"
        [ "$(shasum -a 256 < "$1/$f" | awk '{ print $1 }')" = "$h" ] || { echo "$f does not hash to its name"; return 1; } ;;
      SystemTrustSettings.plist) ;;
      *) echo "PROVENANCE lists an unexpected file: $f"; return 1 ;;
    esac
  done < "$T/listed"
  want="$(sed -n 's|^sha256 \([0-9a-f]\{64\}\) .*/SystemTrustSettings\.plist$|\1|p' "$P1")"
  [ -n "$want" ] || { echo "PROVENANCE has no sha256 line for SystemTrustSettings.plist"; return 1; }
  [ "$(shasum -a 256 < "$1/SystemTrustSettings.plist" | awk '{ print $1 }')" = "$want" ] \
    || { echo "SystemTrustSettings.plist does not hash to PROVENANCE's sha256 line"; return 1; }
}
FX="$R/ingredients/mavericks-109-roots"
why="$(consistent "$FX")" || fail "the committed fixture: $why"
[ "$(wc -l < "$T/listed" | tr -d ' ')" -gt 1 ] || fail "the committed fixture lists no certificate"
cp -R "$FX" "$T/fxc"
first="$(sed -n 's/^file \(certs\/.*\)/\1/p' "$T/fxc/PROVENANCE" | head -n 1)"
printf 'x' >> "$T/fxc/$first"
consistent "$T/fxc" > /dev/null && fail "a DER edited in place must be caught"
rm -rf "$T/fxc"; cp -R "$FX" "$T/fxc"
echo '<!-- edited -->' >> "$T/fxc/SystemTrustSettings.plist"
consistent "$T/fxc" > /dev/null && fail "an edited plist must be caught"
rm -rf "$T/fxc"; cp -R "$FX" "$T/fxc"
cp "$T/fxc/$first" "$T/fxc/certs/extra.der"
consistent "$T/fxc" > /dev/null && fail "a file PROVENANCE does not list must be caught"
rm -rf "$T/fxc"; cp -R "$FX" "$T/fxc"
rm "$T/fxc/$first"
consistent "$T/fxc" > /dev/null && fail "a listed file that is missing must be caught"

echo "capture-109-roots: ok"
