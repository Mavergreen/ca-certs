#!/bin/sh
# platform: host-agnostic -- the real compile-host, built by build/build-compiler.sh; skips without it
# spec: build/compile-store.sh
set -eu
R="$(cd "$(dirname "$0")/.." && pwd)"
. "$R/tests/lib/assert.sh"
MAVERICKS_ROOT="$R"; export MAVERICKS_ROOT
. "$R/build/lib.sh"
[ -x "$CA_BUILD/compile-host" ] || { echo "compile-store: no $CA_BUILD/compile-host -- skipping"; exit 77; }
T="$(mktemp -d "${TMPDIR:-/tmp}/cacstore.XXXXXX")"
trap 'rm -rf "$T"' EXIT
SDE=1700000000; export SOURCE_DATE_EPOCH="$SDE"
CERTS="$R/trust-cases/certs"

# a staged tree under a path with a space: a two-root fixture, a bundle of r3, one distrust and one blocked
mktree() {  # $1=the tree's parent directory
  t="$1/a tree"; s="$t/share/ca-certs"; fx="$s/mavericks-109-roots"
  mkdir -p "$fx/certs" "$s/distrust" "$s/blocked"
  for r in r1 r2; do
    h="$(openssl x509 -inform DER -in "$CERTS/$r.der" -noout -fingerprint -sha256 | sed 's/.*=//' | tr -d : | tr 'A-F' 'a-f')"
    cp "$CERTS/$r.der" "$fx/certs/$h.der"
  done
  printf '<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0">\n<dict>\n\t<key>trustList</key>\n\t<dict/>\n\t<key>trustVersion</key>\n\t<integer>1</integer>\n</dict>\n</plist>\n' \
    > "$fx/SystemTrustSettings.plist"
  cp "$CERTS/r3.pem" "$s/ca-certificates.crt"
  cp "$CERTS/r5.pem" "$s/distrust/r5.pem"
  cp "$CERTS/i1.pem" "$s/blocked/i1.pem"
  echo "$t"
}
mkdir "$T/one" "$T/two"
t1="$(mktree "$T/one")"
sleep 1
t2="$(mktree "$T/two")"
touch -t 202001010000 "$t2/share/ca-certs/ca-certificates.crt"

scenario "compile-store prints nothing on success"
out="$(sh "$R/build/compile-store.sh" "$t1" 2>&1)" || fail "compile-store failed: $out"
[ -z "$out" ] || fail "compile-store must print nothing on success, printed: $out"
out="$(sh "$R/build/compile-store.sh" "$t2" 2>&1)" || fail "compile-store failed on the second tree: $out"

scenario "system/current is the relative link build-0, and the five files exist"
sys="$t1/var/trust/system"
[ -h "$sys/current" ] && [ "$(readlink "$sys/current")" = build-0 ] || fail "system/current must be a link reading build-0"
[ "$(ls -A "$sys" | LC_ALL=C sort | tr '\n' ' ')" = "build-0 current " ] || fail "system holds: $(ls -A "$sys" | tr '\n' ' ')"
for f in format deny keychain-anchors.pem bundle-anchors.pem inputs; do
  [ -f "$sys/current/$f" ] || fail "build-0 has no $f"
done
[ ! -e "$t1/var/trust/.lock" ] || fail "the lock file must not stay in the tree"

scenario "keychain-anchors.pem holds both fixture roots; bundle-anchors.pem holds the bundle"
fps() {  # $1=PEM file: the SHA-256 of each certificate, sorted
  rm -rf "$T/split"; mkdir "$T/split"
  awk -v d="$T/split" '/-----BEGIN CERTIFICATE-----/ { n++; f = d "/" n ".pem" } f { print > f } /-----END CERTIFICATE-----/ { close(f); f = "" }' "$1"
  for c in "$T"/split/*.pem; do
    [ -f "$c" ] || continue
    openssl x509 -noout -fingerprint -sha256 -in "$c" | sed 's/.*=//' | tr -d : | tr 'A-F' 'a-f'
  done | LC_ALL=C sort
}
want() {  # $@=names in trust-cases/certs: their SHA-256s, sorted
  for n in "$@"; do openssl x509 -noout -fingerprint -sha256 -in "$CERTS/$n.pem" | sed 's/.*=//' | tr -d : | tr 'A-F' 'a-f'; done | LC_ALL=C sort
}
[ "$(fps "$sys/current/keychain-anchors.pem")" = "$(want r1 r2)" ] || fail "keychain-anchors.pem must hold exactly r1 and r2"
[ "$(fps "$sys/current/bundle-anchors.pem")" = "$(want r3)" ] || fail "bundle-anchors.pem must hold exactly the bundle's r3"

scenario "no line of inputs names /usr/local/mavergreen or starts with /"
[ -s "$sys/current/inputs" ] || fail "inputs is empty"
if grep -q '/usr/local/mavergreen' "$sys/current/inputs"; then fail "inputs names /usr/local/mavergreen"; fi
if grep -q '^/' "$sys/current/inputs"; then fail "inputs has an absolute path: $(grep '^/' "$sys/current/inputs" | head -1)"; fi
while read -r path size mtime; do
  case "$path" in share/ca-certs/*) ;; *) fail "inputs names a file outside share/ca-certs: $path" ;; esac
  [ "$mtime" = "$SDE" ] || fail "inputs gives $path mtime $mtime, not SOURCE_DATE_EPOCH $SDE"
done < "$sys/current/inputs"

scenario "two runs in different directories write byte-identical files"
for f in format deny keychain-anchors.pem bundle-anchors.pem inputs; do
  cmp -s "$t1/var/trust/system/current/$f" "$t2/var/trust/system/current/$f" || fail "$f differs between the two runs"
done
