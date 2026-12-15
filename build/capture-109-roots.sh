#!/bin/sh
# platform: Mac OS X 10.9.5 only -- security(1) reads SystemRootCertificates.keychain and the plist sits beside it, as on the maintainer's box and the CI guest
#   usage: capture-109-roots.sh OUTDIR
#          Writes the Mavericks fixture into OUTDIR: certs/<sha256>.der for every root of
#          SystemRootCertificates.keychain, SystemTrustSettings.plist copied byte for byte, and
#          PROVENANCE. Reads the system read-only; refuses unless sw_vers says 10.9.5.
#          capture-109-roots.sh --check FIXTURE
#          Exits 1, showing the difference, unless the live system matches FIXTURE. The
#          PROVENANCE lines captured and checked-in are not compared.
# spec: tests/capture-109-roots.sh
set -eu
die() { echo "capture-109-roots: $*" >&2; exit 2; }
KC_DIR="${CAPTURE_109_KEYCHAIN_DIR:-/System/Library/Keychains}"

check=""
if [ "${1:-}" = --check ]; then
  [ $# -eq 2 ] || die "usage: capture-109-roots.sh --check FIXTURE"
  check="$2"; shift 2
fi
[ $# -le 1 ] || die "usage: capture-109-roots.sh [--check FIXTURE] OUTDIR"

ver="$(sw_vers -productVersion)"
[ "$ver" = 10.9.5 ] || die "this is Mac OS X $ver; the fixture is captured on 10.9.5 only"
build="$(sw_vers -buildVersion)"

T="$(mktemp -d "${TMPDIR:-/tmp}/cap109.XXXXXX")"
trap 'rm -rf "$T"' EXIT
if [ -n "$check" ]; then
  [ -d "$check" ] || die "$check is not a directory"
  out="$T/live"
else
  [ $# -eq 1 ] || die "usage: capture-109-roots.sh OUTDIR"
  out="$1"
fi

KC="$KC_DIR/SystemRootCertificates.keychain"
PL="$KC_DIR/SystemTrustSettings.plist"
[ -f "$KC" ] && [ -f "$PL" ] || die "$KC or $PL is missing"
sha256() { shasum -a 256 "$1" | awk '{ print $1 }'; }

mkdir -p "$T/pem" "$out/certs"
security find-certificate -a -p "$KC" > "$T/all.pem" || die "security cannot read $KC"
awk -v d="$T/pem" '
  /-----BEGIN CERTIFICATE-----/ { n++; f = sprintf("%s/%05d.pem", d, n) }
  f { print > f }
  /-----END CERTIFICATE-----/ { if (f) close(f); f = "" }
' "$T/all.pem"
for p in "$T"/pem/*.pem; do
  [ -f "$p" ] || die "$KC holds no certificates"
  grep -v -e '^-----' "$p" | openssl base64 -d > "$T/one.der" || die "a certificate in $KC does not decode"
  [ -s "$T/one.der" ] || die "a certificate in $KC is empty"
  cp "$T/one.der" "$out/certs/$(sha256 "$T/one.der").der"
done
cp "$PL" "$out/SystemTrustSettings.plist"
{
  printf 'os-build %s\n' "$build"
  printf 'captured %s\n' "$(date -u +%Y-%m-%d)"
  printf 'sha256 %s %s\n' "$(sha256 "$KC")" "$KC"
  printf 'sha256 %s %s\n' "$(sha256 "$PL")" "$PL"
  (cd "$out" && find . -type f ! -name PROVENANCE | sed 's|^\./||' | LC_ALL=C sort | sed 's/^/file /')
} > "$out/PROVENANCE"

if [ -n "$check" ]; then
  rc=0
  diff -r -x PROVENANCE "$check" "$out" || rc=1
  for d in "$check" "$out"; do grep -v -e '^captured ' -e '^checked-in ' "$d/PROVENANCE" > "$T/prov.${d##*/}" || :; done
  diff "$T/prov.${check##*/}" "$T/prov.live" || rc=1
  if [ "$rc" -ne 0 ]; then
    echo "capture-109-roots: the live system differs from $check (> is live); recapture with build/capture-109-roots.sh" >&2
    exit 1
  fi
fi
