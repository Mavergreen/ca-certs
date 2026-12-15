#!/bin/sh
# platform: host-agnostic -- runs compile-host, which is built with the host cc
#   usage: compile-store.sh TREE
#          TREE is the staged product tree: share/ca-certs/ca-certificates.crt, distrust/, blocked/ and
#          the Mavericks fixture as mavericks-109-roots/. Compiles the store from those alone, as the
#          system domain's Mavericks roots and trust settings, and writes TREE/var/trust/system/build-0
#          with current -> build-0. Stamps each input at SOURCE_DATE_EPOCH (default: shipyard's
#          source-date-epoch.sh), and names it in inputs relative to TREE. Needs $CA_BUILD/compile-host
#          (build/build-compiler.sh). Prints nothing on success.
# spec: tests/compile-store.sh
set -eu
. "$(cd "$(dirname "$0")" && pwd)/lib.sh"
[ $# -eq 1 ] && [ -d "$1" ] || build_die "usage: compile-store.sh TREE"
TREE="$(cd "$1" && pwd)"
S=share/ca-certs
FX=$S/mavericks-109-roots
[ -s "$TREE/$S/ca-certificates.crt" ] || build_die "$TREE has no $S/ca-certificates.crt"
[ -f "$TREE/$FX/SystemTrustSettings.plist" ] && [ -d "$TREE/$FX/certs" ] || build_die "$TREE has no $FX"
[ -x "$CA_BUILD/compile-host" ] || build_die "no compiler; run build/build-compiler.sh"
[ -n "${SOURCE_DATE_EPOCH:-}" ] || SOURCE_DATE_EPOCH="$(sh "$SHIPYARD/source-date-epoch.sh")" \
  || build_die "no SOURCE_DATE_EPOCH to stamp the inputs with"
export SOURCE_DATE_EPOCH
mkdir -p "$TREE/$S/distrust" "$TREE/$S/blocked"

W="$(mktemp -d "${TMPDIR:-/tmp}/castore.XXXXXX")"
trap 'rm -rf "$W"' EXIT
# platform: the compiler is run inside TREE with tree-relative paths, so its inputs file names them so
cd "$TREE"
find "$S/ca-certificates.crt" "$S/distrust" "$S/blocked" "$FX" -type f > "$W/inputs"
perl -e '$t = shift; chomp(@f = <STDIN>); utime($t, $t, @f) == @f or die "utime: $!\n"' "$SOURCE_DATE_EPOCH" < "$W/inputs" \
  || build_die "could not stamp the inputs"
# platform: an entry's certificate is a certs/ path relative to the entries file, and a space ends it, so link the fixture's certs/ beside the file
ln -s "$TREE/$FX/certs" "$W/certs"
for c in "$FX"/certs/*.der; do
  [ -f "$c" ] || continue
  printf 'entry=system certs/%s []\n' "${c##*/}"
done > "$W/entries"
[ -s "$W/entries" ] || build_die "$FX holds no certificates"

T=var/trust; mkdir -p var
rm -rf "$T/system"
"$CA_BUILD/compile-host" --entries "$W/entries" --system-plist "$FX/SystemTrustSettings.plist" \
  --system-certs "$FX/certs" --bundle "$S/ca-certificates.crt" --distrust "$S/distrust" \
  --blocked "$S/blocked" --out "$T" || build_die "the compiler could not write the store"
[ "$(readlink "$T/system/current")" = build-1 ] && [ -d "$T/system/build-1" ] \
  || build_die "the compiler's first build is not system/build-1"
mv "$T/system/build-1" "$T/system/build-0"
rm "$T/system/current"
ln -s build-0 "$T/system/current"
rm -f "$T/.lock"
