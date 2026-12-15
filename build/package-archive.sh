#!/bin/sh
# platform: host-agnostic -- Shipyard stages and archives; GNU tar on Linux, bsdtar on macOS
#   usage: package-archive.sh --version V --out DIR
#          Stages the ca-certs tree from $CA_BUILD/data and its compiler, as the pkg installs it but
#          without the applier, the uninstall hook, the contract bundle, the LaunchDaemon and the
#          trust-cases files that name /usr/local/mavergreen (those name an install location, and
#          build/package-pkg.sh adds them back), then runs
#          build/compile-store.sh over it to ship var/trust/system/build-0 with current -> build-0.
#          Fails unless every AquaTransport root is covered (build/aquatransport-covered.sh). Archives
#          it as DIR/ca-certs-V-macos-universal.tar.gz, one top directory ca-certs-V/, and prints that
#          path on stdout. Needs build/build-bundle.sh and build/build-compiler.sh first.
# spec: tests/package-archive.sh
set -eu
. "$(cd "$(dirname "$0")" && pwd)/lib.sh"
V=""; OUT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --version) V="$2"; shift 2 ;;
    --out) OUT="${2%/}"; shift 2 ;;
    *) build_die "unknown option $1" ;;
  esac
done
[ -n "$V" ] && [ -n "$OUT" ] || build_die "need --version and --out"
D="${CA_BUILD:?}/data"
[ -s "$D/ca-certificates.crt" ] || build_die "no trust data; run build/build-bundle.sh"
ST="$CA_BUILD/archive-stage"
rm -rf "$ST"
P="$ST/usr/local/mavergreen/ca-certs"
mkdir -p "$P/share/ca-certs/trusted" "$P/share/ca-certs/distrust" "$P/share/ca-certs/blocked" "$P/libexec" "$OUT"
cp "$D"/trusted/*.pem "$P/share/ca-certs/trusted/"
cp "$D"/distrust/*.pem "$P/share/ca-certs/distrust/"
cp "$D"/blocked/*.pem "$P/share/ca-certs/blocked/"
cp "$D/blocked.entries" "$P/share/ca-certs/"
cp "$D/aquatransport-roots.txt" "$P/share/ca-certs/"
mkdir -p "$P/share/ca-certs/aquatransport-withdrawn"
cp "$MAVERICKS_ROOT"/aquatransport-withdrawn/*.pem "$P/share/ca-certs/aquatransport-withdrawn/"
cp "$D/ca-certificates.crt" "$D/ca-certificates.sha1" "$P/share/ca-certs/"
cp "$MAVERICKS_ROOT/THIRD-PARTY-NOTICES.txt" "$P/share/ca-certs/"
sh "$MAVERICKS_ROOT/build/derive-upstream-version.sh" > "$P/share/ca-certs/nss-version"
# spec: trust-cases/README -- the pkg installs the whole table directory, unchanged
TC="$MAVERICKS_ROOT/trust-cases"
[ -f "$TC/README" ] || build_die "no trust-cases to ship"
cp -R "$TC" "$P/share/ca-certs/trust-cases"
# spec: the archive names no /usr/local/mavergreen -- trust-cases files that do (CONSUMER.md, lib.sh, README) are the pkg's alone; build/package-pkg.sh adds them back
grep -rIl /usr/local/mavergreen "$P/share/ca-certs/trust-cases" | while read -r f; do rm -f "$f"; done
[ -x "$CA_BUILD/ca-certs-compile" ] && [ -x "$CA_BUILD/compile-host" ] || build_die "no compiler; run build/build-compiler.sh"
cp "$CA_BUILD/ca-certs-compile" "$P/libexec/ca-certs-compile"
chmod 755 "$P/libexec/ca-certs-compile"
EPOCH="$(sh "$SHIPYARD/source-date-epoch.sh")" || build_die "no SOURCE_DATE_EPOCH to stamp the payload with"
SOURCE_DATE_EPOCH="$EPOCH"; export SOURCE_DATE_EPOCH
S="$P/share/ca-certs"
T="$P/var/trust"
# platform: launchd does not create the directory of a job's StandardErrorPath (var/log/ca-certs-compile.log here)
mkdir -p "$P/var/log"; chmod 755 "$P/var/log"
cp -R "$MAVERICKS_ROOT/ingredients/mavericks-109-roots" "$S/mavericks-109-roots"
sh "$MAVERICKS_ROOT/build/compile-store.sh" "$P" || build_die "could not compile build-0"
sh "$MAVERICKS_ROOT/build/aquatransport-covered.sh" "$S/aquatransport-roots.txt" "$S/ca-certificates.crt" "$T/system/current" \
  || build_die "AquaTransport's roots are not covered by the bundle and the deny lists"
mkdir -p "$OUT"
sh "$SHIPYARD/stage_standalone.sh" "$ST" ca-certs "$V" universal "$OUT/ca-certs-$V-macos-universal.tar.gz" >&2 \
  || build_die "could not archive the tree"
echo "$OUT/ca-certs-$V-macos-universal.tar.gz"
