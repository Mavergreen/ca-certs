#!/bin/sh
# platform: host-agnostic -- Shipyard stages and packages with Stevedore
#   usage: package-pkg.sh --version V --updater APP --out DIR
#          Stages the ca-certs tree from $CA_BUILD/data and payload/, lets shipyard write the
#          install scripts and manifest, and builds DIR/ca-certs-V.pkg with the family's install
#          floor. Copies roots.txt to DIR for the release notes of the next release. Needs
#          build/build-compiler.sh first: ships its compiler, and runs its compile-host once over the
#          staged bundle and deny lists to ship var/trust/system/build-0, the bootstrap output. Its
#          inputs file names them as installed, stamped with the payload's SOURCE_DATE_EPOCH. Ships
#          tests/trust-cases/, whole and unchanged, as share/ca-certs/trust-cases/. Its preinstall stops
#          the compile daemon (build/preinstall-hook.sh); its postinstall applies and loads it again.
# spec: tests/package-pkg.sh
set -eu
. "$(cd "$(dirname "$0")" && pwd)/lib.sh"
V=""; APP=""; OUT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --version) V="$2"; shift 2 ;;
    --updater) APP="${2%/}"; shift 2 ;;
    --out) OUT="${2%/}"; shift 2 ;;
    *) build_die "unknown option $1" ;;
  esac
done
[ -n "$V" ] && [ -d "$APP" ] && [ -n "$OUT" ] || build_die "need --version, --updater APP and --out"
D="${CA_BUILD:?}/data"
[ -s "$D/ca-certificates.crt" ] || build_die "no trust data; run build/build-bundle.sh"
ST="$CA_BUILD/stage"; SCR="$CA_BUILD/scripts"
rm -rf "$ST" "$SCR"
P="$ST/usr/local/mavergreen/ca-certs"
mkdir -p "$P/libexec/mavergreen" "$P/share/ca-certs/trusted" "$P/share/ca-certs/distrust" "$P/share/ca-certs/blocked" "$P/etc/openssl/certs" "$OUT"
cp "$MAVERICKS_ROOT/payload/libexec/ca-certs-apply" "$MAVERICKS_ROOT/payload/libexec/ca-certs-lib.sh" "$P/libexec/"
cp "$MAVERICKS_ROOT/payload/libexec/mavergreen/pre-uninstall" "$P/libexec/mavergreen/"
chmod 755 "$P/libexec/ca-certs-apply" "$P/libexec/mavergreen/pre-uninstall"
chmod 644 "$P/libexec/ca-certs-lib.sh"
cp "$D"/trusted/*.pem "$P/share/ca-certs/trusted/"
cp "$D"/distrust/*.pem "$P/share/ca-certs/distrust/"
cp "$D"/blocked/*.pem "$P/share/ca-certs/blocked/"
cp "$D/blocked.entries" "$P/share/ca-certs/"
cp "$D/ca-certificates.crt" "$P/etc/openssl/certs/ca-certificates.crt"
cp "$D/aquatransport-roots.txt" "$P/share/ca-certs/"
mkdir -p "$P/share/ca-certs/aquatransport-withdrawn"
cp "$MAVERICKS_ROOT"/aquatransport-withdrawn/*.pem "$P/share/ca-certs/aquatransport-withdrawn/"
cp "$D/ca-certificates.crt" "$D/ca-certificates.sha1" "$P/share/ca-certs/"
cp "$MAVERICKS_ROOT/THIRD-PARTY-NOTICES.txt" "$P/share/ca-certs/"
sh "$MAVERICKS_ROOT/build/derive-upstream-version.sh" > "$P/share/ca-certs/nss-version"
# spec: tests/trust-cases/README -- the pkg installs the whole table directory, unchanged
TC="$MAVERICKS_ROOT/tests/trust-cases"
[ -f "$TC/README" ] || build_die "no tests/trust-cases to ship"
cp -R "$TC" "$P/share/ca-certs/trust-cases"
[ -x "$CA_BUILD/ca-certs-compile" ] && [ -x "$CA_BUILD/compile-host" ] || build_die "no compiler; run build/build-compiler.sh"
cp "$CA_BUILD/ca-certs-compile" "$P/libexec/ca-certs-compile"
chmod 755 "$P/libexec/ca-certs-compile"
EPOCH="$(sh "$SHIPYARD/source-date-epoch.sh")" || build_die "no SOURCE_DATE_EPOCH to stamp the payload with"
SOURCE_DATE_EPOCH="$EPOCH"; export SOURCE_DATE_EPOCH
S="$P/share/ca-certs"
set -- "$S/ca-certificates.crt"
for f in "$S"/distrust/*.pem "$S"/blocked/*.pem; do [ ! -f "$f" ] || set -- "$@" "$f"; done
perl -e '$t = shift; utime($t, $t, @ARGV) == @ARGV or die "utime: $!\n"' "$EPOCH" "$@" \
  || build_die "could not stamp build-0's inputs"
T="$P/var/trust"; mkdir -p "$P/var"
# platform: launchd does not create the directory of a job's StandardErrorPath (var/log/ca-certs-compile.log here)
mkdir -p "$P/var/log"; chmod 755 "$P/var/log"
"$CA_BUILD/compile-host" --entries /dev/null --bundle "$S/ca-certificates.crt" \
  --distrust "$S/distrust" --blocked "$S/blocked" --out "$T" \
  --inputs-prefix "$P=/usr/local/mavergreen/ca-certs" || build_die "the compiler could not write build-0"
[ "$(readlink "$T/system/current")" = build-1 ] && [ -d "$T/system/build-1" ] \
  || build_die "the compiler's first build is not system/build-1"
mv "$T/system/build-1" "$T/system/build-0"
rm "$T/system/current"
ln -s build-0 "$T/system/current"
rm -f "$T/.lock"
mkdir -p "$ST/Library/LaunchDaemons"
cp "$MAVERICKS_ROOT/payload/Library/LaunchDaemons/dev.mavergreen.ca-certs.compile.plist" "$ST/Library/LaunchDaemons/"
chmod 644 "$ST/Library/LaunchDaemons/dev.mavergreen.ca-certs.compile.plist"
sh "$SHIPYARD/stage_product.sh" --stage "$ST" --product ca-certs \
  --name "CA Certificates for Mavericks" --version "$V" --scripts-out "$SCR" \
  --slim-host libexec/ca-certs-compile \
  --updater-app "$APP" --preinstall-hook "$MAVERICKS_ROOT/build/preinstall-hook.sh" \
  --postinstall-hook "$MAVERICKS_ROOT/build/postinstall-hook.sh"
id="$(sh "$SHIPYARD/product-name.sh" identifier ca-certs)" || build_die "ca-certs is not in shipyard's registry"
comp="$(sh "$SHIPYARD/build_component_pkg.sh" --root "$ST" --identifier "$id" --version "$V" \
  --install-location / --scripts "$SCR" --out "$CA_BUILD/ca-certs-component.pkg")"
sh "$SHIPYARD/set_install_floor.sh" --identifier "$id" --title "CA Certificates for Mavericks" \
  --component "$comp" --out "$OUT/ca-certs-$V.pkg" --require-scripts \
  --host-arch x86_64,arm64 --min-os 10.9.5 >/dev/null
cp "$D/roots.txt" "$OUT/roots.txt"
echo "package-pkg: $OUT/ca-certs-$V.pkg" >&2
