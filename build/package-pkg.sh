#!/bin/sh
# platform: host-agnostic -- Shipyard stages and packages with Stevedore
#   usage: package-pkg.sh --version V --archive FILE --updater APP --out DIR
#          Derives the pkg from FILE, the standalone archive build/package-archive.sh made, with
#          shipyard's stage_pkg_from_archive.sh: the archive's tree, its seed build-0 included but not its
#          system/current link (the postinstall makes that on a fresh install), plus what only
#          the pkg carries (the applier, its library, the uninstall hook, the contract bundle at
#          etc/openssl/certs/ and the compile LaunchDaemon). Lets shipyard write the install scripts and
#          manifest, and builds DIR/ca-certs-V.pkg with the family's install floor. Copies roots.txt to
#          DIR for the release notes of the next release. Its preinstall stops the compile daemon
#          (build/preinstall-hook.sh); its postinstall applies and loads it again.
# spec: tests/package-pkg.sh
set -eu
. "$(cd "$(dirname "$0")" && pwd)/lib.sh"
V=""; APP=""; OUT=""; ARCH=""
while [ $# -gt 0 ]; do
  case "$1" in
    --version) V="$2"; shift 2 ;;
    --archive) ARCH="$2"; shift 2 ;;
    --updater) APP="${2%/}"; shift 2 ;;
    --out) OUT="${2%/}"; shift 2 ;;
    *) build_die "unknown option $1" ;;
  esac
done
[ -n "$V" ] && [ -f "$ARCH" ] && [ -d "$APP" ] && [ -n "$OUT" ] || build_die "need --version, --archive FILE, --updater APP and --out"
D="${CA_BUILD:?}/data"
[ -s "$D/ca-certificates.crt" ] || build_die "no trust data; run build/build-bundle.sh"
ST="$CA_BUILD/stage"; SCR="$CA_BUILD/scripts"
rm -rf "$ST" "$SCR"
mkdir -p "$ST" "$OUT"
sh "$SHIPYARD/stage_pkg_from_archive.sh" --repo "$MAVERICKS_ROOT" \
  --pkg-only "$MAVERICKS_ROOT/trust-cases=share/ca-certs/trust-cases" \
  --pkg-only "$MAVERICKS_ROOT/payload/libexec/ca-certs-apply=libexec/ca-certs-apply" \
  --pkg-only "$MAVERICKS_ROOT/payload/libexec/ca-certs-lib.sh=libexec/ca-certs-lib.sh" \
  --pkg-only "$MAVERICKS_ROOT/payload/libexec/mavergreen/pre-uninstall=libexec/mavergreen/pre-uninstall" \
  --pkg-only "$D/ca-certificates.crt=etc/openssl/certs/ca-certificates.crt" \
  "$ARCH" "$MAVERICKS_ROOT/packaging/ca-certs.standalone-bundled" "$ST" \
  || build_die "could not derive the pkg tree from $ARCH"
P="$ST/usr/local/mavergreen/ca-certs"
# spec: tests/package-pkg.sh pkg_has_build0 -- the pkg carries the seed build-0 but not the archive's
#       system/current: Installer would lay that link over an upgrade's installed current. The
#       postinstall points current at build-0 only where none exists (build/postinstall-hook.sh)
[ "$(readlink "$P/var/trust/system/current" 2>/dev/null)" = build-0 ] && [ -d "$P/var/trust/system/build-0" ] \
  || build_die "the archive's var/trust/system must hold build-0 and current -> build-0"
rm "$P/var/trust/system/current" || build_die "could not leave system/current out of the pkg"
chmod 755 "$P/libexec/ca-certs-apply" "$P/libexec/mavergreen/pre-uninstall"
chmod 644 "$P/libexec/ca-certs-lib.sh" "$P/etc/openssl/certs/ca-certificates.crt"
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
