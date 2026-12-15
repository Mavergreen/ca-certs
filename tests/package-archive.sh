#!/bin/sh
# platform: host-agnostic -- the real compile-host (build/build-compiler.sh) and trust data (build/build-bundle.sh); skips without them
# spec: build/package-archive.sh
set -eu
R="$(cd "$(dirname "$0")/.." && pwd)"
. "$R/tests/lib/assert.sh"
MAVERICKS_ROOT="$R"; export MAVERICKS_ROOT
. "$R/build/lib.sh"
[ -x "$CA_BUILD/compile-host" ] && [ -s "$CA_BUILD/data/roots.txt" ] \
  || { echo "package-archive: no compiler or trust data in $CA_BUILD -- skipping"; exit 77; }
T="$(mktemp -d "${TMPDIR:-/tmp}/caarch.XXXXXX")"
trap 'chmod -R u+w "$T" 2>/dev/null; rm -rf "$T"' EXIT
V=0.0.1
SOURCE_DATE_EPOCH=1700000000; export SOURCE_DATE_EPOCH
A=ca-certs-$V-macos-universal.tar.gz
mkdir "$T/one" "$T/two"
out="$(sh "$R/build/package-archive.sh" --version "$V" --out "$T/one" 2>/dev/null)" || fail "package-archive failed"
[ "$out" = "$T/one/$A" ] || fail "package-archive must print the archive path, printed: $out"
sh "$R/build/package-archive.sh" --version "$V" --out "$T/two" >/dev/null 2>&1 || fail "the second package-archive failed"

scenario archive_passes_the_checker
sh "$SHIPYARD/check-standalone-archive.sh" "$T/one/$A" > "$T/check" 2>&1 || fail "check-standalone-archive refuses the archive: $(head -5 "$T/check")"

scenario archive_has_one_top_directory
tops="$(tar -tzf "$T/one/$A" | sed 's|/.*||' | sort -u)"
[ "$tops" = "ca-certs-$V" ] || fail "the one top directory must be ca-certs-$V/, found: $tops"

scenario archive_store_resolves_under_a_spaced_symlinked_path
mkdir -p "$T/real parent/deeper"
ln -s "real parent/deeper" "$T/via"
tar -xzf "$T/one/$A" -C "$T/via"
cur="$T/via/ca-certs-$V/var/trust/system/current"
[ -h "$cur" ] && ! case "$(readlink "$cur")" in /*) true ;; *) false ;; esac \
  || fail "var/trust/system/current must be a relative link"
[ -d "$cur/" ] || fail "var/trust/system/current does not resolve to a directory"
for f in format deny keychain-anchors.pem bundle-anchors.pem inputs; do
  [ -f "$cur/$f" ] || fail "the store has no $f"
done

scenario archive_names_no_mavergreen_prefix
if grep -rI -l /usr/local/mavergreen "$T/via/ca-certs-$V" > "$T/hits" 2>&1; then
  fail "the archive's files name /usr/local/mavergreen: $(head -3 "$T/hits" | tr '\n' ' ')"
fi

scenario archive_carries_the_fixture_and_compiler
[ -f "$T/via/ca-certs-$V/share/ca-certs/mavericks-109-roots/SystemTrustSettings.plist" ] || fail "no mavericks-109-roots fixture"
[ -x "$T/via/ca-certs-$V/libexec/ca-certs-compile" ] || fail "no libexec/ca-certs-compile"
[ -d "$T/via/ca-certs-$V/var/log" ] || fail "no var/log"
[ ! -e "$T/via/ca-certs-$V/share/ca-certs/trust-cases" ] || fail "trust-cases ships in the pkg only, not in the archive"

scenario two_builds_are_byte_identical
cmp -s "$T/one/$A" "$T/two/$A" || fail "two builds of the archive differ"
echo "package-archive: ok"
