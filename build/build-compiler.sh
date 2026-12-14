#!/bin/sh
# platform: host-agnostic -- Shipyard cross-compiles both slices on Linux
#   usage: build-compiler.sh
#          Builds ca-certs-compile with Shipyard's pinned clang22: x86_64 for 10.9 and, on Linux or a
#          modern Mac, arm64 for 11.0, merged into $CA_BUILD/ca-certs-compile, whose path it prints.
#          A 10.9 host builds the x86_64 slice alone; releases require both. Also leaves
#          $CA_BUILD/compile-host, a compiler this host runs, which packaging uses in portable mode:
#          on Linux the portable core built with the host's cc, on a Mac the binary just built.
# spec: tests/package-pkg.sh pkg_has_compiler_universal
set -eu
. "$(cd "$(dirname "$0")" && pwd)/lib.sh"
SC="$(command -v shipyard-cmake || echo /usr/local/mavergreen/bin/shipyard-cmake)"
tc="$SHIPYARD/../MavericksToolchain.cmake"
[ -f "$tc" ] || build_die "no MavericksToolchain.cmake beside $SHIPYARD"
[ -f "$MAVERICKS_ROOT/UPSTREAM_VERSION" ] || build_die "UPSTREAM_VERSION is missing; run build/derive-upstream-version.sh first"
universal=yes
host=""
case "$(uname -s)" in
  Darwin)
    host=darwin
    # platform: guarded macOS-only call -- this Darwin branch alone asks sw_vers; 10.9 cannot build arm64
    major="$(sw_vers -productVersion | cut -d. -f1)"
    [ "$major" -ge 11 ] || universal=no ;;
  Linux)
    host=linux
    # platform: Shipyard selects its pinned cross compiler and SDK per slice; its Mach-O
    #           tools need an explicit path for the merge outside CMake.
    cl="$(sh "$SHIPYARD/fetch_clang22.sh" "$SHIPYARD/../components/clang22")"
    LIPO="$cl/bin/llvm-lipo" ;;
  *) build_die "compiler builds require Linux or macOS" ;;
esac
slices="x86_64:10.9"; [ "$universal" = no ] || slices="x86_64:10.9 arm64:11.0"
for s in $slices; do
  a="${s%%:*}"; floor="${s#*:}"
  (
    if [ "$host" = darwin ]; then
      # platform: off Linux the toolchain file names no compiler, so cc-env.sh's CC (clang22) does
      env="$(sh "$SHIPYARD/cc-env.sh" --sh --arch "$a")" || exit 1
      eval "$env" || exit 1
      [ -n "${CC:-}" ] || exit 1
      OBJC="$CC"; export OBJC
    fi
    "$SC" -S "$MAVERICKS_ROOT" -B "$CA_BUILD/compiler-$a" -DCMAKE_OSX_ARCHITECTURES="$a" \
      -DCMAKE_OSX_DEPLOYMENT_TARGET="$floor" -DCMAKE_TOOLCHAIN_FILE="$tc" >&2 || exit 1
    "$SC" --build "$CA_BUILD/compiler-$a" --target ca-certs-compile >&2 || exit 1
  ) || build_die "the $a slice did not build"
done
out="$CA_BUILD/ca-certs-compile"
rm -f "$out" "$CA_BUILD/compile-host"
if [ "$universal" = yes ]; then
  if [ -z "${LIPO:-}" ]; then
    lenv="$(sh "$SHIPYARD/cc-env.sh" --arch x86_64)" || build_die "cc-env.sh failed"
    LIPO="$(printf '%s\n' "$lenv" | sed -n 's/^LIPO=//p')"
  fi
  [ -n "$LIPO" ] || build_die "no lipo to merge the slices"
  "$LIPO" -create "$CA_BUILD/compiler-x86_64/ca-certs-compile" "$CA_BUILD/compiler-arm64/ca-certs-compile" -output "$out" \
    || build_die "could not merge the slices"
else
  cp "$CA_BUILD/compiler-x86_64/ca-certs-compile" "$out"
fi
chmod 755 "$out"
if [ "$host" = linux ]; then
  set --
  for f in "$MAVERICKS_ROOT"/src/compile/*.c; do
    case "${f##*/}" in macos_*.c) continue ;; esac
    set -- "$@" "$f"
  done
  "${HOST_CC:-cc}" -std=c99 -Wall -Werror -o "$CA_BUILD/compile-host" "$@" || build_die "the host compiler did not build"
else
  cp "$out" "$CA_BUILD/compile-host"
fi
printf '%s\n' "$out"
