#!/bin/sh
# platform: host-agnostic -- compiler fixtures exercise the Linux orchestration without executing Mach-O
# spec: build/build-compiler.sh -- Linux builds both slices with Shipyard's compiler, never one it names itself
set -eu
R="$(cd "$(dirname "$0")/.." && pwd)"
. "$R/tests/lib/assert.sh"
T="$(mktemp -d "${TMPDIR:-/tmp}/ca-compiler.XXXXXX")"
trap 'rm -rf "$T"' EXIT
mkdir -p "$T/bin" "$T/shipyard/scripts" "$T/repo/build" "$T/repo/src/compile"
cp "$R/build/build-compiler.sh" "$R/build/lib.sh" "$R/build/msc.sh" "$T/repo/build/"
: > "$T/repo/src/compile/core.c"; : > "$T/repo/src/compile/macos_sec.c"
printf '1.2.3\n' > "$T/repo/UPSTREAM_VERSION"
: > "$T/shipyard/MavericksToolchain.cmake"
: > "$T/shipyard/scripts/lib.sh"
cat > "$T/bin/uname" <<'STUB'
#!/bin/sh
echo Linux
STUB
cat > "$T/bin/sw_vers" <<'STUB'
#!/bin/sh
echo 'must not call sw_vers on Linux' >&2
exit 1
STUB
cat > "$T/bin/shipyard-cmake" <<'STUB'
#!/bin/sh
printf '%s\n' "$*" >> "$COMPILER_LOG"
case "$1" in
  -S) mkdir -p "$4" ;;
  --build) [ "$3" = --target ] && [ "$4" = ca-certs-compile ] || exit 1; : > "$2/ca-certs-compile" ;;
  *) exit 1 ;;
esac
STUB
mkdir -p "$T/clang/bin"
cat > "$T/clang/bin/llvm-lipo" <<'STUB'
#!/bin/sh
printf 'lipo %s\n' "$*" >> "$COMPILER_LOG"
[ "$1" = -create ] && [ -f "$2" ] && [ -f "$3" ] && [ "$4" = -output ] || exit 1
: > "$5"
STUB
cat > "$T/bin/host-cc" <<'STUB'
#!/bin/sh
printf 'hostcc %s\n' "$*" >> "$COMPILER_LOG"
while [ $# -gt 0 ]; do [ "$1" = -o ] && { : > "$2"; chmod +x "$2"; exit 0; }; shift; done
exit 1
STUB
printf '#!/bin/sh\nprintf "%%s\\n" "%s"\n' "$T/clang" > "$T/shipyard/scripts/fetch_clang22.sh"
chmod +x "$T/bin/"* "$T/clang/bin/"*
scenario "Linux configures both deployment floors, leaves compiler selection to Shipyard, and merges with clang22's lipo"
out="$(PATH="$T/bin:$PATH" SHIPYARD_SCRIPTS="$T/shipyard/scripts" MAVERICKS_ROOT="$T/repo" HOST_CC="$T/bin/host-cc" \
  MAVERICKS_BUILD_ROOT="$T/work" COMPILER_LOG="$T/log" sh "$T/repo/build/build-compiler.sh")" || fail "build-compiler.sh failed: $(cat "$T/log")"
[ "$out" = "$T/work/repo/ca-certs-compile" ] || fail "must print the merged compiler's path, printed: $out"
[ -x "$out" ] || fail 'no executable merged compiler'
[ -x "$T/work/repo/compile-host" ] || fail 'no compile-host for packaging to run'
grep -q -- '-DCMAKE_OSX_ARCHITECTURES=x86_64 -DCMAKE_OSX_DEPLOYMENT_TARGET=10.9' "$T/log" || fail 'missing x86_64/10.9'
grep -q -- '-DCMAKE_OSX_ARCHITECTURES=arm64 -DCMAKE_OSX_DEPLOYMENT_TARGET=11.0' "$T/log" || fail 'missing arm64/11.0'
if grep -q -- '-DCMAKE_[A-Z]*_COMPILER=' "$T/log"; then fail 'Linux must use the pinned toolchain compiler'; fi
[ "$(grep -c '^--build ' "$T/log")" = 2 ] || fail 'must build both slices'
grep -q '^lipo -create ' "$T/log" || fail 'must merge the slices with clang22 llvm-lipo'
grep '^hostcc ' "$T/log" | grep -q 'core\.c' || fail 'compile-host must build the portable core'
if grep '^hostcc ' "$T/log" | grep -q 'macos_'; then fail 'compile-host must leave out the macOS-only reader, which needs Security.framework'; fi
scenario "on a Mac, a failing cc-env.sh fails the slice before CMake runs, though its output would set CC"
mkdir -p "$T/mac/bin"
cp "$T/bin/shipyard-cmake" "$T/mac/bin/"
printf '#!/bin/sh\necho Darwin\n' > "$T/mac/bin/uname"
printf '#!/bin/sh\necho 10.9.5\n' > "$T/mac/bin/sw_vers"
printf '#!/bin/sh\necho "CC=/stand-in/clang; export CC"\nexit 3\n' > "$T/shipyard/scripts/cc-env.sh"
chmod +x "$T/mac/bin/"*
: > "$T/maclog"
rc=0; PATH="$T/mac/bin:$PATH" SHIPYARD_SCRIPTS="$T/shipyard/scripts" MAVERICKS_ROOT="$T/repo" \
  MAVERICKS_BUILD_ROOT="$T/macwork" COMPILER_LOG="$T/maclog" sh "$T/repo/build/build-compiler.sh" >/dev/null 2>"$T/macerr" || rc=$?
[ "$rc" != 0 ] || fail "build-compiler.sh must fail when cc-env.sh does"
[ ! -s "$T/maclog" ] || fail "CMake must not run after cc-env.sh failed: $(cat "$T/maclog")"
echo 'build-compiler: ok'
