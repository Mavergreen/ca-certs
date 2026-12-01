#!/bin/sh
# platform: host-agnostic -- compiler fixtures exercise the Linux orchestration without executing Mach-O
# spec: build/build-updater.sh -- Linux must build both slices with Shipyard's compiler, never /usr/bin/clang
set -eu
R="$(cd "$(dirname "$0")/.." && pwd)"
. "$R/tests/lib/assert.sh"
T="$(mktemp -d "${TMPDIR:-/tmp}/ca-updater.XXXXXX")"
trap 'rm -rf "$T"' EXIT
mkdir -p "$T/bin" "$T/shipyard/scripts" "$T/repo/build"
cp "$R/build/build-updater.sh" "$R/build/lib.sh" "$R/build/msc.sh" "$T/repo/build/"
printf '1.2.3\n' > "$T/repo/UPSTREAM_VERSION"
: > "$T/shipyard/MavericksToolchain.cmake"
: > "$T/shipyard/scripts/lib.sh"
printf '#!/bin/sh\necho ca-certs-updater.app\n' > "$T/shipyard/scripts/product-name.sh"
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
printf '%s\n' "$*" >> "$UPDATER_LOG"
case "$1" in
  -S) shift 2; [ "$1" = -B ]; mkdir -p "$2/ca-certs-updater.app" ;;
  --build) : ;;
  *) exit 1 ;;
esac
STUB
cat > "$T/shipyard/scripts/lipo-merge-tree.sh" <<'STUB'
#!/bin/sh
printf '%s\n' "$*" >> "$UPDATER_LOG"
[ "${LIPO:-}" = "$UPDATER_TOOL_ROOT/bin/llvm-lipo" ] || exit 1
[ "$1" = --a ] && [ -d "$2" ] && [ "$3" = --b ] && [ -d "$4" ]
[ "$5" = --out ] && [ "$7" = --require-archs ] && [ "$8" = 'x86_64 arm64' ]
mkdir -p "$6"
STUB
printf '#!/bin/sh\nprintf "%%s\\n" "%s"\n' "$T" > "$T/shipyard/scripts/fetch_clang22.sh"
chmod +x "$T/bin/"*
scenario "Linux configures both deployment floors and leaves compiler selection to Shipyard"
PATH="$T/bin:$PATH" SHIPYARD_SCRIPTS="$T/shipyard/scripts" MAVERICKS_ROOT="$T/repo" \
  MAVERICKS_BUILD_ROOT="$T/work" UPDATER_TOOL_ROOT="$T" UPDATER_LOG="$T/log" sh "$T/repo/build/build-updater.sh" "$T/out.app"
[ -d "$T/out.app" ] || fail 'no universal app'
grep -q -- '-DCMAKE_OSX_ARCHITECTURES=x86_64 -DCMAKE_OSX_DEPLOYMENT_TARGET=10.9' "$T/log" || fail 'missing x86_64/10.9'
grep -q -- '-DCMAKE_OSX_ARCHITECTURES=arm64 -DCMAKE_OSX_DEPLOYMENT_TARGET=11.0' "$T/log" || fail 'missing arm64/11.0'
if grep -q -- '-DCMAKE_OBJC_COMPILER=' "$T/log"; then fail 'Linux must use the pinned toolchain compiler'; fi
[ "$(grep -c '^--build ' "$T/log")" = 2 ] || fail 'must build both slices'
echo 'build-updater: ok'
