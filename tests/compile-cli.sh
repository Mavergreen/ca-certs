#!/bin/sh
# platform: host-agnostic -- portable mode of ca-certs-compile, built with the host cc
# spec: .superpowers/specs/2026-12-13-trust-compiler-design.md "Outputs", "Command line", "Resolution" step 6
set -eu
R="$(cd "$(dirname "$0")/.." && pwd)"
. "$R/tests/lib/assert.sh"
T="$(mktemp -d "${TMPDIR:-/tmp}/cacli.XXXXXX")"
trap 'rm -rf "$T"' EXIT
S="$R/src/compile"
FX="$R/tests/fixtures/compile"
# platform: on Darwin main.c links the Security.framework reader (production mode); elsewhere it is left out
case "$(uname -s)" in Darwin) darwin=yes ;; *) darwin=no ;; esac
set --
for f in "$S"/*.c; do
  case "$(basename "$f")" in macos_*.c) [ "$darwin" = yes ] || continue ;; esac
  set -- "$@" "$f"
done
[ "$darwin" = no ] || set -- "$@" -framework Security -framework CoreFoundation
${CC:-cc} -std=c99 -Wall -Werror -o "$T/ca-certs-compile" "$@" || fail "ca-certs-compile did not build"
B="$T/ca-certs-compile"

# Every run is bounded: a deadlocked lock fails the test instead of hanging it. The watchdog
# is started in a subshell, so it is no job of this shell's, and exits once its run is gone.
LIMIT=30
watchdog() {
  i=0
  while kill -0 "$1" 2>/dev/null; do
    i=$((i + 1))
    if [ "$i" -gt "$LIMIT" ]; then kill -9 "$1" 2>/dev/null; exit 0; fi
    sleep 1
  done
}
# bounded OUT ERR ARGS... -- runs the compiler, stdout to OUT and stderr to ERR; returns its status
bounded() {
  o="$1" e="$2"; shift 2
  "$B" "$@" >"$o" 2>"$e" &
  p=$!
  ( watchdog "$p" >/dev/null 2>&1 </dev/null & )
  rc=0; wait "$p" || rc=$?
  return "$rc"
}

# A case: entries anchoring root.der, a bundle holding root2.der, inter.der withdrawn, nothing blocked.
mkdir -p "$T/case/certs" "$T/distrust" "$T/blocked"
cp "$FX/root.der" "$FX/inter.der" "$T/case/certs/"
printf 'entry=admin certs/root.der []\n' > "$T/case/entries"
pem() { openssl x509 -inform DER -in "$1"; }
pem "$FX/root.der" > "$T/root.pem"
pem "$FX/root2.der" > "$T/bundle.pem"
pem "$FX/inter.der" > "$T/distrust/inter.pem"
fp() { openssl x509 -inform DER -in "$2" -noout -fingerprint "-$1" | sed 's/.*=//' | tr -d : | tr 'A-F' 'a-f'; }

# compile OUT [BUNDLE] [EXTRA ARGS...] -- a portable-mode run; stderr in $T/err
compile() {
  out="$1"; shift
  bundle="$T/bundle.pem"
  if [ $# -gt 0 ]; then bundle="$1"; shift; fi
  bounded "$T/stdout" "$T/err" --entries "$T/case/entries" --bundle "$bundle" \
    --distrust "$T/distrust" --blocked "$T/blocked" --out "$out" "$@"
}
mode() { ls -ld "$1" | cut -c1-10; }
complete() {
  for f in format keychain-anchors.pem bundle-anchors.pem deny inputs; do
    [ -f "$1/$f" ] || fail "$1 lacks $f"
  done
  [ "$(cat "$1/format")" = "mavergreen-trust 1" ] || fail "$1/format is wrong"
}
target() { ls -l "$1" | sed 's/.* -> //'; }

# --- writes_layout
O="$T/o1"
( umask 077; compile "$O" ) || fail "writes_layout: exit $?"
[ -L "$O/system/current" ] || fail "writes_layout: current is not a symlink"
[ "$(target "$O/system/current")" = build-1 ] || fail "writes_layout: current -> $(target "$O/system/current")"
complete "$O/system/current"
[ "$(od -c "$O/system/current/format" | head -1)" = "$(printf 'mavergreen-trust 1\n' | od -c | head -1)" ] \
  || fail "writes_layout: format is not exactly one line"
for d in "$O" "$O/system" "$O/system/build-1"; do
  [ "$(mode "$d")" = drwxr-xr-x ] || fail "writes_layout: $d is $(mode "$d")"
done
for f in "$O/.lock" "$O/system/build-1"/*; do
  [ "$(mode "$f")" = -rw-r--r-- ] || fail "writes_layout: $f is $(mode "$f")"
done
cmp -s "$O/system/current/keychain-anchors.pem" "$T/root.pem" || fail "writes_layout: keychain-anchors.pem"
cmp -s "$O/system/current/bundle-anchors.pem" "$T/bundle.pem" || fail "writes_layout: bundle-anchors.pem"
printf 'sha1 %s\nsha256 %s\n' "$(fp sha1 "$FX/inter.der")" "$(fp sha256 "$FX/inter.der")" | LC_ALL=C sort > "$T/want-deny"
cmp -s "$O/system/current/deny" "$T/want-deny" || fail "writes_layout: deny"
echo "ok writes_layout"

# --- gc_keeps_two
O="$T/o2"
for i in 1 2 3; do compile "$O" || fail "gc_keeps_two: run $i exit $?"; done
[ "$(cd "$O/system" && echo build-*)" = "build-2 build-3" ] || fail "gc_keeps_two: $(cd "$O/system" && echo build-*)"
[ "$(target "$O/system/current")" = build-3 ] || fail "gc_keeps_two: current"
echo "ok gc_keeps_two"

# --- interrupted_write_keeps_current
O="$T/o3"
compile "$O" || fail "interrupted_write_keeps_current: first run"
# A subshell: an assignment before a function call may outlive the call in POSIX sh.
rc=0; ( CA_CERTS_COMPILE_FAIL_AFTER=keychain-anchors.pem; export CA_CERTS_COMPILE_FAIL_AFTER; compile "$O" ) || rc=$?
[ "$rc" = 1 ] || fail "interrupted_write_keeps_current: hooked run exit $rc"
[ "$(target "$O/system/current")" = build-1 ] || fail "interrupted_write_keeps_current: current moved"
complete "$O/system/current"
[ -d "$O/system/build-2.tmp" ] || fail "interrupted_write_keeps_current: no leftover tmp to test"
compile "$O" || fail "interrupted_write_keeps_current: recovery run: $(cat "$T/err")"
[ "$(cd "$O/system" && echo *.tmp)" = "*.tmp" ] || fail "interrupted_write_keeps_current: tmp left"
complete "$O/system/current"
echo "ok interrupted_write_keeps_current"

# --- concurrent_compiles_serialize
O="$T/o4"
pids=""
for i in 1 2 3 4 5; do
  "$B" --entries "$T/case/entries" --bundle "$T/bundle.pem" --distrust "$T/distrust" \
    --blocked "$T/blocked" --out "$O" >"$T/c$i.out" 2>"$T/c$i.err" &
  pids="$pids $!"
done
for p in $pids; do ( watchdog "$p" >/dev/null 2>&1 </dev/null & ) done
for p in $pids; do wait "$p" || fail "concurrent_compiles_serialize: a run failed: $(cat "$T"/c*.err)"; done
[ -L "$O/system/current" ] || fail "concurrent_compiles_serialize: no current"
complete "$O/system/current"
for d in "$O/system"/build-*; do complete "$d"; done
[ "$(cd "$O/system" && echo build-*)" = "build-4 build-5" ] || fail "concurrent_compiles_serialize: $(cd "$O/system" && echo build-*)"
echo "ok concurrent_compiles_serialize"

# --- bad_bundle_one_line: malformed, certificate-free and unreadable bundles
printf -- '-----BEGIN CERTIFICATE-----\nnot*base64\n-----END CERTIFICATE-----\n' > "$T/bad.pem"
printf 'no certificates here\n' > "$T/empty.pem"
mkdir "$T/dir.pem"
for b in "$T/bad.pem" "$T/empty.pem" "$T/dir.pem"; do
  O="$T/o5-$(basename "$b")"
  compile "$O" "$b" || fail "bad_bundle_one_line: $b exit $?"
  [ "$(wc -l < "$T/err" | tr -d ' ')" = 1 ] || fail "bad_bundle_one_line: $b stderr: $(cat "$T/err")"
  grep -qF "$b" "$T/err" || fail "bad_bundle_one_line: stderr does not name $b"
  complete "$O/system/current"
  [ ! -s "$O/system/current/bundle-anchors.pem" ] || fail "bad_bundle_one_line: $b bundle-anchors.pem not empty"
  [ -s "$O/system/current/deny" ] || fail "bad_bundle_one_line: $b deny is not current"
done
echo "ok bad_bundle_one_line"

# --- missing_bundle_silent
O="$T/o6"
compile "$O" "$T/no-such-bundle.pem" || fail "missing_bundle_silent: exit $?"
[ ! -s "$T/err" ] || fail "missing_bundle_silent: stderr: $(cat "$T/err")"
[ -f "$O/system/current/bundle-anchors.pem" ] && [ ! -s "$O/system/current/bundle-anchors.pem" ] \
  || fail "missing_bundle_silent: bundle-anchors.pem"
echo "ok missing_bundle_silent"

# --- good_run_silent
O="$T/o7"
compile "$O" || fail "good_run_silent: exit $?"
[ ! -s "$T/err" ] || fail "good_run_silent: stderr: $(cat "$T/err")"
[ ! -s "$T/stdout" ] || fail "good_run_silent: stdout: $(cat "$T/stdout")"
echo "ok good_run_silent"

# --- uid_output
O="$T/o8"
compile "$O" "$T/bundle.pem" --uid 501 || fail "uid_output: exit $?"
[ -L "$O/uid/501/current" ] || fail "uid_output: no uid/501/current"
complete "$O/uid/501/current"
[ ! -e "$O/system" ] || fail "uid_output: system/ was written"
for d in "$O/uid" "$O/uid/501"; do
  [ "$(mode "$d")" = drwxr-xr-x ] || fail "uid_output: $d is $(mode "$d")"
done
echo "ok uid_output"

# --- inputs_sorted
O="$T/o9"
pem "$FX/root2.der" > "$T/blocked/b.pem"
compile "$O" || fail "inputs_sorted: exit $?"
rm "$T/blocked/b.pem"
I="$O/system/current/inputs"
LC_ALL=C sort "$I" | cmp -s - "$I" || fail "inputs_sorted: not sorted"
[ "$(wc -l < "$I" | tr -d ' ')" = 3 ] || fail "inputs_sorted: $(cat "$I")"
sz() { wc -c < "$1" | tr -d ' '; }
grep -q "^$T/bundle.pem $(sz "$T/bundle.pem") [0-9][0-9]*\$" "$I" || fail "inputs_sorted: bundle line"
grep -q "^$T/distrust/inter.pem $(sz "$T/distrust/inter.pem") [0-9][0-9]*\$" "$I" || fail "inputs_sorted: distrust line"
grep -q "^$T/blocked/b.pem " "$I" || fail "inputs_sorted: blocked line"
echo "ok inputs_sorted"

# --- usage_exits_2
O="$T/o10"
for args in "--bundle $T/bundle.pem --distrust $T/distrust --blocked $T/blocked --out $O --entries" \
            "--entries $T/case/entries --bundle $T/bundle.pem --distrust $T/distrust --blocked $T/blocked" \
            "--entries $T/case/entries --bundle $T/bundle.pem --distrust $T/distrust --blocked $T/blocked --out $O --uid x" \
            "--entries $T/case/entries --bundle $T/bundle.pem --distrust $T/distrust --blocked $T/blocked --out $O --frobnicate" \
            "--bundle $T/bundle.pem --out $O"; do
  # shellcheck disable=SC2086
  rc=0; bounded "$T/stdout" "$T/err" $args || rc=$?
  [ "$rc" = 2 ] || fail "usage_exits_2: '$args' exit $rc"
  [ -s "$T/err" ] || fail "usage_exits_2: '$args' gave no message"
done
# platform: off macOS, production mode (no --entries) is a usage error; on macOS it would read this Mac's trust
if [ "$darwin" = no ]; then
  rc=0; bounded "$T/stdout" "$T/err" --out "$O" || rc=$?
  [ "$rc" = 2 ] || fail "usage_exits_2: production mode off macOS exit $rc"
fi
[ ! -e "$O" ] || fail "usage_exits_2: wrote output"
echo "ok usage_exits_2"

# --- missing_deny_dir_fails (an empty one is fine)
O="$T/o11"
rc=0; bounded "$T/stdout" "$T/err" --entries "$T/case/entries" --bundle "$T/bundle.pem" \
  --distrust "$T/no-such-dir" --blocked "$T/blocked" --out "$O" || rc=$?
[ "$rc" = 1 ] || fail "missing_deny_dir_fails: exit $rc"
grep -qF "$T/no-such-dir" "$T/err" || fail "missing_deny_dir_fails: message: $(cat "$T/err")"
[ ! -e "$O/system/current" ] || fail "missing_deny_dir_fails: published"
echo "ok missing_deny_dir_fails"
