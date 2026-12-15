#!/bin/sh
# platform: macOS-only -- the hook runs ca-certs-apply, which uses BSD stat and plutil, as the 10.9 install does
# spec: build/postinstall-hook.sh
set -eu
R="$(cd "$(dirname "$0")/.." && pwd)"
. "$R/tests/lib/assert.sh"
T="$(mktemp -d "${TMPDIR:-/tmp}/capost.XXXXXX")"
trap 'rm -rf "$T"' EXIT
export SECURITY="$R/tests/fake-security/security"
# spec: payload/libexec/ca-certs-lib.sh ca_compile -- the apply compiles through the CA_CERTS_COMPILE seam,
#       and launchctl is a fake: no run here reaches this Mac's trust settings, trust outputs or launchd
. "$R/tests/lib/compile-seam.sh"
mkdir "$T/seam"; compile_seam "$T/seam"
export CA_CERTS_COMPILE="$T/seam/compile" LAUNCHCTL="$R/tests/fake-launchctl/launchctl"
JOB=dev.mavergreen.ca-certs.compile
n=0
fresh() {  # a volume with ca-certs' payload laid down, as the installer leaves it before the postinstall
  n=$((n + 1)); ROOT="$T/root$n"; SEC="$T/sec$n"
  TREE="$ROOT/usr/local/mavergreen/ca-certs"; VAR="$ROOT/usr/local/mavergreen/var/ca-certs"
  PLIST="$ROOT/Library/LaunchDaemons/$JOB.plist"
  mkdir -p "$TREE/libexec/mavergreen" "$TREE/share/ca-certs/trusted" "$TREE/share/ca-certs/distrust" \
    "$TREE/share/ca-certs/blocked" "$TREE/var" "$SEC/launchd" "$ROOT/Library/LaunchDaemons"
  cp "$R/payload/libexec/ca-certs-apply" "$R/payload/libexec/ca-certs-lib.sh" "$TREE/libexec/"
  chmod 755 "$TREE/libexec/ca-certs-apply"
  cp "$R/payload/Library/LaunchDaemons/$JOB.plist" "$PLIST"
  echo 3.130.0 > "$TREE/share/ca-certs/nss-version"
  : > "$SEC/launchd/log"
  export FAKE_SEC_STATE="$SEC" FAKE_SEC_ROOT="$ROOT" CA_CERTS_BOOTED_ROOT="$ROOT" CA_CERTS_OS_VERSION=10.9.5 \
    FAKE_COMPILE_LOG="$SEC/launchd/log" FAKE_LAUNCHCTL_STATE="$SEC/launchd"
}
# platform: shipyard's generated postinstall sets ROOT (empty for /) and runs the hook in a subshell; here ROOT
#           is always a temporary volume, never empty, so no run reaches the installed ca-certs
hook() {
  [ -n "$ROOT" ] && [ "$ROOT" != / ] || fail "refusing to run the hook on this Mac's own volume"
  env "$@" ROOT="$ROOT" sh "$R/build/postinstall-hook.sh"
}
loaded() { grep -qx "$JOB" "$SEC/launchd/loaded"; }
lc() { grep '^launchctl ' "$SEC/launchd/log" || :; }

scenario postinstall_loads_daemon_on_running_system
fresh
hook || fail "the hook failed"
loaded || fail "the compile daemon must be loaded: $(cat "$SEC/launchd/log")"
[ "$(lc)" = "launchctl list $JOB
launchctl load -w $PLIST" ] || fail "an unloaded daemon is loaded, with nothing to unload: $(lc)"
[ "$(sed -n '$p' "$SEC/launchd/log")" = "launchctl load -w $PLIST" ] || fail "the daemon loads after the apply's compile: $(cat "$SEC/launchd/log")"
grep -q '^compile ' "$SEC/launchd/log" || fail "the apply must have compiled: $(cat "$SEC/launchd/log")"

scenario "postinstall_reloads_loaded_daemon: an upgrade stops the old daemon before the apply and loads it after"
fresh
printf '%s\n' "$JOB" > "$SEC/launchd/loaded"
hook || fail "the hook failed"
loaded || fail "the compile daemon must be loaded again"
awk '{ print ($1 == "compile") ? $1 : $1 " " $2 }' "$SEC/launchd/log" > "$T/got-order"
printf 'launchctl list\nlaunchctl unload\ncompile\nlaunchctl load\n' > "$T/want-order"
cmp -s "$T/want-order" "$T/got-order" || fail "unload, then apply, then load: $(cat "$SEC/launchd/log")"

scenario "postinstall_skips_launchctl_off_booted: a disk that wasn't booted gets its outputs from RunAtLoad at its first boot"
fresh
hook CA_CERTS_BOOTED_ROOT="$T" 2>/dev/null || fail "the hook failed"
[ -z "$(lc)" ] || fail "another disk's install must not reach launchd: $(lc)"

scenario "postinstall_survives_launchctl_failure: the apply compiled already, so a failed load is one line, never a failed install"
fresh
hook FAKE_LAUNCHCTL_FAIL=load 2>"$T/err" || fail "a failed load must not fail the install: $(cat "$T/err")"
[ "$(grep -c "$JOB" "$T/err")" = 1 ] || fail "a failed load is one line naming the daemon: $(cat "$T/err")"
fresh
printf '%s\n' "$JOB" > "$SEC/launchd/loaded"
hook FAKE_LAUNCHCTL_FAIL=unload 2>"$T/err" || fail "a failed unload must not fail the install: $(cat "$T/err")"
grep -q '^compile ' "$SEC/launchd/log" || fail "the apply runs anyway: $(cat "$SEC/launchd/log")"

scenario "postinstall_fails_when_apply_fails, and still loads the daemon"
fresh
rmdir "$TREE/share/ca-certs/blocked"
if hook 2>/dev/null; then fail "a failed apply must fail the install"; fi
loaded || fail "the daemon must still be loaded: $(cat "$SEC/launchd/log")"

echo "postinstall-hook: ok"
