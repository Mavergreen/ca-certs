#!/bin/sh
# platform: macOS-only -- the hook compares volumes with BSD stat, as the install does
# spec: build/preinstall-hook.sh
set -eu
R="$(cd "$(dirname "$0")/.." && pwd)"
. "$R/tests/lib/assert.sh"
T="$(mktemp -d "${TMPDIR:-/tmp}/capre.XXXXXX")"
trap 'rm -rf "$T"' EXIT
export LAUNCHCTL="$R/tests/fake-launchctl/launchctl"
JOB=dev.mavergreen.ca-certs.compile
n=0
fresh() {  # a volume with the previous ca-certs installed, as the installer finds it before the preinstall
  n=$((n + 1)); ROOT="$T/root$n"; LS="$T/launchd$n"
  PLIST="$ROOT/Library/LaunchDaemons/$JOB.plist"
  mkdir -p "$ROOT/Library/LaunchDaemons" "$LS"
  cp "$R/payload/Library/LaunchDaemons/$JOB.plist" "$PLIST"
  : > "$LS/log"
  export CA_CERTS_BOOTED_ROOT="$ROOT" CA_CERTS_OS_VERSION=10.9.5 FAKE_LAUNCHCTL_STATE="$LS"
}
# platform: shipyard's generated preinstall sets ROOT (empty for /) and runs the hook in a subshell; here ROOT
#           is always a temporary volume, never empty, so no run reaches the installed ca-certs
hook() {
  [ -n "$ROOT" ] && [ "$ROOT" != / ] || fail "refusing to run the hook on this Mac's own volume"
  env "$@" ROOT="$ROOT" sh "$R/build/preinstall-hook.sh"
}
loaded() { grep -qx "$JOB" "$LS/loaded"; }
lc() { cat "$LS/log"; }

scenario "preinstall_unloads_loaded_daemon_on_10_9: an upgrade stops the daemon before its files are replaced"
fresh
printf '%s\n' "$JOB" > "$LS/loaded"
hook || fail "the hook failed"
if loaded; then fail "a loaded daemon must be stopped before the payload is laid down, or WatchPaths fires it with its program gone: $(lc)"; fi
[ "$(lc)" = "launchctl list $JOB
launchctl unload $PLIST" ] || fail "10.9 has no bootout: want list, then unload of the installed plist, got: $(lc)"

scenario "preinstall_boots_out_where_bootout_exists: 10.10 and later stop the daemon with bootout"
for v in 10.10 10.15.7 11.7 26.1; do
  fresh
  printf '%s\n' "$JOB" > "$LS/loaded"
  hook CA_CERTS_OS_VERSION="$v" || fail "$v: the hook failed"
  if loaded; then fail "$v: the daemon must be stopped: $(lc)"; fi
  [ "$(lc)" = "launchctl list $JOB
launchctl bootout system/$JOB" ] || fail "$v: want list, then bootout system/$JOB, got: $(lc)"
done

scenario "preinstall_leaves_unloaded_daemon: a first install, or a stopped daemon, gets only the list"
fresh
hook || fail "the hook failed"
[ "$(lc)" = "launchctl list $JOB" ] || fail "a daemon that isn't loaded isn't stopped: $(lc)"

scenario "preinstall_skips_launchctl_off_booted: another disk's install never reaches this system's launchd"
fresh
printf '%s\n' "$JOB" > "$LS/loaded"
hook CA_CERTS_BOOTED_ROOT="$T" || fail "the hook failed"
[ ! -s "$LS/log" ] || fail "another disk's install must not reach launchd: $(lc)"
loaded || fail "the running system's daemon must stay loaded"

scenario "preinstall_survives_launchctl_failure: a failed stop is one line, never a failed install"
for v in 10.9.5 11.7; do
  fresh
  printf '%s\n' "$JOB" > "$LS/loaded"
  case "$v" in 10.*) sub=unload ;; *) sub=bootout ;; esac
  hook CA_CERTS_OS_VERSION="$v" FAKE_LAUNCHCTL_FAIL="$sub" 2>"$T/err" || fail "$v: a failed $sub must not fail the install: $(cat "$T/err")"
  [ "$(grep -c "$JOB" "$T/err")" = 1 ] || fail "$v: a failed $sub is one line naming the daemon: $(cat "$T/err")"
done

echo "preinstall-hook: ok"
