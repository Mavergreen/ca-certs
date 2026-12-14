# platform: macOS-only -- shipyard's generated preinstall runs this with ROOT set (empty for /), before the payload is laid down; stat -f is BSD's
# spec: tests/preinstall-hook.sh -- the compile daemon's WatchPaths cover the tree the payload replaces, so a loaded daemon
#       fired mid-install with its program gone ("Job failed to exec(3)" in the 10.9 syslog). On the running system it is
#       stopped here, if loaded; build/postinstall-hook.sh loads it again. A failure is one line, never a failed install
# spec: shipyard scripts/stage_product.sh --preinstall-hook -- ca-certs' own until a second family product ships a
#       LaunchDaemon; shipyard then lifts this stop into its generated preinstall (shipyard's ruling, 2026-12-13)
_ca_job=dev.mavergreen.ca-certs.compile
_ca_lc="${LAUNCHCTL:-/bin/launchctl}"
if [ "$(stat -f %d:%i "$ROOT/")" = "$(stat -f %d:%i "${CA_CERTS_BOOTED_ROOT:-/}")" ] \
  && "$_ca_lc" list "$_ca_job" >/dev/null 2>&1; then
  # platform: launchctl's bootout arrived in 10.10; 10.9's launchctl stops a job only by unload
  case "${CA_CERTS_OS_VERSION:-$(sw_vers -productVersion)}" in
    10.[0-9]|10.[0-9].*) set -- unload "$ROOT/Library/LaunchDaemons/$_ca_job.plist" ;;
    *) set -- bootout "system/$_ca_job" ;;
  esac
  "$_ca_lc" "$@" 2>/dev/null \
    || echo "ca-certs: could not stop $_ca_job before the install; it may fire while its files are replaced" >&2
fi
:
