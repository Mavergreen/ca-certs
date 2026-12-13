# platform: macOS-only -- shipyard's generated postinstall runs this with ROOT set (empty for /), and only Apple's installer runs that; stat -f is BSD's
# spec: tests/postinstall-hook.sh -- the applier itself decides whether $ROOT is the running system and records
#       "keychain no" on any other volume, so its call is not inside the check below. The compile daemon is
#       the running system's alone: there it is stopped before the apply, so no compile of its own rewrites
#       the receipt while the apply does, and loaded after it, whether the apply worked or not; launchctl
#       never fails the install, the apply having compiled already. A disk that wasn't booted keeps the
#       shipped build-0 until RunAtLoad compiles at its first boot
_ca_job=dev.mavergreen.ca-certs.compile
_ca_plist="$ROOT/Library/LaunchDaemons/$_ca_job.plist"
_ca_lc="${LAUNCHCTL:-/bin/launchctl}"
_ca_booted=no
if [ "$(stat -f %d:%i "$ROOT/")" = "$(stat -f %d:%i "${CA_CERTS_BOOTED_ROOT:-/}")" ]; then _ca_booted=yes; fi
if [ "$_ca_booted" = yes ] && "$_ca_lc" list "$_ca_job" >/dev/null 2>&1; then
  "$_ca_lc" unload "$_ca_plist" 2>/dev/null || echo "ca-certs: could not stop $_ca_job before applying; it may compile while the apply runs" >&2
fi
_ca_rc=0
"$ROOT/usr/local/mavergreen/ca-certs/libexec/ca-certs-apply" --root "$ROOT/" || _ca_rc=$?
if [ "$_ca_booted" = yes ]; then
  "$_ca_lc" load -w "$_ca_plist" 2>/dev/null || echo "ca-certs: could not load $_ca_job, so trust changes are not recompiled until it is: sudo launchctl load -w $_ca_plist" >&2
fi
exit "$_ca_rc"
