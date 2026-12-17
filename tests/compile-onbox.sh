#!/bin/sh
# platform: macOS-only -- reads this Mac's trust settings; run as root on the 10.9 VM and the booked macOS runners
# spec: src/compile/macos_sec.c, src/compile/userplist.c, src/compile/resolve.c, src/compile/write.c -- production mode held against Security.framework on a real Mac
# platform: 10.9's ocspd writes a user-domain trust setting only once authd grants com.apple.trust-settings.user, whose
#           default rule (/System/Library/Security/authorization.plist) is entitled-session-owner-or-authenticate-session-owner:
#           over ssh, with no GUI session, it is denied ("no user interaction was possible")
#   usage: CA_CERTS_ONBOX=1 compile-onbox.sh
#          Builds ca-certs-compile with the host cc (or uses $CA_CERTS_COMPILE) and runs its production
#          mode against this Mac's trust settings, with a temporary tree standing in for the installed
#          one (CA_CERTS_TREE). On 10.9 it adds, then removes, an admin Deny of a throwaway root, and
#          a Deny and a TrustRoot in the test user's (CA_CERTS_ONBOX_USER, else SUDO_USER) user domain.
#          Before 11 it also builds tests/compile/onbox_user_dump.c with the host cc, or copies
#          $CA_CERTS_ONBOX_USER_DUMP, one built elsewhere for a Mac with no cc (the 10.9 VM).
#          CA_CERTS_ONBOX_AUTHDB=1, for a disposable machine only (the 10.9 VM, which sets it): on 10.9,
#          saves the authorization right com.apple.trust-settings.user with `security authorizationdb
#          read`, sets it to allow so the user-domain settings can be added and removed without a GUI
#          session, and writes the saved definition back on exit, however the test ends. It fails if
#          the right then reads back other than it was saved (created, modified and version aside, the
#          bookkeeping authd itself rewrites). It also seeds the user's settings into a throwaway keychain,
#          created empty-passworded and unlocked in the test's directory and put first on the test user's
#          search list, which it saves first; on exit it deletes the keychain, writes the saved list
#          back, and fails unless the list then reads exactly as saved. Unset, neither is touched.
set -eu
[ "${CA_CERTS_ONBOX:-}" = 1 ] || { echo "SKIP compile-onbox: set CA_CERTS_ONBOX=1 on a Mac whose trust settings it may change"; exit 77; }
R="$(cd "$(dirname "$0")/.." && pwd)"
. "$R/tests/lib/assert.sh"
. "$R/tests/lib/ssl-denied.sh"
. "$R/tests/lib/keychain-state.sh"
T="$(mktemp -d "${TMPDIR:-/tmp}/caonbox-compile.XXXXXX")"
added=no
user_added=""   # the user-domain test certificates added for $TU, as "PEM SHA1" lines
AUTH_RIGHT=com.apple.trust-settings.user
authdb_granted=no
UKC=""          # the throwaway keychain the user-domain test certificates go into, when CA_CERTS_ONBOX_AUTHDB=1
kc_made=no
kc_listed=no
authdb_norm() {  # $1=a saved `authorizationdb read`: its XML, less authd's own bookkeeping keys
  cp "$1" "$1.norm"
  for k in created modified version; do /usr/libexec/PlistBuddy -c "Delete :$k" "$1.norm" >/dev/null 2>&1 || :; done
  plutil -convert xml1 -o - "$1.norm"
}
authdb_diag() {  # the right's current definition, for a failure message
  printf ' -- authorization right %s now reads: %s' "$AUTH_RIGHT" "$(security authorizationdb read "$AUTH_RIGHT" 2>&1 | tr '\n' ' ')"
}
# platform: a user-domain trust change can wait for an authorization nobody can give (a CI run on macOS 26 hung so); bounded SECONDS CMD... kills CMD after SECONDS, so the test fails instead
bounded() { s="$1"; shift; perl -e 'alarm shift; exec @ARGV or die "exec: $!"' "$s" "$@"; }
as_tu() { bounded 60 sudo -H -u "$TU" "$@"; }
kc_read() {  # list|default OUT: $TU's search list or default keychain, parsed into OUT; 1 (the raw answer in OUT.raw) when unreadable
  _st=0
  if [ "$1" = list ]; then
    as_tu security list-keychains -d user > "$2.raw" 2>&1 || _st=$?
    kc_list_parse "$_st" "$2.raw" > "$2"
  else
    as_tu security default-keychain -d user > "$2.raw" 2>&1 || _st=$?
    kc_default_parse "$_st" "$2.raw" > "$2"
  fi
}
cleanup() {
  st=$?
  trap '' HUP INT TERM
  if [ "$added" = yes ]; then
    security remove-trusted-cert -d "$T/test.pem" || echo "compile-onbox: could not remove the test root's admin deny" >&2
    security delete-certificate -Z "$TESTSHA1" /Library/Keychains/System.keychain >/dev/null 2>&1 || :
    added=no
  fi
  if [ -n "$user_added" ]; then
    printf '%s\n' "$user_added" | while read -r pem sha; do
      [ -n "$pem" ] || continue
      bounded 60 sudo -H -u "$TU" security remove-trusted-cert "$pem" \
        || echo "compile-onbox: could not remove $TU's user-domain setting for $pem" >&2
      bounded 60 sudo -H -u "$TU" security delete-certificate -Z "$sha" >/dev/null 2>&1 || :
    done
    user_added=""
  fi
  if [ "$kc_made" = yes ] && [ -e "$UKC" ]; then
    if bounded 60 sudo -H -u "$TU" security delete-keychain "$UKC"; then kc_made=no
    else echo "FAIL: compile-onbox: could not delete the throwaway keychain $UKC" >&2; st=1
    fi
  fi
  if [ "$kc_listed" = yes ]; then
    if ! kc_set_list as_tu "$T/kc-list-paths"; then
      printf 'FAIL: compile-onbox: could not restore the keychain search list of %s; it was:\n%s\n' "$TU" "$(cat "$T/kc-list-paths")" >&2
      st=1
    elif ! kc_read list "$T/kc-list-after" || ! diff "$T/kc-list-paths" "$T/kc-list-after" >&2; then
      printf 'FAIL: compile-onbox: the keychain search list of %s does not read back as it was saved before the run (diff above, if any); saved:\n%s\nnow:\n%s\n' \
        "$TU" "$(cat "$T/kc-list-paths")" "$(cat "$T/kc-list-after.raw")" >&2
      st=1
    else
      kc_listed=no
    fi
    # platform: on Mac OS X 10.9, a keychain created for a user with no default keychain becomes the default (Security StorageManager::created), so a saved "none" must be put back too
    if ! kc_read default "$T/kc-default-after"; then
      printf 'FAIL: compile-onbox: could not read the default keychain of %s: %s\n' "$TU" "$(cat "$T/kc-default-after.raw")" >&2
      st=1
    elif ! cmp -s "$T/kc-default-before" "$T/kc-default-after" \
      && { ! kc_set_default as_tu "$(cat "$T/kc-default-before")" || ! kc_read default "$T/kc-default-after" \
           || ! cmp -s "$T/kc-default-before" "$T/kc-default-after"; }; then
      printf 'FAIL: compile-onbox: the default keychain of %s does not read back as it was saved before the run; saved: %s; now: %s\n' \
        "$TU" "$(grep . "$T/kc-default-before" || echo none)" "$(cat "$T/kc-default-after.raw")" >&2
      st=1
    fi
  fi
  if [ "$authdb_granted" = yes ]; then
    if ! security authorizationdb write "$AUTH_RIGHT" < "$T/authdb-before.plist"; then
      printf 'FAIL: compile-onbox: could not restore the authorization right %s; its saved definition was:\n%s\n' "$AUTH_RIGHT" "$(cat "$T/authdb-before.plist")" >&2
      st=1
    elif ! security authorizationdb read "$AUTH_RIGHT" > "$T/authdb-after.plist" 2>/dev/null \
      || ! authdb_norm "$T/authdb-before.plist" > "$T/authdb-before.xml" \
      || ! authdb_norm "$T/authdb-after.plist" > "$T/authdb-after.xml" \
      || ! diff "$T/authdb-before.xml" "$T/authdb-after.xml" >&2; then
      printf 'FAIL: compile-onbox: the authorization right %s does not read back as it was saved before the run (diff above, if any); saved:\n%s\n' "$AUTH_RIGHT" "$(cat "$T/authdb-before.plist")" >&2
      st=1
    else
      authdb_granted=no
    fi
  fi
  rm -rf "$T"
  exit "$st"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

B="${CA_CERTS_COMPILE:-}"
if [ -z "$B" ]; then
  B="$T/ca-certs-compile"
  ${CC:-cc} -std=c99 -Wall -Werror -o "$B" "$R"/src/compile/*.c -framework Security -framework CoreFoundation \
    || fail "ca-certs-compile did not build"
fi

scenario "setup: a stand-in installed tree: a bundle of one fixture root, one fixture withdrawn, nothing blocked"
FX="$R/tests/fixtures/compile"
TREE="$T/tree"
mkdir -p "$TREE/share/ca-certs/distrust" "$TREE/share/ca-certs/blocked"
openssl x509 -inform DER -in "$FX/root2.der" > "$TREE/share/ca-certs/ca-certificates.crt"
openssl x509 -inform DER -in "$FX/inter.der" > "$TREE/share/ca-certs/distrust/inter.pem"
OUT="$T/out"

compile() {
  CA_CERTS_TREE="$TREE" CA_CERTS_COMPILE_DEBUG=1 "$B" --out "$OUT" 2> "$T/err" || { cat "$T/err" >&2; fail "production mode failed"; }
  # platform: grep -v exits 0 when it printed lines, 1 when it printed none, and above 1 on its own failure
  rc=0; grep -v '^admin \|^ca-certs-compile: debug: ' "$T/err" >&2 || rc=$?
  case "$rc" in
    0) fail "production mode wrote unexpected stderr (above)" ;;
    1) ;;
    *) fail "could not check production mode's stderr (grep exit $rc)" ;;
  esac
}
admin_xml() {
  rm -f "$T/admin.plist"
  if security trust-settings-export -d "$T/admin.plist" >/dev/null 2>&1; then
    plutil -convert xml1 -o - "$T/admin.plist"
  fi
}

# spec: src/compile/macos_sec.c sec_admin_export -- since the admin domain is read through its external representation, the debug lines cover every one of the export's entries, whether or not its certificate is in a keychain: every SHA-1, and whether it is TLS-denied by tests/lib/ssl-denied.sh's rules (the shell's own, kept apart from the compiler).
scenario "admin_matches_security: the reader's admin results agree with all of trust-settings-export and today's shell rules"
compile
admin_xml > "$T/admin.xml"
grep -o '<key>[0-9A-F]\{40\}</key>' "$T/admin.xml" | sed 's/<key>//; s/<\/key>//' | tr 'A-F' 'a-f' | LC_ALL=C sort > "$T/want-certs"
ssl_denied_in_xml < "$T/admin.xml" | tr 'A-F' 'a-f' | LC_ALL=C sort > "$T/want-denied"
sed -n 's/^admin \([0-9a-f]\{40\}\) [0-9]*$/\1/p' "$T/err" | LC_ALL=C sort > "$T/got-certs"
sed -n 's/^admin \([0-9a-f]\{40\}\) 3$/\1/p' "$T/err" | LC_ALL=C sort > "$T/got-denied"
diff "$T/want-certs" "$T/got-certs" >&2 || fail "the reader's admin certificates are not trust-settings-export's (diff above)"
diff "$T/want-denied" "$T/got-denied" >&2 || fail "the reader's admin TLS denies are not ssl_denied_in_xml's (diff above)"
echo "    $(wc -l < "$T/got-certs" | tr -d ' ') admin certificates, $(wc -l < "$T/got-denied" | tr -d ' ') denied for TLS"

scenario "system_output_has_apple_roots: keychain-anchors.pem holds the system roots"
n="$(grep -c 'BEGIN CERTIFICATE' "$OUT/system/current/keychain-anchors.pem" || :)"
[ "${n:-0}" -ge 100 ] || fail "keychain-anchors.pem holds ${n:-0} certificates, expected at least 100"
expected=2
if grep -q '^host ' "$OUT/system/current/deny"; then expected=3; fi
grep -qx "mavergreen-trust $expected" "$OUT/system/current/format" || fail "expected trust format $expected"
grep -q '^/Library/Keychains/System.keychain ' "$OUT/system/current/inputs" || fail "inputs lacks the System keychain"
grep -q '^/System/Library/Keychains/' "$OUT/system/current/inputs" || fail "inputs lacks /System/Library/Keychains"
grep -q "^$TREE/share/ca-certs/ca-certificates.crt " "$OUT/system/current/inputs" || fail "inputs lacks the bundle"

case "$(sw_vers -productVersion)" in
10.9|10.9.*)
  scenario "never_trust_reaches_deny: an admin Deny for SSL of a test root lands in deny"
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "$T/key.pem" -out "$T/test.pem" -days 2 \
    -subj "/CN=ca-certs-compile onbox test $$" >/dev/null 2>&1 || fail "could not make a test root"
  TESTSHA1="$(openssl x509 -in "$T/test.pem" -noout -fingerprint -sha1 | sed 's/.*=//' | tr -d :)"
  sha256="$(openssl x509 -in "$T/test.pem" -outform DER | openssl dgst -sha256 | sed 's/.*= *//; s/.* //' | tr 'A-F' 'a-f')"
  added=yes
  security add-trusted-cert -d -r deny -p ssl -s localhost -k /Library/Keychains/System.keychain "$T/test.pem" \
    || fail "could not set the localhost Deny"
  compile
  grep -qx 'mavergreen-trust 3' "$OUT/system/current/format" || fail "scoped store needs format 3"
  grep -qx "host localhost sha256 $sha256" "$OUT/system/current/deny" || fail "missing localhost Deny"
  if grep -qx "sha256 $sha256" "$OUT/system/current/deny"; then fail "localhost Deny became global"; fi
  security remove-trusted-cert -d "$T/test.pem" || fail "could not remove the localhost Deny"
  security add-trusted-cert -d -r deny -p ssl -k /Library/Keychains/System.keychain "$T/test.pem" \
    || fail "could not add the test root's admin deny"
  compile
  grep -qx "sha256 $sha256" "$OUT/system/current/deny" || fail "deny lacks the test root's sha256 $sha256"
  grep -qx "admin $(echo "$TESTSHA1" | tr 'A-F' 'a-f') 3" "$T/err" || fail "the reader did not see the test root's Deny"
  security remove-trusted-cert -d "$T/test.pem" || fail "could not remove the test root's admin deny"
  security delete-certificate -Z "$TESTSHA1" /Library/Keychains/System.keychain >/dev/null 2>&1 || :
  added=no
  compile
  if grep -qx "sha256 $sha256" "$OUT/system/current/deny"; then fail "deny keeps the test root after its setting was removed"; fi
  ;;
*) echo "    never_trust_reaches_deny: 10.9 only -- skipped on $(sw_vers -productVersion)" ;;
esac
# spec: src/compile/userplist.c -- the user domain is read from the user's plist as root, not through Security.framework; here it is held against SecTrustSettingsCopyTrustSettings run as that user. The test user is CA_CERTS_ONBOX_USER, else the user sudo ran this for.
scenario "user_matches_security: root's plist path agrees with Security.framework run as the user"
if [ "$(uname -r | cut -d. -f1)" -ge 20 ]; then
  echo "SKIP user_matches_security: macOS 11 and later get no per-user outputs"
else
  TU="${CA_CERTS_ONBOX_USER:-${SUDO_USER:-}}"
  [ -n "$TU" ] && [ "$TU" != root ] || fail "user_matches_security: set CA_CERTS_ONBOX_USER (or run under sudo) to name a test user"
  tuid="$(id -u "$TU")" || fail "user_matches_security: no user $TU"
  # spec: .github/workflows/release.yml on-mavericks -- the 10.9 guest is promised no cc (mavericks-vm lists no Command Line Tools), so CI cross-builds the helper on Linux and passes it in
  if [ -n "${CA_CERTS_ONBOX_USER_DUMP:-}" ]; then
    cp "$CA_CERTS_ONBOX_USER_DUMP" "$T/onbox_user_dump" || fail "could not copy $CA_CERTS_ONBOX_USER_DUMP"
  else
    ${CC:-cc} -std=c99 -Wall -Werror -o "$T/onbox_user_dump" "$R/tests/compile/onbox_user_dump.c" \
      -framework Security -framework CoreFoundation || fail "onbox_user_dump did not build"
  fi
  chmod 755 "$T" "$T/onbox_user_dump"   # mktemp -d made $T 0700; the test user runs the helper from it
  user_diag() {  # what Security sees for $TU, after a user_matches_security failure; a real user's keychains and trust stay out of the log
    [ "${CA_CERTS_ONBOX_AUTHDB:-}" = 1 ] || { echo "--- no diagnostics for $TU: only a disposable machine (CA_CERTS_ONBOX_AUTHDB=1) prints them" >&2; return 0; }
    echo "--- onbox_user_dump's stderr:" >&2; head -c 20000 "$T/user-dump.err" >&2 2>/dev/null || :
    echo "--- the keychain search list of $TU:" >&2
    { bounded 60 sudo -H -u "$TU" security list-keychains -d user 2>&1 || :; } | head -c 20000 >&2
    echo "--- the default keychain of $TU:" >&2
    { bounded 60 sudo -H -u "$TU" security default-keychain -d user 2>&1 || :; } | head -c 20000 >&2
    echo "--- the user-domain trust settings of $TU:" >&2
    { bounded 60 sudo -H -u "$TU" security dump-trust-settings 2>&1 || :; } | head -c 20000 >&2
  }
  ufail() { user_diag; fail "$@"; }
  want=""
  case "$(sw_vers -productVersion)" in
  10.9|10.9.*)
    if [ "${CA_CERTS_ONBOX_AUTHDB:-}" = 1 ]; then
      security authorizationdb read "$AUTH_RIGHT" > "$T/authdb-before.plist" 2>/dev/null && [ -s "$T/authdb-before.plist" ] \
        || fail "user_matches_security: could not save the authorization right $AUTH_RIGHT before changing it$(authdb_diag)"
      authdb_granted=yes
      security authorizationdb write "$AUTH_RIGHT" allow \
        || fail "user_matches_security: could not set the authorization right $AUTH_RIGHT to allow$(authdb_diag)"
      kc_read list "$T/kc-list-paths" \
        || ufail "user_matches_security: could not read the keychain search list of $TU: $(cat "$T/kc-list-paths.raw")"
      kc_read default "$T/kc-default-before" \
        || ufail "user_matches_security: could not read the default keychain of $TU: $(cat "$T/kc-default-before.raw")"
      echo "    keychain: $TU's default keychain before: $(cat "$T/kc-default-before" | grep . || echo none)"
      mkdir "$T/kc" && chown "$TU" "$T/kc" || fail "user_matches_security: could not make a directory $TU owns in $T"
      UKC="$T/kc/ca-certs-onbox.keychain"
      kc_made=yes
      bounded 60 sudo -H -u "$TU" security create-keychain -p '' "$UKC" \
        && bounded 60 sudo -H -u "$TU" security unlock-keychain -p '' "$UKC" \
        && bounded 60 sudo -H -u "$TU" security set-keychain-settings "$UKC" \
        || ufail "user_matches_security: could not create and unlock the throwaway keychain $UKC"
      set -- "$UKC"
      while IFS= read -r k; do set -- "$@" "$k"; done < "$T/kc-list-paths"
      kc_listed=yes
      bounded 60 sudo -H -u "$TU" security list-keychains -d user -s "$@" \
        || ufail "user_matches_security: could not put $UKC on the keychain search list of $TU"
      echo "    keychain: seeding into the throwaway $UKC, first on the search list of $TU (before: $(tr '\n' ' ' < "$T/kc-list-paths"))"
    else
      echo "    keychain: seeding into the default keychain of $TU"
    fi
    # spec: tests/compile-onbox.sh user_matches_security -- two known settings, so the comparison can't pass on nothing: a Deny (SSL) on one test root and a TrustRoot on another, both self-signed, in $TU's user domain. cleanup removes them.
    for kind in deny trust; do
      openssl req -x509 -newkey rsa:2048 -nodes -keyout "$T/u-$kind.key" -out "$T/u-$kind.pem" -days 2 \
        -subj "/CN=ca-certs-compile onbox user $kind $$" >/dev/null 2>&1 || fail "could not make the user $kind root"
      chmod 644 "$T/u-$kind.pem"
      h="$(openssl x509 -in "$T/u-$kind.pem" -noout -fingerprint -sha1 | sed 's/.*=//' | tr -d :)"
      user_added="$user_added
$T/u-$kind.pem $h"
      if [ "$kind" = deny ]; then
        bounded 60 sudo -H -u "$TU" security add-trusted-cert -r deny -p ssl ${UKC:+-k "$UKC"} "$T/u-$kind.pem" \
          || ufail "user_matches_security: could not add $TU's user-domain Deny (CA_CERTS_ONBOX_AUTHDB=${CA_CERTS_ONBOX_AUTHDB:-unset})$(authdb_diag)"
        want="$want $(echo "$h" | tr 'A-F' 'a-f'):3"
      else
        bounded 60 sudo -H -u "$TU" security add-trusted-cert -r trustRoot ${UKC:+-k "$UKC"} "$T/u-$kind.pem" \
          || ufail "user_matches_security: could not add $TU's user-domain TrustRoot (CA_CERTS_ONBOX_AUTHDB=${CA_CERTS_ONBOX_AUTHDB:-unset})$(authdb_diag)"
        want="$want $(echo "$h" | tr 'A-F' 'a-f'):1"
      fi
    done
    ;;
  esac
  sudo -H -u "$TU" "$T/onbox_user_dump" > "$T/user-dump" 2> "$T/user-dump.err" \
    || ufail "user_matches_security: onbox_user_dump failed as $TU"
  CA_CERTS_TREE="$TREE" "$B" --out "$OUT" --uid "$tuid" 2> "$T/err" || { cat "$T/err" >&2; ufail "production --uid $tuid failed"; }
  [ ! -s "$T/err" ] || { cat "$T/err" >&2; ufail "user_matches_security: production --uid wrote stderr (above)"; }
  D="$OUT/uid/$tuid/current/deny"
  # spec: tests/compile-onbox.sh user_matches_security -- the seeded two must be among what Security reports, with the results they were given
  for w in $want; do
    grep -qx "${w%%:*} ${w##*:}" "$T/user-dump" \
      || ufail "user_matches_security: Security does not report ${w%%:*} as ${w##*:} for $TU: $(cat "$T/user-dump")"
  done
  if [ ! -s "$T/user-dump" ]; then
    [ -z "$want" ] || ufail "user_matches_security: nothing to compare after seeding"
    echo "    $TU has no user-domain trust settings in a keychain: nothing to compare"
  else
    [ -f "$D" ] || ufail "user_matches_security: $TU has user trust settings but uid/$tuid was not written"
    nd=0 nt=0
    while read -r h res; do
      case "$res" in
        3) grep -qx "sha1 $h" "$D" || ufail "user_matches_security: Security denies $h for $TU; uid/$tuid/deny lacks it"
           nd=$((nd + 1)) ;;
        1|2) if grep -qx "sha1 $h" "$D"; then ufail "user_matches_security: Security trusts $h ($res) for $TU; uid/$tuid/deny has it"; fi
           nt=$((nt + 1)) ;;
        *) ;;  # Unspecified or Invalid: the admin domain decides, which admin_matches_security covers
      esac
    done < "$T/user-dump"
    if [ -n "$want" ] && { [ "$nd" -lt 1 ] || [ "$nt" -lt 1 ]; }; then
      ufail "user_matches_security: compared $nd denies and $nt trusts; the seeded two need at least 1 of each"
    fi
    echo "    $TU: $nd user denies and $nt user trusts agree"
  fi
fi
if [ "${CA_CERTS_ONBOX_AUTHDB:-}" = 1 ]; then
  cp "$R/onbox/probe" "$T/probe"
  chmod 755 "$T/probe"
  /usr/bin/python "$R/tests/compile/events.py" "$T/probe" "$TU" "$UKC"
fi
echo "compile-onbox: ok"
