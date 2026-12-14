#!/bin/sh
# platform: host-agnostic -- the on-box tests' reading of `security` keychain output, tests/lib/keychain-state.sh, is sed and grep over canned output
# spec: tests/compile-onbox.sh user_matches_security -- the test user's search list and default keychain are saved, then put back exactly, whatever they were
set -eu
R="$(cd "$(dirname "$0")/.." && pwd)"
. "$R/tests/lib/assert.sh"
T="$(mktemp -d "${TMPDIR:-/tmp}/cakcstate.XXXXXX")"
trap 'rm -rf "$T"' EXIT
[ -f "$R/tests/lib/keychain-state.sh" ] || fail "no tests/lib/keychain-state.sh"
. "$R/tests/lib/keychain-state.sh"

scenario "the default keychain: one path, or none (no default, or nothing said), and anything else is unreadable"
printf '    "/Users/vagrant/Library/Keychains/login.keychain"\n' > "$T/out"
[ "$(kc_default_parse 0 "$T/out")" = "/Users/vagrant/Library/Keychains/login.keychain" ] || fail "one path: $(kc_default_parse 0 "$T/out")"
printf 'security: SecKeychainCopyDomainDefault user: A default keychain could not be found.\n' > "$T/out"
got="$(kc_default_parse 50 "$T/out")" && [ -z "$got" ] || fail "no default keychain: want none, got '$got'"
: > "$T/out"
got="$(kc_default_parse 0 "$T/out")" && [ -z "$got" ] || fail "an empty answer: want none, got '$got'"
printf 'security: SecKeychainCopyDomainDefault user: The specified keychain could not be found.\n' > "$T/out"
! kc_default_parse 50 "$T/out" >/dev/null || fail "another error is not none"
printf '    "/a.keychain"\n    "/b.keychain"\n' > "$T/out"
! kc_default_parse 0 "$T/out" >/dev/null || fail "two paths are not one default"
printf 'garbage\n' > "$T/out"
! kc_default_parse 0 "$T/out" >/dev/null || fail "an unquoted line is unreadable"

scenario "the search list: its paths, one per line, an empty list included; an unquoted line is unreadable"
printf '    "/Users/vagrant/Library/Keychains/login.keychain"\n    "/Library/Keychains/System.keychain"\n' > "$T/out"
kc_list_parse 0 "$T/out" > "$T/paths" || fail "two paths: unreadable"
printf '/Users/vagrant/Library/Keychains/login.keychain\n/Library/Keychains/System.keychain\n' | cmp -s - "$T/paths" || fail "two paths: $(cat "$T/paths")"
: > "$T/out"
kc_list_parse 0 "$T/out" > "$T/paths" || fail "an empty list: unreadable"
[ ! -s "$T/paths" ] || fail "an empty list: $(cat "$T/paths")"
printf '    "/a.keychain"\nsomething else\n' > "$T/out"
! kc_list_parse 0 "$T/out" >/dev/null || fail "an unquoted line is unreadable"
printf '    "/a.keychain"\n' > "$T/out"
! kc_list_parse 1 "$T/out" >/dev/null || fail "a failed read is unreadable"

scenario "the default keychain to restore: a path is set back; none is cleared, by default-keychain -s with no keychain"
rec() { printf '%s|' "$@"; }
[ "$(kc_set_default rec "/x y/login.keychain")" = "security|default-keychain|-d|user|-s|/x y/login.keychain|" ] \
  || fail "path: $(kc_set_default rec "/x y/login.keychain")"
[ "$(kc_set_default rec "")" = "security|default-keychain|-d|user|-s|" ] || fail "none: $(kc_set_default rec "")"

scenario "the search list to restore: its paths set back, none at all for an empty list"
printf '/a b.keychain\n/c.keychain\n' > "$T/paths"
[ "$(kc_set_list rec "$T/paths")" = "security|list-keychains|-d|user|-s|/a b.keychain|/c.keychain|" ] || fail "two: $(kc_set_list rec "$T/paths")"
: > "$T/paths"
[ "$(kc_set_list rec "$T/paths")" = "security|list-keychains|-d|user|-s|" ] || fail "empty: $(kc_set_list rec "$T/paths")"

echo "keychain-state: ok"
