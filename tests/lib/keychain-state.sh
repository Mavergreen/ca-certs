# platform: host-agnostic -- sed and grep over what `security list-keychains` and `security default-keychain` print
#   usage: . "$R/tests/lib/keychain-state.sh"
#          kc_default_parse STATUS FILE   the default keychain's path, or nothing for none; 1 when unreadable
#          kc_list_parse STATUS FILE      the search list's paths, one per line (none for an empty list); 1 when unreadable
#          kc_set_default RUN PATH        RUN security default-keychain -d user -s [PATH]: no PATH clears it
#          kc_set_list RUN PATHS-FILE     RUN security list-keychains -d user -s PATH...: no PATH empties it
#          STATUS and FILE are the exit status and the output (stdout and stderr) of the read.
# platform: security default-keychain prints each keychain as an indented, double-quoted path, one per line
# platform: on Mac OS X 10.9, security default-keychain fails, saying "A default keychain could not be found.", for a user with no default keychain
# platform: on Mac OS X 10.9, security default-keychain -s with no keychain passes NULL to SecKeychainSetDomainDefault, which clears the domain's default

kc_paths_of() {  # FILE: its quoted paths, one per line; 1 when a non-blank line is not one
  sed -n 's/^[[:space:]]*"\(.*\)"[[:space:]]*$/\1/p' "$1"
  if grep -v '^[[:space:]]*$' "$1" | grep -qv '^[[:space:]]*".*"[[:space:]]*$'; then return 1; fi
}

kc_default_parse() {
  if [ "$1" != 0 ]; then
    grep -q 'A default keychain could not be found' "$2" && [ "$(grep -cv '^[[:space:]]*$' "$2")" = 1 ]
    return
  fi
  _kc_p="$(kc_paths_of "$2")" || return 1
  case "$_kc_p" in *"
"*) return 1 ;; esac
  [ -z "$_kc_p" ] || printf '%s\n' "$_kc_p"
}

kc_list_parse() {
  [ "$1" = 0 ] || return 1
  kc_paths_of "$2"
}

kc_set_default() {
  if [ -n "$2" ]; then "$1" security default-keychain -d user -s "$2"
  else "$1" security default-keychain -d user -s
  fi
}

kc_set_list() {
  _kc_run="$1" _kc_file="$2"
  set --
  while IFS= read -r _kc_p; do set -- "$@" "$_kc_p"; done < "$_kc_file"
  "$_kc_run" security list-keychains -d user -s "$@"
}
