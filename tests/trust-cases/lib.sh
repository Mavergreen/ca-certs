# platform: host-agnostic
#   usage: . tests/trust-cases/lib.sh
#          tc_openssl   prints the path of an OpenSSL 3 CLI: $OPENSSL, else `openssl` on PATH when it says
#                       "OpenSSL 3", else /usr/local/mavergreen/openssl35/bin/openssl; none, a message
#                       naming all three on stderr and status 1

tc_openssl() {
  if [ -n "${OPENSSL:-}" ]; then
    case "$("$OPENSSL" version 2> /dev/null)" in "OpenSSL 3"*) echo "$OPENSSL"; return 0 ;; esac
  fi
  case "$(openssl version 2> /dev/null)" in "OpenSSL 3"*) command -v openssl; return 0 ;; esac
  m=/usr/local/mavergreen/openssl35/bin/openssl
  case "$("$m" version 2> /dev/null)" in "OpenSSL 3"*) echo "$m"; return 0 ;; esac
  echo "no OpenSSL 3: looked at \$OPENSSL (${OPENSSL:-unset}), openssl on PATH, and $m" >&2
  return 1
}
