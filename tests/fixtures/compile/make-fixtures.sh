#!/bin/sh
# platform: host-agnostic
#   usage: sh tests/fixtures/compile/make-fixtures.sh
#          Regenerates root.der (self-signed), inter.der (signed by root) and root2.der (self-signed,
#          the same subject as root.der but its own key). The DERs are committed; tests read them
#          and never run this.
set -eu
D="$(cd "$(dirname "$0")" && pwd)"
T="$(mktemp -d "${TMPDIR:-/tmp}/mkfix.XXXXXX")"
trap 'rm -rf "$T"' EXIT
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$T/root.key" -out "$T/root.pem" -days 36500 \
  -subj "/O=Mavergreen Test/CN=Fixture Root" >/dev/null 2>&1
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$T/root2.key" -out "$T/root2.pem" -days 36500 \
  -subj "/O=Mavergreen Test/CN=Fixture Root" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -keyout "$T/inter.key" -out "$T/inter.csr" \
  -subj "/O=Mavergreen Test/CN=Fixture Intermediate" >/dev/null 2>&1
printf 'basicConstraints=critical,CA:TRUE\n' > "$T/ext"
openssl x509 -req -in "$T/inter.csr" -CA "$T/root.pem" -CAkey "$T/root.key" -set_serial 2 \
  -days 36500 -extfile "$T/ext" -out "$T/inter.pem" >/dev/null 2>&1
openssl x509 -in "$T/root.pem" -outform DER -out "$D/root.der"
openssl x509 -in "$T/inter.pem" -outform DER -out "$D/inter.der"
openssl x509 -in "$T/root2.pem" -outform DER -out "$D/root2.der"
