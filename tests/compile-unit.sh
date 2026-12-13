#!/bin/sh
# platform: host-agnostic -- portable C99 core, built with the host cc
set -eu
R="$(cd "$(dirname "$0")/.." && pwd)"
. "$R/tests/lib/assert.sh"
T="$(mktemp -d "${TMPDIR:-/tmp}/cacompile.XXXXXX")"
trap 'rm -rf "$T"' EXIT
S="$R/src/compile"
set --
for f in "$S"/*.c; do set -- "$@" "$f"; done
${CC:-cc} -std=c99 -Wall -Werror -o "$T/unit" "$R/tests/compile/unit.c" "$@" || fail "unit driver did not build"
"$T/unit" "$R/tests/fixtures/compile" > "$T/out" || { cat "$T/out"; fail "unit driver reported failures"; }
cat "$T/out"
for name in sha_vectors der_fields_selfsigned der_fields_intermediate der_garbage pem_crlf_and_trailer parse_minimal parse_empty_array parse_missing_and_unparseable parse_domain_fails parse_rejects_unknown_key ssl_result_rules; do
  grep -qx "ok $name" "$T/out" || fail "missing: ok $name"
done
