# platform: macOS-only -- links Security.framework, as the installed compiler does on a Mac
#   usage: . "$R/tests/lib/compile-seam.sh"; compile_seam DIR
#          Builds ca-certs-compile with the host cc into DIR, and writes DIR/compile, which appends
#          "compile ARGS" to $FAKE_COMPILE_LOG and runs it. ca-certs-apply runs whatever
#          CA_CERTS_COMPILE names, in portable mode, so tests export CA_CERTS_COMPILE=DIR/compile:
#          a test tree never reaches the production compiler or this Mac's trust outputs.
compile_seam() {
  _cs="$1"
  ${CC:-cc} -std=c99 -Wall -Werror -o "$_cs/ca-certs-compile" "$R"/src/compile/*.c \
    -framework Security -framework CoreFoundation || fail "ca-certs-compile did not build"
  printf '#!/bin/sh\nprintf '"'"'compile %%s\\n'"'"' "$*" >> "${FAKE_COMPILE_LOG:?}"\nexec "%s" "$@"\n' "$_cs/ca-certs-compile" > "$_cs/compile"
  chmod 755 "$_cs/compile"
}
