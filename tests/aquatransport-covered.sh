#!/bin/sh
# platform: host-agnostic -- openssl and shasum
# spec: build/aquatransport-covered.sh, docs/TRUST-POLICY.md #12
set -eu
R="$(cd "$(dirname "$0")/.." && pwd)"
. "$R/tests/lib/assert.sh"
T="$(mktemp -d "${TMPDIR:-/tmp}/aqcov.XXXXXX")"
trap 'rm -rf "$T"' EXIT
G="$R/build/aquatransport-covered.sh"
CERTS="$R/trust-cases/certs"
fp() { openssl x509 -noout -fingerprint "-$1" -in "$CERTS/$2.pem" | sed 's/.*=//' | tr -d :; }
lc() { printf '%s\n' "$1" | tr 'A-F' 'a-f'; }

# a tree under a path with a space: bundle r1 and r2; r5 is a distrust file; the store denies r5's SHA-256 only
tree="$T/a tree"; s="$tree/share/ca-certs"; st="$tree/var/trust/system"
mkdir -p "$s/distrust" "$st/build-0"
ln -s build-0 "$st/current"
cat "$CERTS/r1.pem" "$CERTS/r2.pem" > "$s/ca-certificates.crt"
cp "$CERTS/r5.pem" "$s/distrust/r5.pem"
printf 'sha256 %s\n' "$(lc "$(fp sha256 r5)")" > "$st/build-0/deny"
printf 'share/ca-certs/distrust/r5.pem 1 1\n' > "$st/build-0/inputs"
store="$st/current"; bundle="$s/ca-certificates.crt"

list() { printf '# header\n'; for l in "$@"; do printf '%s\n' "$l"; done > "$T/body"; cat "$T/body"; }
R1="trust $(fp sha1 r1) Root One"
R3="trust $(fp sha1 r3) Root Three"
D5="distrust $(fp sha1 r5) Root Five"
D4="distrust $(fp sha1 r4) Root Four"

scenario "a covered list passes: a bundle root, and a distrust denied by its SHA-256"
list "$R1" "$D5" > "$T/ok"
out="$(sh "$G" "$T/ok" "$bundle" "$store" 2>&1)" || fail "a covered list failed: $out"
[ -z "$out" ] || fail "a covered list must print nothing, printed: $out"

scenario "a distrust denied by its own sha1 line passes, with no inputs to read"
printf 'sha1 %s\n' "$(lc "$(fp sha1 r5)")" > "$st/build-0/deny"
: > "$st/build-0/inputs"
sh "$G" "$T/ok" "$bundle" "$store" || fail "a sha1 deny line must cover its distrust"
printf 'sha256 %s\n' "$(lc "$(fp sha256 r5)")" > "$st/build-0/deny"
printf 'share/ca-certs/distrust/r5.pem 1 1\n' > "$st/build-0/inputs"

scenario "a trust SHA-1 absent from the bundle fails, naming it (an AquaTransport bump that adds a root)"
list "$R1" "$R3" "$D5" > "$T/bump"
rc=0; out="$(sh "$G" "$T/bump" "$bundle" "$store" 2>&1)" || rc=$?
[ "$rc" = 1 ] || fail "an uncovered trust must exit 1, exited $rc"
case "$out" in *"$(fp sha1 r3)"*) ;; *) fail "the failure must name the uncovered SHA-1 $(fp sha1 r3), said: $out" ;; esac
case "$out" in *"$(fp sha1 r1)"*) fail "the failure must not name a covered root, said: $out" ;; esac

scenario "a distrust SHA-1 with no deny line fails, naming it"
list "$R1" "$D5" "$D4" > "$T/undenied"
rc=0; out="$(sh "$G" "$T/undenied" "$bundle" "$store" 2>&1)" || rc=$?
[ "$rc" = 1 ] || fail "an undenied distrust must exit 1, exited $rc"
case "$out" in *"$(fp sha1 r4)"*) ;; *) fail "the failure must name the undenied SHA-1 $(fp sha1 r4), said: $out" ;; esac

scenario "a SHA-256 deny line that is another certificate's does not cover it"
printf 'sha256 %s\n' "$(lc "$(fp sha256 r4)")" > "$st/build-0/deny"
rc=0; out="$(sh "$G" "$T/ok" "$bundle" "$store" 2>&1)" || rc=$?
[ "$rc" = 1 ] || fail "another certificate's deny line must not cover r5, exited $rc"
case "$out" in *"$(fp sha1 r5)"*) ;; *) fail "the failure must name $(fp sha1 r5), said: $out" ;; esac

scenario "both failures are named in one run"
rc=0; out="$(sh "$G" "$T/bump" "$bundle" "$store" 2>&1)" || rc=$?
[ "$rc" = 1 ] || fail "exited $rc"
case "$out" in *"$(fp sha1 r3)"*"$(fp sha1 r5)"*) ;; *) fail "both uncovered entries must be named, said: $out" ;; esac
