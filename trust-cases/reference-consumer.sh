#!/bin/sh
# platform: host-agnostic
#   usage: sh trust-cases/reference-consumer.sh STORE CHAIN
#          The consumer rule (README, "Consumer cases") over an OpenSSL 3 CLI (lib.sh's tc_openssl),
#          to prove the consumer table. STORE is a compiled build, format 1, 2 or 3 (format, deny, keychain-anchors.pem,
#          bundle-anchors.pem); CHAIN is the PEM chain a server sends for trust-case.test, leaf first.
#          Prints "accept" (exit 0) or "refuse untrusted|denied|store-broken" (exit 1). Silent on
#          stderr, but for a broken store: one line naming STORE/format, STORE/deny, or the anchor
#          file that is missing, unreadable or holds a certificate block that does not parse.
#          Its mechanism is not a real consumer's: -partial_chain stands in for anchoring a
#          non-self-signed keychain anchor at its depth. Only its verdicts are the contract.
set -eu
[ $# -eq 2 ] || { echo "usage: reference-consumer.sh STORE CHAIN" >&2; exit 2; }
H="$(cd "$(dirname "$0")" && pwd)"
. "$H/lib.sh"
S="$1"; CH="$2"
OPENSSL="$(tc_openssl)"
W="$(mktemp -d "${TMPDIR:-/tmp}/reference-consumer.XXXXXX")"; trap 'rm -rf "$W"' EXIT
refuse() { echo "refuse $1"; exit 1; }
broken() { echo "trust store unusable: $1" >&2; refuse store-broken; }

[ -r "$S/format" ] || broken "$S/format"
case "$(sed -n 1p "$S/format")" in
  "mavergreen-trust 1") lines='sha256 [0-9a-f]{64}|sha1 [0-9a-f]{40}' ;;
  "mavergreen-trust 2") lines='sha256 [0-9a-f]{64}|sha1 [0-9a-f]{40}|tbs-sha256 [0-9a-f]{64}' ;;
  "mavergreen-trust 3") lines='(host [a-z0-9._-]{0,252}[a-z0-9_-] )?(sha256 [0-9a-f]{64}|sha1 [0-9a-f]{40}|tbs-sha256 [0-9a-f]{64})' ;;
  *) broken "$S/format" ;;
esac
[ -r "$S/deny" ] || broken "$S/deny"
if LC_ALL=C sed -e '/^#/d' -e '/^$/d' "$S/deny" | LC_ALL=C grep -qvE "^($lines)\$"; then
  broken "$S/deny"
fi

# spec: trust-cases/README -- every consumer fixture verifies the same reference name.
sed 's/^host trust-case[.]test //; /^host /d' "$S/deny" > "$W/deny" || broken "$S/deny"

split() {
  awk -v p="$2" '/-----BEGIN CERTIFICATE-----/ { n++; f = p "." n ".pem" }
                 f { print > f }
                 /-----END CERTIFICATE-----/ { close(f); f = "" }' "$1"
}
split "$CH" "$W/chain"
[ -f "$W/chain.1.pem" ] || refuse untrusted
: > "$W/anchors.pem"
for a in keychain-anchors.pem bundle-anchors.pem; do
  [ -f "$S/$a" ] && [ -r "$S/$a" ] || broken "$S/$a"
  split "$S/$a" "$W/$a"
  for c in "$W/$a".*.pem; do
    [ -f "$c" ] || continue
    "$OPENSSL" x509 -in "$c" -noout 2> /dev/null || broken "$S/$a"
    cat "$c" >> "$W/anchors.pem"
  done
done

denied() { # cert.pem
  der="$W/d.der"; "$OPENSSL" x509 -in "$1" -outform DER -out "$der" 2> /dev/null || return 1
  for alg in sha256 sha1; do
    fp="$("$OPENSSL" dgst -"$alg" -r "$der" | cut -d' ' -f1)"
    grep -qx "$alg $fp" "$W/deny" && return 0
  done
  # spec: CONSUMER.md rule 2 -- tbs-sha256 hashes the tbsCertificate as the certificate's own bytes
  #       hold it, so it is read from the PEM block, not from the re-encoding above.
  grep -q '^tbs-sha256 ' "$W/deny" || return 1
  sed '/^-----/d' "$1" | "$OPENSSL" enc -d -base64 > "$W/raw.der" 2> /dev/null || return 1
  tc_tbs "$W/raw.der" > "$W/tbs.der" || return 1
  fp="$("$OPENSSL" dgst -sha256 -r "$W/tbs.der" | cut -d' ' -f1)"
  grep -qx "tbs-sha256 $fp" "$W/deny"
}
for c in "$W"/chain.*.pem; do denied "$c" && refuse denied; done

[ -s "$W/anchors.pem" ] || refuse untrusted
: > "$W/untrusted.pem"
for c in "$W"/chain.*.pem; do [ "$c" = "$W/chain.1.pem" ] || cat "$c" >> "$W/untrusted.pem"; done
set -- -partial_chain
[ ! -s "$W/untrusted.pem" ] || set -- "$@" -untrusted "$W/untrusted.pem"

# spec: CONSUMER.md rule 5 -- denied beats untrusted: a denied anchor the chain reaches vetoes it
#       even when the chain fails for another reason (expiry, purpose, name), so reaching ignores those.
for a in "$W"/keychain-anchors.pem.*.pem "$W"/bundle-anchors.pem.*.pem; do
  [ -f "$a" ] || continue
  denied "$a" || continue
  "$OPENSSL" verify "$@" -no_check_time -CAfile "$a" "$W/chain.1.pem" > /dev/null 2>&1 && refuse denied
done

"$OPENSSL" verify "$@" -purpose sslserver -verify_hostname trust-case.test -CAfile "$W/anchors.pem" "$W/chain.1.pem" \
  > "$W/verify.out" 2>&1 || refuse untrusted
echo accept
