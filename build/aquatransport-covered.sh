#!/bin/sh
# platform: host-agnostic -- base64 and shasum only
#   usage: aquatransport-covered.sh LIST BUNDLE STORE
#          LIST is aquatransport-roots.txt, BUNDLE the ca-certificates.crt a store was compiled from,
#          and STORE a compiled store directory (var/trust/system/current). Exits 0 when every
#          "trust" SHA-1 in LIST is a certificate of BUNDLE, and every "distrust" SHA-1 has a "sha1"
#          line in STORE/deny, or a "sha256" line for that certificate. A distrusted certificate is
#          read from BUNDLE and from the files STORE/inputs names (relative to the tree STORE sits
#          in, or absolute). Otherwise it names each uncovered entry on stderr and exits 1.
# spec: tests/aquatransport-covered.sh, docs/TRUST-POLICY.md #12
set -eu
die() { echo "aquatransport-covered: $*" >&2; exit 2; }
[ $# -eq 3 ] && [ -f "$1" ] && [ -f "$2" ] && [ -f "$3/deny" ] || die "usage: aquatransport-covered.sh LIST BUNDLE STORE"
LIST="$1"; BUNDLE="$2"; STORE="$(cd -P "$3" && pwd -P)"
T="$(mktemp -d "${TMPDIR:-/tmp}/aqcovered.XXXXXX")"
trap 'rm -rf "$T"' EXIT
# platform: openssl x509 takes over two seconds a call on the 10.9 box, so hash the DER with shasum
sum() { shasum -a "$1" | awk '{ print $1 }'; }
# platform: prints "SHA1 SHA256" of each certificate of PEM file $1, or of DER file $1 when $2 is DER
pairs() {
  if [ "${2:-}" = DER ]; then
    echo "$(sum 1 < "$1") $(sum 256 < "$1")"
    return 0
  fi
  rm -rf "$T/split"; mkdir "$T/split"
  awk -v d="$T/split" '/-----BEGIN CERTIFICATE-----/ { n++; f = d "/" n ".pem" } f && !/^-----/ { print > f } /-----END CERTIFICATE-----/ { close(f); f = "" }' "$1"
  for c in "$T"/split/*.pem; do
    [ -f "$c" ] || continue
    base64 --decode < "$c" > "$c.der" 2>/dev/null || continue
    echo "$(sum 1 < "$c.der") $(sum 256 < "$c.der")"
  done
}
pairs "$BUNDLE" > "$T/bundle-pairs"
[ -s "$T/bundle-pairs" ] || die "$BUNDLE holds no certificate"
cut -d ' ' -f 1 "$T/bundle-pairs" > "$T/bundle-sha1"
cp "$T/bundle-pairs" "$T/pairs"
loaded=no
# platform: the store's tree is four levels above its build directory: TREE/var/trust/system/build-N
tree="$(cd "$STORE/../../../.." && pwd -P)"
load_inputs() {
  [ "$loaded" = no ] || return 0
  loaded=yes
  [ -f "$STORE/inputs" ] || return 0
  while read -r path _size _mtime; do
    case "$path" in /*) f="$path" ;; *) f="$tree/$path" ;; esac
    [ -f "$f" ] || continue
    case "$f" in
      *.der) pairs "$f" DER ;;
      *.pem|*.crt) pairs "$f" ;;
    esac
  done < "$STORE/inputs" >> "$T/pairs"
}

bad=0
while read -r kind sha rest; do
  case "$kind" in trust|distrust) ;; *) continue ;; esac
  h="$(printf '%s' "$sha" | tr 'A-F' 'a-f')"
  case "$kind" in
    trust)
      grep -qx "$h" "$T/bundle-sha1" || { echo "aquatransport-covered: trust $sha $rest is not a root of the bundle" >&2; bad=1; }
      ;;
    distrust)
      grep -qx "sha1 $h" "$STORE/deny" && continue
      load_inputs
      ok=no
      for s in $(awk -v h="$h" '$1 == h { print $2 }' "$T/pairs" | sort -u); do
        if grep -qx "sha256 $s" "$STORE/deny"; then ok=yes; fi
      done
      [ "$ok" = yes ] || { echo "aquatransport-covered: distrust $sha $rest is not denied by the store" >&2; bad=1; }
      ;;
  esac
done < "$LIST"
exit "$bad"
