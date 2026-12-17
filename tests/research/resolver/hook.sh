set -eu
test "$CA_DISPOSABLE" = 1
test -f /tmp/ca-keychain-study-guest
case $2 in localhost|allowed.test|LOCALHOST|localhost.) ;; *) exit 0;; esac
for kind in local veto; do
  tree=$PWD/ca-certs
  if test "$kind" = local; then tree=$PWD/bare; fi
  out=$PWD/ca-certs/var/trust
  if test -d "$out"; then mv "$out" "$(mktemp -d "$PWD/previous.XXXXXX")/"; fi
  CA_CERTS_TREE=$tree ./resolver/trial --out "$out" >resolver/provenance
  d=$out/system/current
  test -f "$d/bundle-anchors.pem"
  test ! -s "$d/bundle-anchors.pem"
  if test -d "$out/uid/$(id -u)/current"; then d="$out/uid/$(id -u)/current"; fi
  test ! -s "$d/bundle-anchors.pem"
  echo "RESOLVED $kind $1 $2 ${d#$out/} $(cat "$d/format") $(grep -c BEGIN "$d/keychain-anchors.pem") $(wc -l < "$d/deny")"
  for mode in shipped pem; do
    rc=0
    result=$(./cprobe "$mode" "$2" "$3") || rc=$?
    test "$rc" -le 1
    echo "RESROW $kind $1 $2 $mode $rc $result"
  done
done
