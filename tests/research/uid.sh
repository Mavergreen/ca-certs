set -eu
test "$CA_DISPOSABLE" = 1
test -f /tmp/ca-keychain-study-guest
test "$(sw_vers -productVersion)" = 10.9.5
test "$2" = localhost || exit 0
case $1 in unknown|trusted|user-deny) ;; *) exit 0;; esac
for mode in standalone released-user released-root candidate-user candidate-root; do
  out=$PWD/ca-certs/var/trust
  sudo -n mv "$out" "$(mktemp -d "$PWD/previous.XXXXXX")/"
  bin=$PWD/ca-certs/libexec/ca-certs-compile
  case $mode in candidate*) bin=$PWD/resolver/trial;; esac
  case $mode in
    standalone) "$bin" --standalone ;;
    *-root) sudo -n env CA_CERTS_TREE="$PWD/ca-certs" CA_CERTS_COMPILE_DEBUG=1 "$bin" --out "$out" >trial.out ;;
    *-user) CA_CERTS_TREE="$PWD/ca-certs" CA_CERTS_COMPILE_DEBUG=1 "$bin" --out "$out" >trial.out ;;
  esac
  for d in "$out/system/current" "$out/uid/$(id -u)/current"; do
    if test -f "$d/deny"; then
      echo "STORE $mode $1 ${d#$out/} $(cat "$d/format") $(grep -ic "$(cat fixtures/root.sha1)" "$d/deny" || :)"
    fi
  done
  for client in shipped pem; do
    rc=0
    result=$(./cprobe "$client" "$2" "$3") || rc=$?
    test "$rc" -le 1
    echo "USERROW $mode $1 $client $rc $result"
  done
done
