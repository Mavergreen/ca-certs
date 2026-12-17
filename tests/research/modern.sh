set -eu
test "$CA_DISPOSABLE" = 1
test "$GITHUB_REF" = refs/heads/study-keychain-only
test "$GITHUB_REPOSITORY" = Mavergreen/ca-certs
test "$RUNNER_ENVIRONMENT" = github-hosted
test "$RUNNER_OS" = macOS
test "$(id -u)" != 0
sw_vers
uname -m
chmod +x gobin/*
shasum -a256 gobin/* verify
openssl35/bin/openssl s_server -accept 127.0.0.1:18682 -www -tls1_2 -cert fixtures/leaf.pem -key fixtures/leaf.key -cert_chain fixtures/issuer.pem >"$RUNNER_TEMP/server.log" 2>&1 &
pid=$!
sys=/Library/Keychains/System.keychain
cleanup() {
  kill "$pid" || :
  for cert in issuer root; do
    sudo -n security remove-trusted-cert -d "fixtures/$cert.pem" || :
    sudo -n security delete-certificate -Z "$(cat "fixtures/$cert.sha1")" "$sys" || :
  done
}
trap cleanup EXIT
sleep 1
kill -0 "$pid"
measure() {
  for host in localhost allowed.test LOCALHOST localhost. wrong.invalid; do
    for actor in caller root; do
      set --
      if test "$actor" = root; then set -- sudo -n -H; fi
      rc=0
      result=$("$@" ./verify "$host" fixtures/leaf.der fixtures/issuer.der) || rc=$?
      echo "MACROW $phase $actor $host $rc $result"
      test "$rc" -le 1
      case "$phase/$host" in
        unknown/*|trusted/wrong.invalid) test "$rc" = 1 ;;
        trusted/*) test "$rc" = 0 ;;
      esac
    done
    sh hook.sh "$phase" "$host" 18682
  done
}
phase=unknown; measure
sudo -n security add-trusted-cert -d -k "$sys" -r trustRoot fixtures/root.pem
sleep 2
phase=trusted; measure
sudo -n security add-trusted-cert -d -k "$sys" -r deny -p ssl -s localhost fixtures/issuer.pem
sleep 2
phase=scoped; measure
