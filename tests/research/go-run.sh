set -eu
cd tests/research
sh fixtures.sh ../../trust-cases/certs
chmod +x gobin/*
shasum -a 256 gobin/*
openssl s_server -accept 127.0.0.1:18682 -www -tls1_2 -cert fixtures/leaf.pem -key fixtures/leaf.key -cert_chain fixtures/issuer.pem >"$RUNNER_TEMP/server.log" 2>&1 &
pid=$!
trap 'kill "$pid" || true' EXIT
sleep 1
kill -0 "$pid"
sh hook.sh unknown localhost 18682
sh hook.sh mismatch wrong.invalid 18682
SSL_CERT_FILE=$PWD/fixtures/root.pem sh hook.sh supplied localhost 18682
