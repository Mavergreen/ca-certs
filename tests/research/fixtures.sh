#!/bin/sh
# Generate on the driver. Never check generated keys into source control.
set -eu
test -f "$1/i1.der"
mkdir fixtures
cp "$1"/i1*.der "$1"/r1.der "$1"/leaf-i1.der "$1"/i1.pem "$1"/r1.pem fixtures/
cd fixtures
cat >ca.ext <<'END'
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
END
cat >leaf.ext <<'END'
basicConstraints=critical,CA:FALSE
subjectAltName=DNS:localhost,DNS:allowed.test
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
END
tag=$(openssl rand -hex 8)
for name in root same alt issuer leaf; do
    cn=$name
    [ "$name" != same ] || cn=root
    openssl genrsa -traditional -out "$name.key" 2048
    openssl req -new -key "$name.key" -subj "/CN=Trial $cn $tag" -out "$name.csr"
done
for name in root same alt; do
    openssl x509 -req -sha256 -in "$name.csr" -signkey "$name.key" -days 30 -extfile ca.ext -out "$name.pem"
done
sign_cert() {
    openssl x509 -req -sha256 -in "$1.csr" -CA "$2.pem" -CAkey "$2.key" -days 14 -extfile "$3.ext" -out "$4.pem"
}
sign_cert issuer root ca issuer
sign_cert issuer alt ca cross
sign_cert leaf issuer leaf leaf
for name in root same alt issuer leaf cross; do
    openssl x509 -in "$name.pem" -outform DER -out "$name.der"
    openssl x509 -in "$name.pem" -noout -fingerprint -sha1 | cut -d= -f2 | tr -d ':' >"$name.sha1"
done
openssl x509 -in i1.pem -noout -fingerprint -sha1 | cut -d= -f2 | tr -d ':' >i1.sha1
cat leaf.pem issuer.pem >chain.pem
openssl verify -CAfile root.pem -untrusted issuer.pem -verify_hostname localhost leaf.pem
openssl verify -CAfile alt.pem -untrusted cross.pem -verify_hostname allowed.test leaf.pem
shasum -a 256 *.der
