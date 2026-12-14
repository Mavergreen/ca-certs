#!/bin/sh
# platform: host-agnostic
#   usage: sh tests/trust-cases/certs/make-certs.sh [--plists-only] [OUTDIR]
#          Regenerates the trust case tables' certificates into OUTDIR (default: this directory) with an
#          OpenSSL 3.4 or later (tc_openssl): roots r1 and r2; i1, a CA under r1; leaves leaf-r1, leaf-i1
#          and leaf-r2 (SAN DNS:trust-case.test, serverAuth); r3 and r4, signed by their own keys with
#          an issuer name that differs from the subject's in its bytes (r3: PrintableString CNs equal
#          once upper-cased and their whitespace collapsed, a root to 10.9's isRootCert; r4: UTF8String
#          CNs differing in case, which 10.9 does not normalize); root r5 and leaf-r5-expired under it,
#          valid only 2020-01-01 to 2020-01-31; each as .der and .pem, valid 2020-01-01 to 2099-12-31
#          unless said otherwise, on throwaway EC P-256 keys that are discarded. Also junk.der (the bytes
#          "not a certificate\n"), five variants of i1 with i1's tbsCertificate (i1-s-flipped,
#          i1-long-length, i1-trailing-byte, i1-sigalg-null, i1-padded-r), SUMS ("<name> sha256 <hex>
#          sha1 <hex> self-signed|own-key|issued-by:<name>|variant-of:<name>")
#          and the user and admin trust-settings plists, shaped like a 10.9 `security trust-settings-export`.
#          Keys are random, so a rerun changes every certificate: the tables' cases then need their
#          digests updated, which tests/trust-cases.sh catches. --plists-only keeps the certificates
#          and regenerates only the plists and i1's variants from them, so adding either changes no
#          other digest.
set -eu
D="$(cd "$(dirname "$0")" && pwd)"
. "$D/../lib.sh"
PLISTS_ONLY=""; [ "${1:-}" != --plists-only ] || { PLISTS_ONLY=1; shift; }
O="${1:-$D}"
mkdir -p "$O"; O="$(cd "$O" && pwd)"
OPENSSL="$(tc_openssl)"
K="$(mktemp -d "${TMPDIR:-/tmp}/make-certs.XXXXXX")"; trap 'rm -rf "$K"' EXIT
V="-not_before 20200101000000Z -not_after 20991231235959Z"

key() { "$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$K/$1.key"; }
root() { # name cn
  key "$1"
  "$OPENSSL" req -x509 -new -key "$K/$1.key" -subj "/O=Mavergreen trust cases/CN=$2" $V -sha256 \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign -out "$O/$1.pem"
}
named_root() { # name issuer-cn subject-cn default|utf8only: signed by its own key, issued by issuer-cn
  key "$1"
  printf '[req]\ndistinguished_name=dn\nstring_mask=%s\n[dn]\n' "$4" > "$K/$1.cnf"
  printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n' > "$K/$1.ext"
  "$OPENSSL" req -config "$K/$1.cnf" -x509 -new -key "$K/$1.key" -subj "/O=Mavergreen trust cases/CN=$2" $V -sha256 \
    -out "$K/$1-issuer.pem"
  "$OPENSSL" req -config "$K/$1.cnf" -new -key "$K/$1.key" -subj "/O=Mavergreen trust cases/CN=$3" -out "$K/$1.csr"
  "$OPENSSL" x509 -req -in "$K/$1.csr" -CA "$K/$1-issuer.pem" -CAkey "$K/$1.key" -CAcreateserial \
    $V -sha256 -extfile "$K/$1.ext" -out "$O/$1.pem" 2> /dev/null
}
issue() { # name cn issuer ca|leaf [validity options, default $V]
  key "$1"
  v="${5:-$V}"
  if [ "$4" = ca ]; then
    ext="basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign"
  else
    ext="basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:trust-case.test"
  fi
  printf '%s\n' "$ext" > "$K/$1.ext"
  "$OPENSSL" req -new -key "$K/$1.key" -subj "/O=Mavergreen trust cases/CN=$2" -out "$K/$1.csr"
  "$OPENSSL" x509 -req -in "$K/$1.csr" -CA "$O/$3.pem" -CAkey "$K/$3.key" -CAcreateserial \
    $v -sha256 -extfile "$K/$1.ext" -out "$O/$1.pem" 2> /dev/null
}

if [ -z "$PLISTS_ONLY" ]; then
root r1 "Trust case root 1"
root r2 "Trust case root 2"
issue i1 "Trust case intermediate 1" r1 ca
issue leaf-r1 "trust-case.test (r1)" r1 leaf
issue leaf-i1 "trust-case.test (i1)" i1 leaf
issue leaf-r2 "trust-case.test (r2)" r2 leaf
named_root r3 "TRUST CASE  ROOT 3" "Trust case root 3" default
named_root r4 "TRUST CASE ROOT 4" "Trust case root 4" utf8only
root r5 "Trust case root 5"
issue leaf-r5-expired "trust-case.test (r5, expired)" r5 leaf "-not_before 20200101000000Z -not_after 20200131235959Z"
rm -f "$O"/*.srl
printf 'not a certificate\n' > "$O/junk.der"

: > "$O/SUMS"
for n in r1 r2 i1 leaf-r1 leaf-i1 leaf-r2 r3 r4 r5 leaf-r5-expired; do
  "$OPENSSL" x509 -in "$O/$n.pem" -outform DER -out "$O/$n.der"
  case "$n" in r1|r2|r5) by=self-signed ;; leaf-r5-expired) by=issued-by:r5 ;; r3|r4) by=own-key ;; i1|leaf-r1) by=issued-by:r1 ;; leaf-i1) by=issued-by:i1 ;; leaf-r2) by=issued-by:r2 ;; esac
  printf '%s sha256 %s sha1 %s %s\n' "$n" \
    "$("$OPENSSL" dgst -sha256 -r "$O/$n.der" | cut -d' ' -f1)" \
    "$("$OPENSSL" dgst -sha1 -r "$O/$n.der" | cut -d' ' -f1)" "$by" >> "$O/SUMS"
done
fi

cat > "$K/plists.py" << 'EOF'
import datetime, hashlib, plistlib, sys

def tlv(b, i):
    """(tag, start of contents, end of contents) of the DER element at i"""
    tag = b[i]; n = b[i + 1]; i += 2
    if n & 0x80:
        k = n & 0x7f; n = int.from_bytes(b[i:i + k], "big"); i += k
    return tag, i, i + n

def issuer_serial(der):
    _, c, _ = tlv(der, 0)            # Certificate
    _, t, _ = tlv(der, c)            # TBSCertificate
    tag, s, e = tlv(der, t)
    if tag == 0xa0:                  # [0] version
        tag, s, e = tlv(der, e)
    serial = der[s:e]                # INTEGER contents
    _, _, e = tlv(der, e)            # signature AlgorithmIdentifier
    tag, s, e2 = tlv(der, e)         # issuer Name, whole element
    return der[e:e2], serial

SSL = bytes.fromhex("2a864886f763640103")   # 1.2.840.113635.100.1.3, kSecPolicyAppleSSL
WHEN = datetime.datetime(2026, 12, 13, 0, 0, 0)
d = sys.argv[1]
def cert(n): return open(f"{d}/{n}.der", "rb").read()
def sha1(b): return hashlib.sha1(b).hexdigest().upper()

def write(name, key, issuer, serial, settings):
    entry = {"issuerName": issuer, "serialNumber": serial, "modDate": WHEN}
    if settings is not None:
        entry["trustSettings"] = settings
    with open(f"{d}/{name}", "wb") as f:
        plistlib.dump({"trustList": {key: entry}, "trustVersion": 1}, f, fmt=plistlib.FMT_XML)

r1 = cert("r1"); r1_iss, r1_ser = issuer_serial(r1)
r2_iss, _ = issuer_serial(cert("r2"))
junk = open(f"{d}/junk.der", "rb").read()
write("user-r1-trustroot.xml", sha1(r1), r1_iss, r1_ser,
      [{"kSecTrustSettingsPolicy": SSL, "kSecTrustSettingsResult": 1}])
write("user-r1-deny.xml", sha1(r1), r1_iss, r1_ser,
      [{"kSecTrustSettingsPolicy": SSL, "kSecTrustSettingsResult": 3}])
write("user-r1-noresult-ssl.xml", sha1(r1), r1_iss, r1_ser,
      [{"kSecTrustSettingsPolicy": SSL, "kSecTrustSettingsPolicyString": "elsewhere.test",
        "kSecTrustSettingsResult": 1}])
write("user-r1-wrong-issuer.xml", sha1(r1), r2_iss, r1_ser,
      [{"kSecTrustSettingsPolicy": SSL, "kSecTrustSettingsResult": 1}])
write("user-r1-wrong-issuer-deny.xml", sha1(r1), r2_iss, r1_ser,
      [{"kSecTrustSettingsPolicy": SSL, "kSecTrustSettingsResult": 3}])
write("user-r1-wrong-serial.xml", sha1(r1), r1_iss, b"\x01",
      [{"kSecTrustSettingsPolicy": SSL, "kSecTrustSettingsResult": 3}])
write("admin-r1-string-setting.xml", sha1(r1), r1_iss, r1_ser, ["x"])
write("admin-r1-string-then-deny.xml", sha1(r1), r1_iss, r1_ser,
      ["x", {"kSecTrustSettingsPolicy": SSL, "kSecTrustSettingsResult": 3}])
write("user-r1-string-then-deny.xml", sha1(r1), r1_iss, r1_ser,
      ["x", {"kSecTrustSettingsPolicy": SSL, "kSecTrustSettingsResult": 3}])
r2 = cert("r2"); _, r2_ser = issuer_serial(r2)
with open(f"{d}/user-r2-deny-r1-malformed.xml", "wb") as f:
    plistlib.dump({"trustList": {
        sha1(r2): {"issuerName": r2_iss, "serialNumber": r2_ser, "modDate": WHEN,
                   "trustSettings": [{"kSecTrustSettingsPolicy": SSL, "kSecTrustSettingsResult": 3}]},
        sha1(r1): {"issuerName": r1_iss, "serialNumber": r1_ser, "modDate": WHEN, "trustSettings": ["x"]},
    }, "trustVersion": 1}, f, fmt=plistlib.FMT_XML)
write("admin-r1-real-result.xml", sha1(r1), r1_iss, r1_ser,
      [{"kSecTrustSettingsPolicy": SSL, "kSecTrustSettingsResult": 3.5}])
write("user-r1-string-result.xml", sha1(r1), r1_iss, r1_ser,
      [{"kSecTrustSettingsPolicy": SSL, "kSecTrustSettingsResult": "3"}])
with open(f"{d}/user-empty.xml", "wb") as f:
    plistlib.dump({"trustList": {}, "trustVersion": 1}, f, fmt=plistlib.FMT_XML)
# CF's XML parser keeps the last of duplicate keys, which plistlib cannot write: splice one in
deny = {sha1(r1): {"issuerName": r1_iss, "serialNumber": r1_ser, "modDate": WHEN,
                   "trustSettings": [{"kSecTrustSettingsPolicy": SSL, "kSecTrustSettingsResult": 3}]}}
root = {sha1(r1): dict(deny[sha1(r1)], trustSettings=[{"kSecTrustSettingsPolicy": SSL, "kSecTrustSettingsResult": 1}])}
def body(t):
    x = plistlib.dumps({"trustList": t}, fmt=plistlib.FMT_XML).decode()
    return x[x.index("<key>" + sha1(r1)):x.rindex("</dict>\n</dict>")]
x = plistlib.dumps({"trustList": deny, "trustVersion": 1}, fmt=plistlib.FMT_XML).decode()
i = x.index("\t</dict>\n\t<key>trustVersion")
open(f"{d}/admin-r1-duplicate-key.xml", "w").write(x[:i] + body(root) + x[i:])
write("admin-r1-lowercase-key.xml", sha1(r1).lower(), r1_iss, r1_ser,
      [{"kSecTrustSettingsPolicy": SSL, "kSecTrustSettingsResult": 3}])
write("admin-r1-result7-then-deny.xml", sha1(r1), r1_iss, r1_ser,
      [{"kSecTrustSettingsPolicy": SSL, "kSecTrustSettingsResult": 7},
       {"kSecTrustSettingsPolicy": SSL, "kSecTrustSettingsResult": 3}])
DEFAULT_DENY = {"issuerName": b"", "serialNumber": b"", "modDate": WHEN,
                "trustSettings": [{"kSecTrustSettingsPolicy": SSL, "kSecTrustSettingsResult": 3}]}
with open(f"{d}/admin-default-root-deny.xml", "wb") as f:
    plistlib.dump({"trustList": {"kSecTrustRecordDefaultRootCert": DEFAULT_DENY}, "trustVersion": 1}, f, fmt=plistlib.FMT_XML)
with open(f"{d}/admin-default-root-deny-r1-trustroot.xml", "wb") as f:
    plistlib.dump({"trustList": {"kSecTrustRecordDefaultRootCert": DEFAULT_DENY,
        sha1(r1): {"issuerName": r1_iss, "serialNumber": r1_ser, "modDate": WHEN,
                   "trustSettings": [{"kSecTrustSettingsPolicy": SSL, "kSecTrustSettingsResult": 1}]}},
        "trustVersion": 1}, f, fmt=plistlib.FMT_XML)
with open(f"{d}/admin-default-root-deny-r1-skipped.xml", "wb") as f:
    plistlib.dump({"trustList": {"kSecTrustRecordDefaultRootCert": DEFAULT_DENY,
        sha1(r1): {"issuerName": r1_iss, "serialNumber": r1_ser, "modDate": WHEN,
                   "trustSettings": [{"kSecTrustSettingsPolicy": SSL, "kSecTrustSettingsPolicyString": "elsewhere.test",
                                      "kSecTrustSettingsResult": 3}]}},
        "trustVersion": 1}, f, fmt=plistlib.FMT_XML)
write("admin-r1-no-settings.xml", sha1(r1), r1_iss, r1_ser, None)
i1 = cert("i1"); i1_iss, i1_ser = issuer_serial(i1)
write("admin-i1-deny.xml", sha1(i1), i1_iss, i1_ser,
      [{"kSecTrustSettingsPolicy": SSL, "kSecTrustSettingsResult": 3}])
write("user-missing-deny.xml", sha1(junk), r2_iss, b"\x01",
      [{"kSecTrustSettingsPolicy": SSL, "kSecTrustSettingsResult": 3}])
# Result 0 (Invalid): `security trust-settings-import` writes it (SecTrustSettings.cpp:865-890)
write("admin-r1-result0.xml", sha1(r1), r1_iss, r1_ser,
      [{"kSecTrustSettingsPolicy": SSL, "kSecTrustSettingsResult": 0}])
write("user-r1-result0.xml", sha1(r1), r1_iss, r1_ser,
      [{"kSecTrustSettingsPolicy": SSL, "kSecTrustSettingsResult": 0}])
write("admin-i1-result4-then-0.xml", sha1(i1), i1_iss, i1_ser,
      [{"kSecTrustSettingsPolicy": SSL, "kSecTrustSettingsResult": 4},
       {"kSecTrustSettingsPolicy": SSL, "kSecTrustSettingsResult": 0}])
write("admin-i1-result0-then-4.xml", sha1(i1), i1_iss, i1_ser,
      [{"kSecTrustSettingsPolicy": SSL, "kSecTrustSettingsResult": 0},
       {"kSecTrustSettingsPolicy": SSL, "kSecTrustSettingsResult": 4}])
for name, result in (("admin-default-root-result0.xml", 0), ("admin-default-root-trustroot.xml", 1)):
    with open(f"{d}/{name}", "wb") as f:
        plistlib.dump({"trustList": {"kSecTrustRecordDefaultRootCert": dict(DEFAULT_DENY,
            trustSettings=[{"kSecTrustSettingsPolicy": SSL, "kSecTrustSettingsResult": result}])},
            "trustVersion": 1}, f, fmt=plistlib.FMT_XML)
EOF
python3 -I "$K/plists.py" "$O"

# spec: CONSUMER.md rule 2 (format 2's tbs-sha256) -- variants of i1 whose signed bytes are i1's and
#       whose whole-certificate digests are not: the ECDSA s flipped to n-s (a signature that still
#       verifies), the outer length in a non-minimal form, a byte after the certificate, NULL
#       parameters on the outer signature algorithm, and r padded with a needless 00. Derived from
#       i1.der, so --plists-only remakes them too, and SUMS lists each as variant-of:i1.
cat > "$K/variants.py" << 'EOF'
import base64, hashlib, sys
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551   # the order of P-256
d = sys.argv[1]

def tlv(b, i):
    tag = b[i]; n = b[i + 1]; i += 2
    if n & 0x80:
        k = n & 0x7f; n = int.from_bytes(b[i:i + k], "big"); i += k
    return tag, i, i + n

def length(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b

def enc(tag, content): return bytes([tag]) + length(len(content)) + content

def integer(v):
    b = v.to_bytes((v.bit_length() + 7) // 8 or 1, "big")
    return enc(2, b"\0" + b if b[0] & 0x80 else b)

i1 = open(f"{d}/i1.der", "rb").read()
_, c, _ = tlv(i1, 0)
_, _, te = tlv(i1, c); tbs = i1[c:te]
_, as_, ae = tlv(i1, te); alg = i1[te:ae]
_, bs, be = tlv(i1, ae); sig = i1[bs + 1:be]
_, ss, _ = tlv(sig, 0)
_, rs, re_ = tlv(sig, ss); _, qs, qe = tlv(sig, re_)
r = sig[rs:re_]; s = int.from_bytes(sig[qs:qe], "big")
def cert(alg, sig): return enc(0x30, tbs + alg + enc(3, b"\0" + sig))
body = tbs + alg + i1[ae:be]
variants = {
    "i1-s-flipped": cert(alg, enc(0x30, enc(2, r) + integer(N - s))),
    "i1-long-length": bytes([0x30, 0x83]) + len(body).to_bytes(3, "big") + body,
    "i1-trailing-byte": i1 + b"\0",
    "i1-sigalg-null": cert(enc(0x30, i1[as_:ae] + b"\x05\x00"), sig),
    "i1-padded-r": cert(alg, enc(0x30, enc(2, b"\0" + r) + integer(s))),
}
sums = [l for l in open(f"{d}/SUMS") if not l.rstrip().endswith(" variant-of:i1")]
for name, der in variants.items():
    assert der != i1
    open(f"{d}/{name}.der", "wb").write(der)
    b64 = base64.b64encode(der).decode()
    with open(f"{d}/{name}.pem", "w") as f:
        f.write("-----BEGIN CERTIFICATE-----\n")
        f.write("".join(b64[i:i + 64] + "\n" for i in range(0, len(b64), 64)))
        f.write("-----END CERTIFICATE-----\n")
    sums.append(f"{name} sha256 {hashlib.sha256(der).hexdigest()} sha1 {hashlib.sha1(der).hexdigest()} variant-of:i1\n")
open(f"{d}/SUMS", "w").writelines(sums)
EOF
python3 -I "$K/variants.py" "$O"
