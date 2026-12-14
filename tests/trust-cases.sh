#!/bin/sh
# platform: host-agnostic
# spec: tests/trust-cases/README -- the shared trust case tables hold together: their certificates are what certs/SUMS says
set -eu
R="$(cd "$(dirname "$0")/.." && pwd)"
. "$R/tests/lib/assert.sh"
TC="$R/tests/trust-cases"
[ -f "$TC/lib.sh" ] || fail "no $TC/lib.sh"
. "$TC/lib.sh"
OPENSSL="$(tc_openssl)" || fail "no OpenSSL 3 to check the tables with"
T="$(mktemp -d "${TMPDIR:-/tmp}/trust-cases.XXXXXX")"; trap 'chmod -R u+rwx "$T" 2>/dev/null; rm -rf "$T"' EXIT

scenario "certs/SUMS names each certificate, its digests and its issuer"
C="$TC/certs"
[ -f "$C/SUMS" ] || fail "no certs/SUMS"
n=0
while read -r name k1 sha256 k2 sha1 iss; do
  [ "$k1" = sha256 ] && [ "$k2" = sha1 ] || fail "certs/SUMS: malformed line for $name"
  [ -f "$C/$name.der" ] && [ -f "$C/$name.pem" ] || fail "certs/SUMS names $name, but $name.der or $name.pem is missing"
  "$OPENSSL" x509 -inform DER -in "$C/$name.der" -outform PEM -out "$T/a.pem" 2> /dev/null || fail "$name.der does not parse"
  "$OPENSSL" x509 -in "$C/$name.pem" -outform PEM -out "$T/b.pem" 2> /dev/null || fail "$name.pem does not parse"
  cmp -s "$T/a.pem" "$T/b.pem" || fail "$name.der and $name.pem are different certificates"
  got="$("$OPENSSL" dgst -sha256 -r "$C/$name.der" | cut -d' ' -f1)"
  [ "$got" = "$sha256" ] || fail "$name: SUMS says sha256 $sha256, the file is $got"
  got="$("$OPENSSL" dgst -sha1 -r "$C/$name.der" | cut -d' ' -f1)"
  [ "$got" = "$sha1" ] || fail "$name: SUMS says sha1 $sha1, the file is $got"
  subj="$("$OPENSSL" x509 -in "$C/$name.pem" -noout -subject -nameopt RFC2253 | sed 's/^subject=//')"
  issr="$("$OPENSSL" x509 -in "$C/$name.pem" -noout -issuer -nameopt RFC2253 | sed 's/^issuer=//')"
  case "$iss" in
    self-signed)
      [ "$subj" = "$issr" ] || fail "$name: SUMS says self-signed, but its issuer is $issr"
      "$OPENSSL" verify -CAfile "$C/$name.pem" "$C/$name.pem" > /dev/null 2>&1 || fail "$name does not verify as its own root" ;;
    issued-by:*)
      by="${iss#issued-by:}"
      [ "$subj" != "$issr" ] || fail "$name: SUMS says issued by $by, but it is self-issued"
      "$OPENSSL" verify -no_check_time -partial_chain -CAfile "$C/$by.pem" "$C/$name.pem" > /dev/null 2>&1 || fail "$name does not verify under $by" ;;
    own-key) # signed by its own key, under an issuer name whose bytes differ from the subject's
      [ "$subj" != "$issr" ] || fail "$name: SUMS says own-key, but its issuer and subject are the same bytes"
      "$OPENSSL" x509 -in "$C/$name.pem" -noout -pubkey > "$T/own.pub"
      tbs="$("$OPENSSL" asn1parse -inform DER -in "$C/$name.der" | sed -n '2p')"
      off="${tbs%%:*}"; off="$(echo "$off" | tr -d ' ')"
      hl="$(echo "$tbs" | sed 's/.*hl= *\([0-9]*\).*/\1/')"; l="$(echo "$tbs" | sed 's/.*l= *\([0-9]*\) cons.*/\1/')"
      dd if="$C/$name.der" of="$T/tbs.der" bs=1 skip="$off" count=$((hl + l)) 2> /dev/null
      sig="$("$OPENSSL" asn1parse -inform DER -in "$C/$name.der" | awk '/d=1/ && /BIT STRING/ { o = $1 } END { sub(/:.*/, "", o); print o }')"
      "$OPENSSL" asn1parse -inform DER -in "$C/$name.der" -strparse "$sig" -noout -out "$T/sig.der" 2> /dev/null
      "$OPENSSL" dgst -sha256 -verify "$T/own.pub" -signature "$T/sig.der" "$T/tbs.der" > /dev/null 2>&1 \
        || fail "$name: SUMS says own-key, but its own key does not verify it" ;;
    variant-of:*) # i1's tbsCertificate, byte for byte, in other outer bytes; the .pem holds those bytes
      of="${iss#variant-of:}"
      sed '/^-----/d' "$C/$name.pem" | "$OPENSSL" enc -d -base64 > "$T/raw.der"
      cmp -s "$T/raw.der" "$C/$name.der" || fail "$name: SUMS says variant-of:$of, but $name.pem does not hold $name.der's bytes"
      ! cmp -s "$C/$name.der" "$C/$of.der" || fail "$name: SUMS says variant-of:$of, but it is $of's bytes"
      tc_tbs "$C/$name.der" > "$T/tbs.v" || fail "$name: no tbsCertificate"
      tc_tbs "$C/$of.der" > "$T/tbs.o" || fail "$of: no tbsCertificate"
      cmp -s "$T/tbs.v" "$T/tbs.o" || fail "$name: SUMS says variant-of:$of, but its tbsCertificate is not $of's" ;;
    *) fail "certs/SUMS: $name has no self-signed, own-key, issued-by: or variant-of:" ;;
  esac
  n=$((n + 1))
done < "$C/SUMS"
[ "$n" -ge 6 ] || fail "certs/SUMS lists $n certificates, fewer than the six the tables use"
[ "$(cat "$C/junk.der")" = "not a certificate" ] || fail "certs/junk.der is not the agreed unparseable blob"
if "$OPENSSL" x509 -inform DER -in "$C/junk.der" -noout 2> /dev/null; then fail "certs/junk.der parses"; fi

scenario "the user trust-settings plists parse and are keyed by uppercase SHA-1"
found=0
for x in "$C"/user-*.xml "$C"/admin-*.xml; do
  [ -f "$x" ] || continue
  found=$((found + 1))
  python3 -I -c 'import plistlib,sys; plistlib.load(open(sys.argv[1],"rb"))' "$x" || fail "$x does not parse as a plist"
  keys="$(python3 -I -c 'import plistlib,sys; print("\n".join(plistlib.load(open(sys.argv[1],"rb"))["trustList"]))' "$x")"
  case "$(basename "$x")" in
    admin-r1-lowercase-key.xml) echo "$keys" | grep -qxE '[0-9a-f]{40}' || fail "$x has no lowercase key" ;;
    *) [ -z "$keys" ] || ! echo "$keys" | grep -vx kSecTrustRecordDefaultRootCert | grep -qvE '^[0-9A-F]{40}$' \
         || fail "$x has a trustList key that is not 40 uppercase hex" ;;
  esac
  [ -n "$keys" ] || [ "$(basename "$x")" = user-empty.xml ] || fail "$x has an empty trustList"
done
[ "$found" -eq 28 ] || fail "expected 28 user-*.xml and admin-*.xml plists, found $found"

scenario "tc_get prints each value of a key, in order"
mkdir -p "$T/g"; printf 'desc=d\n# expect-deny=commented\nexpect-deny=a b\nexpect-deny=c\n' > "$T/g/case"
[ "$(tc_get "$T/g/case" expect-deny)" = "$(printf 'a b\nc')" ] || fail "tc_get expect-deny gave: $(tc_get "$T/g/case" expect-deny)"
[ -z "$(tc_get "$T/g/case" uid)" ] || fail "tc_get printed a value for an absent key"

good_compiler() { # dir
  mkdir -p "$1"
  printf '%s\n' 'desc=a well-formed compiler case' 'entry=admin certs/r1.der policy:ssl,result:TrustRoot' \
    'bundle=missing' 'expect-output=system' "expect-keychain-anchors=$(sed -n 's/^r1 sha256 \([0-9a-f]*\) .*/\1/p' "$C/SUMS")" \
    'expect-bundle-anchors=none' 'expect-deny=none' 'expect-stderr=empty' > "$1/case"
}
good_consumer() { # dir
  mkdir -p "$1/outputs"; : > "$1/chain.pem"
  printf '%s\n' 'desc=a well-formed consumer case' 'expect=refuse' 'reason=untrusted' 'expect-stderr=empty' > "$1/case"
}
rejects() { # dir problem-text
  if out="$(tc_check_case "$1")"; then fail "tc_check_case accepted $1, which has $2"; fi
  case "$out" in *"$2"*) ;; *) fail "tc_check_case on $1 said '$out', not naming $2" ;; esac
}
X="$T/tables"; mkdir -p "$X"; ln -s "$C" "$X/certs"
scenario "tc_check_case accepts well-formed cases"
good_compiler "$X/compiler/ok"; tc_check_case "$X/compiler/ok" || fail "a well-formed compiler case was rejected"
good_consumer "$X/consumer/ok"; tc_check_case "$X/consumer/ok" || fail "a well-formed consumer case was rejected"
scenario "tc_check_case accepts expect-deny given more than once"
good_compiler "$X/compiler/twodeny"; sed 's/^expect-deny=none$/expect-deny=sha1 0000000000000000000000000000000000000000/' "$X/compiler/twodeny/case" > "$X/t" && mv "$X/t" "$X/compiler/twodeny/case"
echo 'expect-deny=sha256 0000000000000000000000000000000000000000000000000000000000000000' >> "$X/compiler/twodeny/case"
tc_check_case "$X/compiler/twodeny" || fail "two expect-deny lines were rejected"
scenario "tc_check_case accepts admin-plist= and admin-cert="
good_compiler "$X/compiler/adminplist"; printf '%s\n' 'admin-plist=certs/user-r1-deny.xml' 'admin-cert=certs/r1.der' >> "$X/compiler/adminplist/case"
tc_check_case "$X/compiler/adminplist" || fail "admin-plist= and admin-cert= were rejected"
scenario "tc_check_case rejects a CR"
good_compiler "$X/compiler/crlf"; sed 's/$/'"$(printf '\r')"'/' "$X/compiler/crlf/case" > "$X/t" && mv "$X/t" "$X/compiler/crlf/case"
rejects "$X/compiler/crlf" "carriage return"
scenario "tc_check_case rejects a missing expectation"
good_compiler "$X/compiler/nodeny"; grep -v '^expect-deny=' "$X/compiler/nodeny/case" > "$X/t" && mv "$X/t" "$X/compiler/nodeny/case"
rejects "$X/compiler/nodeny" "no expect-deny"
scenario "tc_check_case rejects an unknown key"
good_compiler "$X/compiler/unknown"; echo 'expect-verdict=accept' >> "$X/compiler/unknown/case"
rejects "$X/compiler/unknown" "unknown key expect-verdict"
scenario "tc_check_case rejects desc= not first"
good_compiler "$X/compiler/descl"; { grep -v '^desc=' "$X/compiler/descl/case"; echo 'desc=late'; } > "$X/t" && mv "$X/t" "$X/compiler/descl/case"
rejects "$X/compiler/descl" "first line is not desc="
scenario "tc_check_case rejects an entry with a bad domain"
good_compiler "$X/compiler/dom"; sed 's/^entry=admin/entry=global/' "$X/compiler/dom/case" > "$X/t" && mv "$X/t" "$X/compiler/dom/case"
rejects "$X/compiler/dom" "bad domain global"
scenario "tc_check_case rejects an entry with a bad setting"
good_compiler "$X/compiler/set"; sed 's/result:TrustRoot/result:Trusted/' "$X/compiler/set/case" > "$X/t" && mv "$X/t" "$X/compiler/set/case"
rejects "$X/compiler/set" "bad setting result:Trusted"
scenario "tc_check_case rejects a fixture that is not there"
good_compiler "$X/compiler/nofile"; sed 's|certs/r1.der|certs/r9.der|' "$X/compiler/nofile/case" > "$X/t" && mv "$X/t" "$X/compiler/nofile/case"
rejects "$X/compiler/nofile" "no file certs/r9.der"
scenario "tc_check_case rejects expect=refuse with no reason"
good_consumer "$X/consumer/noreason"; grep -v '^reason=' "$X/consumer/noreason/case" > "$X/t" && mv "$X/t" "$X/consumer/noreason/case"
rejects "$X/consumer/noreason" "expect=refuse with no reason="
scenario "tc_check_case rejects a consumer case without chain.pem"
good_consumer "$X/consumer/nochain"; rm "$X/consumer/nochain/chain.pem"
rejects "$X/consumer/nochain" "no chain.pem"
scenario "tc_check_case rejects unreadable= naming anything but outputs"
good_consumer "$X/consumer/unr"; echo 'unreadable=config' >> "$X/consumer/unr/case"
rejects "$X/consumer/unr" "unreadable= other than outputs"

scenario "every case in both tables is well-formed"
for d in "$TC"/compiler/*/ "$TC"/consumer/*/; do
  tc_check_case "${d%/}" || fail "${d%/} is not a well-formed case"
done

run_consumer_table() {
  [ -f "$1/reference-consumer.sh" ] || fail "no $1/reference-consumer.sh"
  m=0
  for d in "$1"/consumer/*/; do
    d="${d%/}"; [ -f "$d/case" ] || continue
    m=$((m + 1))
    want="$(tc_get "$d/case" expect)"; [ "$want" = accept ] || want="refuse $(tc_get "$d/case" reason)"
    st="$d/outputs"
    if [ "$(tc_get "$d/case" unreadable)" = outputs ]; then
      if [ "$(id -u)" = 0 ]; then echo "  $(basename "$d"): not run, as root the mode does not stop a read"; continue; fi
      st="$T/unreadable-store"; rm -rf "$st"; cp -R "$d/outputs" "$st"; chmod 000 "$st"
    fi
    got="$(OPENSSL="$OPENSSL" sh "$1/reference-consumer.sh" "$st" "$d/chain.pem" 2> "$T/err")" || :
    [ "$st" = "$d/outputs" ] || chmod 700 "$st"
    [ "$got" = "$want" ] || fail "$(basename "$d"): reference consumer said '$got', the case expects '$want' ($(cat "$T/err"))"
    es="$(tc_get "$d/case" expect-stderr)"
    case "$es" in
      empty) [ ! -s "$T/err" ] || fail "$(basename "$d"): expected no stderr, got: $(cat "$T/err")" ;;
      contains:*)
        path="$(echo "${es#contains:}" | sed "s|\\\$STORE|$st|")"
        [ "$(wc -l < "$T/err" | tr -d ' ')" = 1 ] || fail "$(basename "$d"): expected one stderr line, got: $(cat "$T/err")"
        grep -qF "$path" "$T/err" || fail "$(basename "$d"): stderr does not name $path: $(cat "$T/err")" ;;
    esac
  done
  [ "$m" -ge 14 ] || fail "the consumer table has $m cases, fewer than its first cut's 14"
}
scenario "the reference consumer gives every consumer case its verdict"
run_consumer_table "$TC"
scenario "the same, with the table under a path holding a space"
mkdir -p "$T/with space"; cp -R "$TC" "$T/with space/trust-cases"
run_consumer_table "$T/with space/trust-cases"
scenario "a format line ending in a carriage return is a broken store"
cp -R "$TC/consumer/001-bundle-root-accepts/outputs" "$T/crstore"
printf 'mavergreen-trust 1\r\n' > "$T/crstore/format"
got="$(OPENSSL="$OPENSSL" sh "$TC/reference-consumer.sh" "$T/crstore" "$TC/consumer/001-bundle-root-accepts/chain.pem" 2> /dev/null)" || :
[ "$got" = "refuse store-broken" ] || fail "a CRLF format line gave '$got'"

scenario "run-compiler-table.sh reports ok for a compiler that writes what the case expects"
[ -f "$TC/run-compiler-table.sh" ] || fail "no $TC/run-compiler-table.sh"
M="$T/with space/mini"; mkdir -p "$M/compiler/001-x" "$M/compiler/002-y"; ln -s "$C" "$M/certs"
s256() { sed -n "s/^$1 sha256 \([0-9a-f]*\) .*/\1/p" "$C/SUMS"; }
printf '%s\n' 'desc=x' 'entry=admin certs/r1.der policy:ssl,result:TrustRoot' 'bundle=certs/r2.pem' \
  'expect-output=system' "expect-keychain-anchors=$(s256 r1)" "expect-bundle-anchors=$(s256 r2)" \
  'expect-deny=none' 'expect-stderr=empty' > "$M/compiler/001-x/case"
printf '%s\n' 'desc=y' 'bundle=malformed' 'expect-output=system' 'expect-keychain-anchors=none' \
  'expect-bundle-anchors=none' 'expect-deny=none' 'expect-stderr=contains:$BUNDLE' > "$M/compiler/002-y/case"
cat > "$T/fake-compiler" << 'FAKE'
#!/bin/sh
# a stand-in: copies $FAKE_TREE/<case>/out into --out, and $FAKE_TREE/<case>/stderr (BUNDLE -> --bundle) to stderr
out=""; bundle=""; ac=""; [ -z "${FAKE_ARGS:-}" ] || echo "$*" >> "$FAKE_ARGS"
while [ $# -gt 0 ]; do case "$1" in --out) out="$2"; shift ;; --bundle) bundle="$2"; shift ;; --admin-certs) ac="$2"; shift ;; esac; shift; done
[ -z "${FAKE_ARGS:-}" ] || [ -z "$ac" ] || cp -R "$ac" "$FAKE_ARGS.d"
n=$(($(cat "$FAKE_TREE/count" 2>/dev/null || echo 0) + 1)); echo "$n" > "$FAKE_TREE/count"
[ "$n" = 1 ] && c="$FAKE_TREE/001-x" || c="$FAKE_TREE/002-y"
[ ! -d "$c/out" ] || cp -R "$c/out/." "$out/"
[ ! -f "$c/stderr" ] || sed "s|BUNDLE|$bundle|" "$c/stderr" >&2
[ ! -f "$c/stderr-raw" ] || printf '%s' "$(sed "s|BUNDLE|$bundle|" "$c/stderr-raw")" >&2
[ ! -f "$c/exit" ] || exit "$(cat "$c/exit")"
FAKE
F="$T/fake tree"
fake() { # reset the fake's trees to the matching ones
  rm -rf "$F"
  mkdir -p "$F/001-x/out/system/current" "$F/002-y/out/system/current"
  for c in 001-x 002-y; do echo 'mavergreen-trust 1' > "$F/$c/out/system/current/format"; : > "$F/$c/out/system/current/deny"; done
  cp "$C/r1.pem" "$F/001-x/out/system/current/keychain-anchors.pem"; cp "$C/r2.pem" "$F/001-x/out/system/current/bundle-anchors.pem"
  : > "$F/002-y/out/system/current/keychain-anchors.pem"; : > "$F/002-y/out/system/current/bundle-anchors.pem"
  echo 'ca-certs: unusable bundle BUNDLE' > "$F/002-y/stderr"
}
runmini() { FAKE_TREE="$F" sh "$TC/run-compiler-table.sh" --table "$M/compiler" sh "$T/fake-compiler" > "$T/mini.out" 2>&1; }
fake; runmini || fail "the runner failed a matching compiler: $(cat "$T/mini.out")"
grep -q '^ok 001-x$' "$T/mini.out" && grep -q '^ok 002-y$' "$T/mini.out" || fail "the runner did not report ok for both cases: $(cat "$T/mini.out")"
scenario "run-compiler-table.sh reports a case directory with no case file"
fake; mkdir "$M/compiler/003-z"
if runmini; then fail "the runner passed a table with a case directory holding no case file"; fi
grep -q '^not ok 003-z: ' "$T/mini.out" || fail "the runner did not name 003-z: $(cat "$T/mini.out")"
rmdir "$M/compiler/003-z"
scenario "run-compiler-table.sh passes --admin-plist and --admin-certs"
fake; echo 'admin-plist=certs/user-r1-deny.xml' >> "$M/compiler/001-x/case"; echo 'admin-cert=certs/r1.der' >> "$M/compiler/001-x/case"
FAKE_ARGS="$T/args" runmini || fail "the runner failed a matching compiler with an admin plist: $(cat "$T/mini.out")"
grep -qF -- "/certs/user-r1-deny.xml --admin-certs " "$T/args" || fail "no --admin-plist in: $(cat "$T/args")"
grep -q -- "--admin-certs " "$T/args" || fail "no --admin-certs in: $(cat "$T/args")"
[ -f "$T/args.d/r1.der" ] || fail "--admin-certs did not hold r1.der"
scenario "run-compiler-table.sh passes --system-plist and --system-certs"
cp "$M/compiler/001-x/case" "$T/001-x.case"
fake; echo 'system-plist=certs/user-r1-deny.xml' >> "$M/compiler/001-x/case"; echo 'system-cert=certs/r2.der' >> "$M/compiler/001-x/case"
rm -f "$T/args"; FAKE_ARGS="$T/args" runmini || fail "the runner failed a matching compiler with a system plist: $(cat "$T/mini.out")"
grep -qF -- "/certs/user-r1-deny.xml --system-certs " "$T/args" || fail "no --system-plist in: $(cat "$T/args")"
cp "$T/001-x.case" "$M/compiler/001-x/case"
scenario "run-compiler-table.sh accepts the nonzero exit and the missing output a case expects"
cp "$M/compiler/002-y/case" "$T/002-y.case"
sed -e 's/^expect-output=system$/expect-output=none/' "$T/002-y.case" > "$M/compiler/002-y/case"; echo 'expect-exit=nonzero' >> "$M/compiler/002-y/case"
fake; rm -rf "$F/002-y/out"; echo 1 > "$F/002-y/exit"
runmini || fail "the runner failed a compiler that exits nonzero as the case expects: $(cat "$T/mini.out")"
scenario "run-compiler-table.sh catches a compiler that exits 0 where the case expects nonzero"
fake; rm -rf "$F/002-y/out"
if runmini; then fail "the runner passed a zero exit where nonzero was expected: $(cat "$T/mini.out")"; fi
grep -q '^not ok 002-y: ' "$T/mini.out" || fail "the runner did not name 002-y: $(cat "$T/mini.out")"
cp "$T/002-y.case" "$M/compiler/002-y/case"
for v in extra-anchor extra-deny two-lines uid-output exit-status two-lines-no-newline no-anchor-file stray-uid; do
  scenario "run-compiler-table.sh catches a compiler that differs: $v"
  fake
  case "$v" in
    extra-anchor) cat "$C/r2.pem" >> "$F/001-x/out/system/current/keychain-anchors.pem"; bad=001-x ;;
    extra-deny) echo "sha1 $(sed -n 's/^r2 sha256 [0-9a-f]* sha1 \([0-9a-f]*\) .*/\1/p' "$C/SUMS")" > "$F/001-x/out/system/current/deny"; bad=001-x ;;
    two-lines) echo 'ca-certs: and again BUNDLE' >> "$F/002-y/stderr"; bad=002-y ;;
    uid-output) mkdir -p "$F/001-x/out/uid/501"; mv "$F/001-x/out/system/current" "$F/001-x/out/uid/501/current"; bad=001-x ;;
    exit-status) echo 3 > "$F/001-x/exit"; bad=001-x ;;
    two-lines-no-newline) rm "$F/002-y/stderr"; printf 'ca-certs: unusable bundle BUNDLE\nand a second line' > "$F/002-y/stderr-raw"; bad=002-y ;;
    no-anchor-file) rm "$F/002-y/out/system/current/keychain-anchors.pem"; bad=002-y ;;
    stray-uid) mkdir -p "$F/001-x/out/uid/7/current"; bad=001-x ;;
  esac
  if runmini; then fail "the runner passed a compiler with $v: $(cat "$T/mini.out")"; fi
  grep -q "^not ok $bad: " "$T/mini.out" || fail "the runner did not name $bad for $v: $(cat "$T/mini.out")"
done

echo "trust-cases: ok"
