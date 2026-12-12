#!/bin/sh
# platform: host-agnostic -- python3 and openssl
# spec: docs/TRUST-POLICY.md #14 -- build/onecrl.py turns OneCRL and CCADB into blocked.md, blocked/ and blocked.entries
set -eu
R="$(cd "$(dirname "$0")/.." && pwd)"
. "$R/tests/lib/assert.sh"
T="$(mktemp -d "${TMPDIR:-/tmp}/caonecrl.XXXXXX")"
trap 'rm -rf "$T"' EXIT
G="$R/build/onecrl.py"
NOW=2026-10-28

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$T/ca.key" -out "$T/ca.pem" \
  -days 30 -subj "/O=Test Org/CN=Test Root" >/dev/null 2>&1
n=0
for c in X Z W V1 V2 V3 V4 V5 V6; do
  n=$((n + 1))
  case "$c" in V*) subj="/O=Filler Org/CN=Sub $c" ;; *) subj="/O=Test Org/CN=Sub $c" ;; esac
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$T/$c.key" -out "$T/$c.csr" \
    -subj "$subj" >/dev/null 2>&1
  openssl x509 -req -in "$T/$c.csr" -CA "$T/ca.pem" -CAkey "$T/ca.key" -set_serial "$((4660 + n))" -days 30 \
    -out "$T/$c.pem" >/dev/null 2>&1
done
# spec: build/onecrl.py -- Y's subject has no CN, so its row names the subject's O, its pipe made a slash
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$T/Y.key" -out "$T/Y.csr" \
  -subj "/O=Pipe|Org" >/dev/null 2>&1
openssl x509 -req -in "$T/Y.csr" -CA "$T/ca.pem" -CAkey "$T/ca.key" -set_serial 9999 -days 30 -out "$T/Y.pem" >/dev/null 2>&1
fp() { openssl x509 -noout -fingerprint "-$1" -in "$T/$2.pem" | sed 's/.*=//' | tr -d :; }
for c in X Y Z W V1 V2 V3 V4 V5 V6; do eval "S256_$c=\$(fp sha256 $c); S1_$c=\$(fp sha1 $c)"; done

# spec: build/onecrl.py -- the fixture values, computed here: a DER walk for issuer, subject and
#       serial; OneCRL's key hash straight from openssl, so the generator's own SPKI walk is checked against it
cat > "$T/fixture.py" <<'EOF'
import base64, csv, hashlib, json, subprocess, sys
T, fillers = sys.argv[1], int(sys.argv[2])
def b64(b): return base64.b64encode(b).decode()
def der(c): return subprocess.run(['openssl', 'x509', '-in', f'{T}/{c}.pem', '-outform', 'DER'], capture_output=True, check=True).stdout
def tlv(b, i):
    t, l, j = b[i], b[i + 1], i + 2
    if l & 0x80: n = l & 0x7f; l = int.from_bytes(b[j:j + n], 'big'); j += n
    return t, j, j + l
def parts(c):
    b = der(c); _, s, _ = tlv(b, 0); _, i, e = tlv(b, s); out = []
    while i < e:
        t, cs, ce = tlv(b, i); out.append((t, b[i:ce], b[cs:ce])); i = ce
    if out[0][0] == 0xa0: out = out[1:]
    return {'serial': out[0][2], 'issuer': out[2][1], 'subject': out[4][1]}
def keyhash(c):
    spki = subprocess.run(f"openssl x509 -in '{T}/{c}.pem' -noout -pubkey | openssl pkey -pubin -outform DER", shell=True, capture_output=True, check=True).stdout
    return b64(hashlib.sha256(spki).digest())
def bug(n): return {'bug': f'https://bugzilla.mozilla.org/show_bug.cgi?id={n}', 'who': '', 'why': '', 'name': '', 'created': '2025-01-01T00:00:00Z'}
def by_serial(c, n):
    p = parts(c); return {'issuerName': b64(p['issuer']), 'serialNumber': b64(p['serial']), 'details': bug(n), 'enabled': True}
recs = [by_serial('X', 1111),
        {'subject': b64(parts('Y')['subject']), 'pubKeyHash': keyhash('Y'), 'details': bug(2222), 'enabled': True},
        by_serial('Z', 3333)]
recs += [by_serial(f'V{k}', 6000 + k) for k in range(1, 7)]
recs[-1]['details']['bug'] = ''
recs[-2]['details']['bug'] = '6005'
recs += [dict(by_serial('Z', 3333)) for _ in range(fillers)]
gap = lambda n, name, created: {'issuerName': b64(b'0\x00'), 'serialNumber': b64(bytes([n % 256])), 'enabled': True,
                                'details': {'bug': f'https://bugzilla.mozilla.org/show_bug.cgi?id={n}', 'name': name, 'created': created}}
recs += [gap(4444, 'Recent Gap CA', '2026-09-28T00:00:00Z'), gap(5555, 'Old Gap CA', '2023-10-28T00:00:00Z')]
for k, r in enumerate(recs): r['id'] = f'rec-{k}'; r['last_modified'] = 1792622041776 - k
json.dump({'data': recs}, open(f'{T}/onecrl.json', 'w'))
for c in 'XYZW':
    p = parts(c); print(f"{c} {b64(p['issuer'])} {b64(p['serial'])}")
REVOKED = ["CA Owner","Revocation Status","RFC 5280 Revocation Reason Code","Date of Revocation","OneCRL Status","Certificate Serial Number","CA Owner/Certificate Name","Certificate Issuer Common Name","Certificate Issuer Organization","Certificate Subject Common Name","Certificate Subject Organization","SHA-256 Fingerprint","Subject + SPKI SHA256","Valid From [GMT]","Valid To [GMT]","Public Key Algorithm","Signature Hash Algorithm","CRL URL(s)","Alternate CRL","Comments","PEM Info"]
ALL = ["CA Owner","Parent Name","Certificate Name","Certificate Issuer Common Name","Certificate Issuer Organization","Certificate Subject Common Name","Certificate Subject Organization","Certificate Serial Number","SHA-256 Fingerprint","Valid From [GMT]","Valid To [GMT]","PEM Info"]
def row(c, cn, org, until):
    fp = subprocess.run(['openssl', 'x509', '-in', f'{T}/{c}.pem', '-noout', '-fingerprint', '-sha256'], capture_output=True, text=True, check=True).stdout
    return {'Certificate Issuer Common Name': 'Test Root', 'Certificate Issuer Organization': 'Test Org',
            'Certificate Subject Common Name': cn, 'Certificate Subject Organization': org,
            'SHA-256 Fingerprint': fp.split('=')[1].strip().replace(':', ''), 'Valid To [GMT]': until,
            'PEM Info': "'" + open(f'{T}/{c}.pem').read().strip() + "'"}
def rewrap(r):
    body = ''.join(r['PEM Info'].strip("'").splitlines()[1:-1])
    lines = ['-----BEGIN CERTIFICATE-----'] + [body[i:i + 40] for i in range(0, len(body), 40)] + ['-----END CERTIFICATE-----']
    return dict(r, **{'PEM Info': "'" + '\r\n'.join(lines) + "'"})
def write(name, header, rows):
    with open(f'{T}/{name}', 'w', newline='') as f:
        w = csv.DictWriter(f, header, quoting=csv.QUOTE_ALL, restval=''); w.writeheader(); w.writerows(rows)
write('revoked.csv', REVOKED, [row('X', 'Sub X', 'Test Org', '2031 Mar 15'), row('Z', 'Sub Z', 'Test Org', '2020 Jan 01')])
write('all.csv', ALL, [row('X', 'Sub X', 'Test Org', '2031 Mar 15'), row('Y', '', 'Pipe|Org', '2030 Jan 01'),
                       row('W', 'Sub W', 'Test Org', '2030 Jan 01')]
                      # spec: build/onecrl.py pem_der -- CCADB wraps V1's PEM at 40 columns with CRLFs; blocked/ gets it in 64
                      + [rewrap(row('V1', 'Sub V1', 'Filler Org', '2029 Jun 30'))]
                      + [row(f'V{k}', f'Sub V{k}', 'Filler Org', '2029 Jun 30') for k in range(2, 4)]
                      # spec: build/onecrl.py -- CCADB gives V4's issuer no CN, so its row names the issuer's O
                      + [dict(row('V4', 'Sub V4', 'Filler Org', '2029 Jun 30'), **{'Certificate Issuer Common Name': ''})]
                      + [row(f'V{k}', f'Sub V{k}', 'Filler Org', '2029 Jun 30') for k in range(5, 7)])
write('nopem.csv', [h for h in ALL if h != 'PEM Info'], [])
bad = dict(row('W', 'Sub W', 'Test Org', '2030 Jan 01'), **{'SHA-256 Fingerprint': 'AB' * 32, 'Certificate Subject Common Name': 'Sub Garbled',
                                                         'PEM Info': "'-----BEGIN CERTIFICATE-----\nMIIBAgMEBQ==\n-----END CERTIFICATE-----'"})
gone = dict(row('W', 'Sub W', 'Test Org', '2030 Jan 01'), **{'SHA-256 Fingerprint': 'CD' * 32, 'Certificate Subject Common Name': 'Sub Pemless', 'PEM Info': ''})
blank = lambda cn: dict(row('W', 'Sub W', 'Test Org', '2030 Jan 01'), **{'SHA-256 Fingerprint': '', 'Certificate Subject Common Name': cn, 'PEM Info': ''})
write('unreadable.csv', ALL, [bad, gone, bad, blank('Sub Blank One'), blank('Sub Blank Two')])
EOF
# spec: build/onecrl.py -- 788 fillers plus 11 records is 799, one short of the guard
python3 -I "$T/fixture.py" "$T" 788 >/dev/null
mv "$T/onecrl.json" "$T/short.json"
# spec: docs/TRUST-POLICY.md #14 -- Mozilla's packaged Firefox dump held 920 records on 2026-12-01.
python3 -I "$T/fixture.py" "$T" 909 > "$T/der"
: > "$T/empty.csv"
gen() {  # REPO [ARG...]: run the generator on the fixtures, writing into REPO
  _repo="$1"; shift
  python3 -I "$G" --onecrl "$T/onecrl.json" --ccadb "$T/revoked.csv" --ccadb "$T/all.csv" --now "$NOW" --repo "$_repo" "$@"
}
mkdir "$T/repo"
gen "$T/repo" > "$T/out" 2>&1 || { cat "$T/out" >&2; fail "the generator failed on good input"; }
M="$T/repo/blocked.md"; E="$T/repo/blocked.entries"

scenario "matches by issuer and serial"
[ -f "$T/repo/blocked/$S256_X.pem" ] || fail "blocked/ lacks X, which an issuer+serial record names"
read -r _ iss ser <<EOF
$(grep '^X ' "$T/der")
EOF
grep -qx "$S256_X $S1_X $iss $ser" "$E" || fail "blocked.entries lacks X as '$S256_X $S1_X $iss $ser':
$(cat "$E")"

scenario "matches by subject and key"
[ -f "$T/repo/blocked/$S256_Y.pem" ] || fail "blocked/ lacks Y, which a subject+key record names"
grep -q "^$S256_Y $S1_Y " "$E" || fail "blocked.entries lacks Y"
grep -q "^| Pipe/Org, signed by Test Root | \`$S256_Y\` | " "$M" || fail "Y's row must name its subject's O, its pipe a slash:
$(cat "$M")"

scenario "writes each PEM re-encoded from its DER, 64 columns, whatever CCADB's wrapping"
for c in X Y V1 V2 V3 V4 V5 V6; do
  eval "s=\$S256_$c"
  cmp -s "$T/$c.pem" "$T/repo/blocked/$s.pem" || fail "blocked/$s.pem ($c) is not the canonical PEM openssl writes:
$(cat "$T/repo/blocked/$s.pem")"
done

scenario "drops expired and unlisted"
for c in Z W; do
  eval "s=\$S256_$c"
  [ ! -f "$T/repo/blocked/$s.pem" ] || fail "blocked/ has $c"
  ! grep -q "$s" "$M" "$E" || fail "blocked.md or blocked.entries lists $c"
done
[ "$(ls "$T/repo/blocked" | wc -l | tr -d ' ')" -eq 8 ] || fail "blocked/ should hold X, Y and the six V certificates: $(ls "$T/repo/blocked")"
[ "$(grep -vc '^#' "$E")" -eq 8 ] || fail "blocked.entries should have 8 lines"
[ "$(grep -v '^#' "$E" | LC_ALL=C sort)" = "$(grep -v '^#' "$E")" ] || fail "blocked.entries is not sorted by SHA-256"

scenario "cites each record's bug"
grep -qx "| Sub X, signed by Test Root | \`$S256_X\` | \[1111\](https://bugzilla.mozilla.org/show_bug.cgi?id=1111) | 2031 |" "$M" \
  || fail "X's row must cite bug 1111 and expire in 2031:
$(cat "$M")"
grep -q "^| Pipe/Org, signed by Test Root | \`$S256_Y\` | \[2222\](https://bugzilla.mozilla.org/show_bug.cgi?id=2222) | 2030 |\$" "$M" || fail "Y's row must cite bug 2222"
grep -q "^| Sub V3, signed by Test Root | \`$S256_V3\` | \[6003\](https://bugzilla.mozilla.org/show_bug.cgi?id=6003) | 2029 |\$" "$M" || fail "V3's row must cite bug 6003"
grep -q "^| Sub V4, signed by Test Org | \`$S256_V4\` | " "$M" || fail "V4's issuer has no CN in CCADB, so its row must name the issuer's O"
grep -q '^| Intermediate | SHA-256 | Bug | Expires |$' "$M" || fail "blocked.md's table header is not | Intermediate | SHA-256 | Bug | Expires |"
grep -q 'build/onecrl.sh' "$M" || fail "blocked.md must say build/onecrl.sh generated it"
! grep -q "$NOW\|2026-10-21" "$M" "$E" || fail "blocked.md and blocked.entries must not carry the run date or OneCRL's last_modified: the bot would propose a change every day"

scenario "spells out a bare-number bug"
grep -q "^| Sub V5, signed by Test Root | \`$S256_V5\` | \[6005\](https://bugzilla.mozilla.org/show_bug.cgi?id=6005) | 2029 |\$" "$M" \
  || fail "V5's record gives its bug as a bare number, so its row must link it in full"

scenario "cites the record itself when it has no bug"
grep -q "^| Sub V6, signed by Test Root | \`$S256_V6\` | \[OneCRL\](https://firefox.settings.services.mozilla.com/v1/buckets/security-state/collections/onecrl/records/rec-8) | 2029 |\$" "$M" \
  || fail "V6's record cites no bug, so its row must link the OneCRL record itself"

scenario "reports the gap"
grep -q '\*\*2 OneCRL records\*\*' "$M" || fail "blocked.md must count 2 unmatched records:
$(cat "$M")"
grep -q 'Recent Gap CA' "$M" && grep -q 'id=4444' "$M" || fail "blocked.md must list the recent unmatched record by bug and name"
! grep -q 'Old Gap CA\|id=5555' "$M" || fail "blocked.md lists an unmatched record older than 365 days"

scenario "is deterministic"
cp -R "$T/repo" "$T/before"
gen "$T/repo" >/dev/null 2>&1 || fail "a second run failed"
diff -r "$T/before" "$T/repo" || fail "a second run on the same input changed the output"
mkdir "$T/repo2"
gen "$T/repo2" >/dev/null 2>&1 || fail "a run into a fresh directory failed"
diff -r "$T/before" "$T/repo2" || fail "two runs into fresh directories differ"

scenario "changes only when the data does"
mkdir "$T/later"
python3 -I "$G" --onecrl "$T/onecrl.json" --ccadb "$T/revoked.csv" --ccadb "$T/all.csv" --now 2026-10-29 --repo "$T/later" >/dev/null 2>&1 \
  || fail "a run a day later failed"
diff -r "$T/before" "$T/later" || fail "a run a day later, with nothing expiring and no gap entry aging out, changed the output"
python3 -I - "$T/onecrl.json" "$T/touched.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
for r in d['data']: r['last_modified'] += 86400000
json.dump(d, open(sys.argv[2], 'w'))
PY
mkdir "$T/touched"
python3 -I "$G" --onecrl "$T/touched.json" --ccadb "$T/revoked.csv" --ccadb "$T/all.csv" --now "$NOW" --repo "$T/touched" >/dev/null 2>&1 \
  || fail "a run on a re-stamped OneCRL failed"
diff -r "$T/before" "$T/touched" || fail "OneCRL's last_modified alone changed the output"

# spec: docs/TRUST-POLICY.md #14 -- time-driven changes alone (a certificate expiring, a gap entry aging past
#       365 days) leave the committed files alone; the next real change sweeps them up
scenario "leaves the committed files alone when only time has passed"
cp -R "$T/before" "$T/aged"
gen "$T/aged" --now 2027-10-01 > "$T/out" 2>&1 || fail "a run with a gap entry aged past 365 days failed: $(cat "$T/out")"
diff -r "$T/before" "$T/aged" || fail "a gap entry aging past 365 days, and nothing else, changed the committed files"
cp -R "$T/before" "$T/expired"
python3 -I "$G" --onecrl "$T/onecrl.json" --ccadb "$T/revoked.csv" --ccadb "$T/all.csv" --now 2029-07-01 --repo "$T/expired" > "$T/out" 2>&1 \
  || fail "a run with six certificates expired and a gap entry aged out failed: $(cat "$T/out")"
diff -r "$T/before" "$T/expired" || fail "certificates expiring and a gap entry aging out, and nothing else, changed the committed files"

scenario "sweeps the time-driven changes with the next real one"
read -r _ wiss wser <<EOF
$(grep '^W ' "$T/der")
EOF
python3 -I - "$T/onecrl.json" "$T/plusw.json" "$wiss" "$wser" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
d['data'].append({'id': 'rec-w', 'last_modified': 1, 'issuerName': sys.argv[3], 'serialNumber': sys.argv[4], 'enabled': True,
                  'details': {'bug': 'https://bugzilla.mozilla.org/show_bug.cgi?id=7777', 'created': '2029-06-01T00:00:00Z'}})
json.dump(d, open(sys.argv[2], 'w'))
PY
cp -R "$T/before" "$T/swept"
python3 -I "$G" --onecrl "$T/plusw.json" --ccadb "$T/revoked.csv" --ccadb "$T/all.csv" --now 2029-07-01 --repo "$T/swept" \
  > "$T/out" 2>&1 || fail "a run with a new block and six expiries failed: $(cat "$T/out")"
[ "$(ls "$T/swept/blocked" | LC_ALL=C sort | tr '\n' ' ')" = "$(printf '%s.pem\n' "$S256_X" "$S256_Y" "$S256_W" | LC_ALL=C sort | tr '\n' ' ')" ] \
  || fail "a new block must bring in W and sweep out the six expired V certificates: $(ls "$T/swept/blocked")"
grep -q "$S256_W" "$T/swept/blocked.md" && grep -q "$S256_W" "$T/swept/blocked.entries" || fail "the new block's row or entry is missing"
! grep -q "$S256_V1" "$T/swept/blocked.md" "$T/swept/blocked.entries" || fail "the expired V1 is still listed after a real change"
! grep -q 'Recent Gap CA' "$T/swept/blocked.md" || fail "the gap entry aged past 365 days is still listed after a real change"

scenario "guards"
refuses() {  # REPO WHY ARG...: the generator exits 1 naming WHY and leaves REPO as it was
  _repo="$1"; _why="$2"; shift 2
  rm -rf "$T/snap"; cp -R "$_repo" "$T/snap"
  _rc=0; python3 -I "$G" "$@" --now "$NOW" --repo "$_repo" > "$T/out" 2>&1 || _rc=$?
  [ "$_rc" -eq 1 ] || fail "expected exit 1 ($_why), got $_rc: $(cat "$T/out")"
  grep -qi "$_why" "$T/out" || fail "the refusal does not name '$_why': $(cat "$T/out")"
  diff -r "$T/snap" "$_repo" || fail "a refused run ($_why) changed the repo"
}
refuses "$T/repo" "fewer than 800" --onecrl "$T/short.json" --ccadb "$T/revoked.csv" --ccadb "$T/all.csv"
refuses "$T/repo" "empty" --onecrl "$T/onecrl.json" --ccadb "$T/empty.csv" --ccadb "$T/all.csv"
refuses "$T/repo" "PEM Info" --onecrl "$T/onecrl.json" --ccadb "$T/revoked.csv" --ccadb "$T/nopem.csv"
# spec: build/onecrl.py MAX_REMOVAL -- only removals of unexpired certificates count: W (CCADB lists it, unexpired,
#       but OneCRL no longer names it) and U (CCADB no longer lists it, no committed row says it expired) make 2 of
#       11, over 10%; Z, expired by CCADB, doesn't count
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$T/U.key" -out "$T/U.pem" \
  -days 30 -subj "/O=Test Org/CN=Sub U" >/dev/null 2>&1
S256_U="$(fp sha256 U)"
mkdir "$T/mass"; cp -R "$T/repo/blocked" "$T/mass/"
cp "$T/Z.pem" "$T/mass/blocked/$S256_Z.pem"; cp "$T/W.pem" "$T/mass/blocked/$S256_W.pem"; cp "$T/U.pem" "$T/mass/blocked/$S256_U.pem"
refuses "$T/mass" "mass removal" --onecrl "$T/onecrl.json" --ccadb "$T/revoked.csv" --ccadb "$T/all.csv"
grep -q "remove 2 unexpired" "$T/out" || fail "the guard must count only the 2 unexpired removals, not expired Z: $(cat "$T/out")"
gen "$T/mass" --allow-mass-removal > "$T/out" 2>&1 || fail "--allow-mass-removal still refused: $(cat "$T/out")"
[ ! -f "$T/mass/blocked/$S256_Z.pem" ] && [ ! -f "$T/mass/blocked/$S256_W.pem" ] && [ ! -f "$T/mass/blocked/$S256_U.pem" ] || fail "--allow-mass-removal kept stale files"
diff -r "$T/before/blocked" "$T/mass/blocked" || fail "--allow-mass-removal left a different blocked/"

scenario "a certificate CCADB no longer lists counts toward the guard unless its committed row has expired"
gone() {  # YEAR: a copy of before/ that also blocks U, which CCADB doesn't list, its row expiring in YEAR
  rm -rf "$T/gone"; cp -R "$T/before" "$T/gone"; cp "$T/U.pem" "$T/gone/blocked/$S256_U.pem"
  printf '| Sub U, signed by Test Org | `%s` | [1](https://bugzilla.mozilla.org/show_bug.cgi?id=1) | %s |\n' "$S256_U" "$1" >> "$T/gone/blocked.md"
}
gone 2031
refuses "$T/gone" "mass removal" --onecrl "$T/onecrl.json" --ccadb "$T/revoked.csv" --ccadb "$T/all.csv"
gone 2025
gen "$T/gone" > "$T/out" 2>&1 || fail "removing a certificate whose committed row expired in 2025 tripped the guard: $(cat "$T/out")"
diff -r "$T/before" "$T/gone" || fail "the expired U must be swept, leaving the fresh output"

scenario "names the CCADB rows it cannot read"
mkdir "$T/unread"
python3 -I "$G" --onecrl "$T/onecrl.json" --ccadb "$T/revoked.csv" --ccadb "$T/all.csv" --ccadb "$T/unreadable.csv" \
  --now "$NOW" --repo "$T/unread" > "$T/out" 2>&1 || fail "a CCADB row with no PEM, or a PEM that does not parse, failed the run: $(cat "$T/out")"
U="$T/unread/blocked.md"
grep -q '\*\*4 CCADB rows\*\*' "$U" || fail "blocked.md must count the 4 CCADB rows it could not read, once each, two blank SHA-256s apart:
$(cat "$U")"
grep -q "^| \`ABABABAB[0-9A-F]*\` | Sub Garbled |\$" "$U" || fail "blocked.md must name the row whose PEM does not parse by SHA-256 and subject"
grep -q "^| \`CDCDCDCD[0-9A-F]*\` | Sub Pemless |\$" "$U" || fail "blocked.md must name the row with no PEM by SHA-256 and subject"
grep -q '^| `` | Sub Blank One |$' "$U" && grep -q '^| `` | Sub Blank Two |$' "$U" \
  || fail "two CCADB rows with no SHA-256 must both be named, not merged into one"
grep -q '\*\*0 CCADB rows\*\*' "$M" || fail "blocked.md from readable input must still say how many CCADB rows it could not read"

scenario "names bad input instead of a traceback"
printf '{"data": [%s]}' "$(yes '"not a record"' | head -1000 | paste -sd, -)" > "$T/strings.json"
refuses "$T/repo" "onecrl:" --onecrl "$T/strings.json" --ccadb "$T/revoked.csv" --ccadb "$T/all.csv"
! grep -q Traceback "$T/out" || fail "a OneCRL download of strings, not records, printed a traceback: $(cat "$T/out")"

scenario "the bot runs daily, before reconcile, and can't skip the guards"
Y="$R/.github/workflows/onecrl.yml"
[ -f "$Y" ] || fail "no .github/workflows/onecrl.yml"
grep -q "^    - cron: '17 5 \* \* \*'\$" "$Y" || fail "onecrl.yml must run daily at 05:17 UTC, two hours before reconcile.yml's 07:17, so its PR's checks finish first"
grep -q '^ *sh build/onecrl.sh' "$Y" || fail "onecrl.yml must run sh build/onecrl.sh"
mass="$(grep -v '^[[:space:]]*#' "$Y" | grep -e '--allow-mass-removal' || :)"
[ -n "$mass" ] || fail "onecrl.yml must pass --allow-mass-removal when the dispatch input asks"
printf '%s\n' "$mass" | grep -v 'inputs.allow_mass_removal' | grep -q . \
  && fail "--allow-mass-removal appears outside the allow_mass_removal dispatch input: $mass"
propose="$(sed -n '/^  propose:/,$p' "$Y")"
[ -n "$propose" ] || fail "onecrl.yml has no propose job"
! printf '%s\n' "$propose" | grep -v '^[[:space:]]*#' | grep -Eq '(sh|python3[^ ]*) +([^ ]+ +)*[^ ]*build/onecrl\.(sh|py)' \
  || fail "the propose job, which holds the App token, must not run the generator: it reads no upstream bytes"

scenario "the bot's run goes red on what the PR's checks would refuse, and on a PR that never merges"
generate="$(sed -n '/^  generate:/,/^  propose:/p' "$Y" | grep -v '^[[:space:]]*#')"
printf '%s\n' "$generate" | grep -q '^ *sh tests/blocked\.sh$' || fail "the generate job must run sh tests/blocked.sh on what it generated"
printf '%s\n' "$generate" | grep -q '^ *sh build/build-bundle\.sh$' || fail "the generate job must run sh build/build-bundle.sh, whose refusals (trusted by Mozilla, AquaTransport conflicts) the PR's build would hit"
code="$(printf '%s\n' "$propose" | grep -v '^[[:space:]]*#')"
! printf '%s\n' "$code" | grep -Eq '(^|[;&|] *| )(sh|bash|python3[^ ]*) +[^ ]*(build|tests)/' \
  || fail "the propose job, which holds the App token, must run no repo code"
! printf '%s\n' "$propose" | sed -n '1,/steps:/p' | grep -q "if: needs.generate.outputs.changed == 'true'" \
  || fail "the propose job must run when nothing changed too, to close a stale onecrl/update PR"
printf '%s\n' "$code" | grep -q 'gh pr close' || fail "the propose job must close an open onecrl/update PR when the generated list equals main"
printf '%s\n' "$code" | grep -q 'createdAt' && printf '%s\n' "$code" | grep -q '172800' \
  || fail "the propose job must fail when an open onecrl/update PR was created more than 2 days (172800 s) ago"

scenario "every list the bot proposes carries its own release note"
N="$R/build/onecrl-note.sh"
note() { sh "$N" "$1" "$2"; }
[ "$(note 9 4)" = "9 more intermediate certificates Mozilla has revoked are now blocked, and 4 that have expired or that Mozilla dropped are no longer blocked." ] \
  || fail "onecrl-note.sh 9 4 said: $(note 9 4)"
[ "$(note 1 0)" = "1 more intermediate certificate Mozilla has revoked is now blocked." ] || fail "onecrl-note.sh 1 0 said: $(note 1 0)"
[ "$(note 0 1)" = "1 blocked intermediate certificate that has expired or that Mozilla dropped is no longer blocked." ] \
  || fail "onecrl-note.sh 0 1 said: $(note 0 1)"
[ "$(note 0 3)" = "3 blocked intermediate certificates that have expired or that Mozilla dropped are no longer blocked." ] \
  || fail "onecrl-note.sh 0 3 said: $(note 0 3)"
for bad in "" "1" "1 2 3" "x 1" "1 -2"; do
  # shellcheck disable=SC2086 # spec: tests/onecrl.sh -- each $bad is a whole argument list
  if sh "$N" $bad >/dev/null 2>&1; then fail "onecrl-note.sh accepted bad usage: '$bad'"; fi
done
if [ -n "${SHIPYARD_SCRIPTS:-}" ] && [ -f "$SHIPYARD_SCRIPTS/check-release-sentence.sh" ]; then
  for p in "9 4" "1 1" "1 0" "0 1" "5 0" "0 3" "0 0" "12345 6789"; do
    # shellcheck disable=SC2086 # spec: tests/onecrl.sh -- $p is the two counts
    note $p > "$T/note"
    sh "$SHIPYARD_SCRIPTS/check-release-sentence.sh" "$T/note" || fail "onecrl-note.sh $p wrote a note the release would refuse"
  done
fi
printf '%s\n' "$generate" | grep -q '^ *sh build/onecrl-note\.sh "\$added" "\$removed" > "\$note"$' \
  || fail "the generate job must write the change's note with build/onecrl-note.sh: propose runs no repo code"
printf '%s\n' "$generate" | grep -q 'check-release-sentence\.sh" "\$note"' \
  || fail "the generate job must check its note as the release will"
printf '%s\n' "$generate" | grep -q '^ *release-notes/next/changes/onecrl-\*$' \
  || fail "generate's artifact must carry the note to propose"
printf '%s\n' "$code" | grep -q '^ *git add -- release-notes/next/changes$' \
  || fail "the propose job must commit the note with the list"

echo "onecrl: ok"
