#!/bin/sh
# platform: host-agnostic -- portable mode of ca-certs-compile, built with the host cc
# spec: src/compile/main.c (command line), src/compile/write.c (outputs), src/compile/resolve.c (resolution)
set -eu
R="$(cd "$(dirname "$0")/.." && pwd)"
. "$R/tests/lib/assert.sh"
T="$(mktemp -d "${TMPDIR:-/tmp}/cacli.XXXXXX")"
trap 'rm -rf "$T"' EXIT
S="$R/src/compile"
FX="$R/tests/fixtures/compile"
# platform: on Darwin main.c links the Security.framework reader (production mode); elsewhere it is left out
case "$(uname -s)" in Darwin) darwin=yes ;; *) darwin=no ;; esac
set --
for f in "$S"/*.c; do
  case "$(basename "$f")" in macos_*.c) [ "$darwin" = yes ] || continue ;; esac
  set -- "$@" "$f"
done
[ "$darwin" = no ] || set -- "$@" -framework Security -framework CoreFoundation
${CC:-cc} -std=c99 -Wall -Werror -o "$T/ca-certs-compile" "$@" || fail "ca-certs-compile did not build"
B="$T/ca-certs-compile"

# spec: src/compile/write.c take_lock -- every run is bounded: a deadlocked lock fails the test instead of hanging it; the watchdog starts in a subshell, so it is no job of this shell's, and exits once its run is gone
LIMIT=30
watchdog() {
  i=0
  while kill -0 "$1" 2>/dev/null; do
    i=$((i + 1))
    if [ "$i" -gt "$LIMIT" ]; then kill -9 "$1" 2>/dev/null; exit 0; fi
    sleep 1
  done
}
bounded() {
  o="$1" e="$2"; shift 2
  "$B" "$@" >"$o" 2>"$e" &
  p=$!
  ( watchdog "$p" >/dev/null 2>&1 </dev/null & ) || fail "could not start a watchdog"
  rc=0; wait "$p" || rc=$?
  return "$rc"
}

scenario "setup: entries anchoring root.der (admin and user), a bundle holding root2.der, inter.der withdrawn, nothing blocked."
mkdir -p "$T/case/certs" "$T/distrust" "$T/blocked"
cp "$FX/root.der" "$FX/inter.der" "$T/case/certs/"
printf 'entry=admin certs/root.der []\nentry=user certs/root.der []\n' > "$T/case/entries"
printf 'entry=admin certs/root.der []\n' > "$T/case/entries-admin"
pem() { openssl x509 -inform DER -in "$1"; }
pem "$FX/root.der" > "$T/root.pem"
pem "$FX/root2.der" > "$T/bundle.pem"
pem "$FX/inter.der" > "$T/distrust/inter.pem"
. "$(dirname "$0")/../trust-cases/lib.sh"
# spec: trust-cases/lib.sh tc_openssl -- tbs-sha256 needs OpenSSL 3 (dgst -r); 10.9's openssl is 0.9.8
OPENSSL="$(tc_openssl)" || fail "no OpenSSL 3 for the tbs-sha256 cases"
# spec: trust-cases/CONSUMER.md rule 2 -- format 2's three deny lines for the certificate in DER file $1
deny3() {
  printf 'sha1 %s\nsha256 %s\ntbs-sha256 %s\n' "$(fp sha1 "$1")" "$(fp sha256 "$1")" \
    "$(tc_tbs "$1" | "$OPENSSL" dgst -sha256 -r | cut -d' ' -f1)"
}
fp() { openssl x509 -inform DER -in "$2" -noout -fingerprint "-$1" | sed 's/.*=//' | tr -d : | tr 'A-F' 'a-f'; }

compile() {
  out="$1"; shift
  bundle="$T/bundle.pem"
  if [ $# -gt 0 ]; then bundle="$1"; shift; fi
  bounded "$T/stdout" "$T/err" --entries "$T/case/entries" --bundle "$bundle" \
    --distrust "$T/distrust" --blocked "$T/blocked" --out "$out" "$@"
}
mode() { ls -ld "$1" | cut -c1-10; }
complete() {
  for f in format keychain-anchors.pem bundle-anchors.pem deny inputs; do
    [ -f "$1/$f" ] || fail "$1 lacks $f"
  done
  [ "$(cat "$1/format")" = "mavergreen-trust 2" ] || fail "$1/format is wrong"
}
target() { ls -l "$1" | sed 's/.* -> //'; }

scenario "writes_layout"
O="$T/o1"
( umask 077; compile "$O" ) || fail "writes_layout: exit $?"
[ -L "$O/system/current" ] || fail "writes_layout: current is not a symlink"
[ "$(target "$O/system/current")" = build-1 ] || fail "writes_layout: current -> $(target "$O/system/current")"
complete "$O/system/current"
[ "$(od -c "$O/system/current/format" | head -1)" = "$(printf 'mavergreen-trust 2\n' | od -c | head -1)" ] \
  || fail "writes_layout: format is not exactly one line"
for d in "$O" "$O/system" "$O/system/build-1"; do
  [ "$(mode "$d")" = drwxr-xr-x ] || fail "writes_layout: $d is $(mode "$d")"
done
for f in "$O/.lock" "$O/system/build-1"/*; do
  [ "$(mode "$f")" = -rw-r--r-- ] || fail "writes_layout: $f is $(mode "$f")"
done
cmp -s "$O/system/current/keychain-anchors.pem" "$T/root.pem" || fail "writes_layout: keychain-anchors.pem"
cmp -s "$O/system/current/bundle-anchors.pem" "$T/bundle.pem" || fail "writes_layout: bundle-anchors.pem"
# spec: trust-cases/CONSUMER.md rule 2 -- format 2 adds the SHA-256 of the tbsCertificate as the bytes hold it
tbs256="$(tc_tbs "$FX/inter.der" | "$OPENSSL" dgst -sha256 -r | cut -d' ' -f1)"
printf 'sha1 %s\nsha256 %s\ntbs-sha256 %s\n' "$(fp sha1 "$FX/inter.der")" "$(fp sha256 "$FX/inter.der")" "$tbs256" \
  | LC_ALL=C sort > "$T/want-deny"
cmp -s "$O/system/current/deny" "$T/want-deny" || fail "writes_layout: deny"
echo "ok writes_layout"

scenario "gc_keeps_two"
O="$T/o2"
for i in 1 2 3; do compile "$O" || fail "gc_keeps_two: run $i exit $?"; done
[ "$(cd "$O/system" && echo build-*)" = "build-2 build-3" ] || fail "gc_keeps_two: $(cd "$O/system" && echo build-*)"
[ "$(target "$O/system/current")" = build-3 ] || fail "gc_keeps_two: current"
echo "ok gc_keeps_two"

scenario "interrupted_write_keeps_current"
O="$T/o3"
compile "$O" || fail "interrupted_write_keeps_current: first run"
# platform: in POSIX sh an assignment before a function call may outlive the call, so this one runs in a subshell
rc=0; ( CA_CERTS_COMPILE_FAIL_AFTER=keychain-anchors.pem; export CA_CERTS_COMPILE_FAIL_AFTER; compile "$O" ) || rc=$?
[ "$rc" = 1 ] || fail "interrupted_write_keeps_current: hooked run exit $rc"
[ "$(target "$O/system/current")" = build-1 ] || fail "interrupted_write_keeps_current: current moved"
complete "$O/system/current"
[ -d "$O/system/build-2.tmp" ] || fail "interrupted_write_keeps_current: no leftover tmp to test"
compile "$O" || fail "interrupted_write_keeps_current: recovery run: $(cat "$T/err")"
[ "$(cd "$O/system" && echo *.tmp)" = "*.tmp" ] || fail "interrupted_write_keeps_current: tmp left"
complete "$O/system/current"
echo "ok interrupted_write_keeps_current"

scenario "concurrent_compiles_serialize"
O="$T/o4"
pids=""
for i in 1 2 3 4 5; do
  "$B" --entries "$T/case/entries" --bundle "$T/bundle.pem" --distrust "$T/distrust" \
    --blocked "$T/blocked" --out "$O" >"$T/c$i.out" 2>"$T/c$i.err" &
  pids="$pids $!"
done
for p in $pids; do ( watchdog "$p" >/dev/null 2>&1 </dev/null & ) || fail "could not start a watchdog"; done
for p in $pids; do wait "$p" || fail "concurrent_compiles_serialize: a run failed: $(cat "$T"/c*.err)"; done
[ -L "$O/system/current" ] || fail "concurrent_compiles_serialize: no current"
complete "$O/system/current"
for d in "$O/system"/build-*; do complete "$d"; done
[ "$(cd "$O/system" && echo build-*)" = "build-4 build-5" ] || fail "concurrent_compiles_serialize: $(cd "$O/system" && echo build-*)"
echo "ok concurrent_compiles_serialize"

scenario "bad_bundle_one_line: malformed, certificate-free and unreadable bundles"
printf -- '-----BEGIN CERTIFICATE-----\nnot*base64\n-----END CERTIFICATE-----\n' > "$T/bad.pem"
printf 'no certificates here\n' > "$T/empty.pem"
mkdir "$T/dir.pem"
for b in "$T/bad.pem" "$T/empty.pem" "$T/dir.pem"; do
  O="$T/o5-$(basename "$b")"
  compile "$O" "$b" || fail "bad_bundle_one_line: $b exit $?"
  [ "$(wc -l < "$T/err" | tr -d ' ')" = 1 ] || fail "bad_bundle_one_line: $b stderr: $(cat "$T/err")"
  grep -qF "$b" "$T/err" || fail "bad_bundle_one_line: stderr does not name $b"
  complete "$O/system/current"
  [ ! -s "$O/system/current/bundle-anchors.pem" ] || fail "bad_bundle_one_line: $b bundle-anchors.pem not empty"
  [ -s "$O/system/current/deny" ] || fail "bad_bundle_one_line: $b deny is not current"
done
echo "ok bad_bundle_one_line"

scenario "missing_bundle_silent"
O="$T/o6"
compile "$O" "$T/no-such-bundle.pem" || fail "missing_bundle_silent: exit $?"
[ ! -s "$T/err" ] || fail "missing_bundle_silent: stderr: $(cat "$T/err")"
[ -f "$O/system/current/bundle-anchors.pem" ] && [ ! -s "$O/system/current/bundle-anchors.pem" ] \
  || fail "missing_bundle_silent: bundle-anchors.pem"
echo "ok missing_bundle_silent"

scenario "good_run_silent"
O="$T/o7"
compile "$O" || fail "good_run_silent: exit $?"
[ ! -s "$T/err" ] || fail "good_run_silent: stderr: $(cat "$T/err")"
[ ! -s "$T/stdout" ] || fail "good_run_silent: stdout: $(cat "$T/stdout")"
echo "ok good_run_silent"

scenario "uid_output"
O="$T/o8"
compile "$O" "$T/bundle.pem" --uid 501 || fail "uid_output: exit $?"
[ -L "$O/uid/501/current" ] || fail "uid_output: no uid/501/current"
complete "$O/uid/501/current"
[ ! -e "$O/system" ] || fail "uid_output: system/ was written"
for d in "$O/uid" "$O/uid/501"; do
  [ "$(mode "$d")" = drwxr-xr-x ] || fail "uid_output: $d is $(mode "$d")"
done
echo "ok uid_output"

scenario "no_user_settings_no_uid: --uid with no user-domain entry and no --user-plist writes no uid/N, and takes away one left from before (spec \"Outputs\": uid/<uid>/ exists only while that user has user-domain trust settings; trust-cases 061)"
O="$T/o8b"
compile "$O" "$T/bundle.pem" --uid 501 || fail "no_user_settings_no_uid: first run: exit $?"
[ -L "$O/uid/501/current" ] || fail "no_user_settings_no_uid: setup wrote no uid/501"
rc=0; bounded "$T/stdout" "$T/err" --entries "$T/case/entries-admin" --bundle "$T/bundle.pem" \
  --distrust "$T/distrust" --blocked "$T/blocked" --out "$O" --uid 501 || rc=$?
[ "$rc" = 0 ] || fail "no_user_settings_no_uid: exit $rc: $(cat "$T/err")"
[ ! -s "$T/err" ] || fail "no_user_settings_no_uid: stderr: $(cat "$T/err")"
[ ! -e "$O/uid/501" ] || fail "no_user_settings_no_uid: uid/501 is still there"
[ ! -e "$O/system" ] || fail "no_user_settings_no_uid: system/ was written"
O="$T/o8c"
rc=0; bounded "$T/stdout" "$T/err" --entries "$T/case/entries-admin" --bundle "$T/bundle.pem" \
  --distrust "$T/distrust" --blocked "$T/blocked" --out "$O" --uid 501 || rc=$?
[ "$rc" = 0 ] || fail "no_user_settings_no_uid: fresh: exit $rc: $(cat "$T/err")"
[ ! -e "$O/uid/501" ] && [ ! -e "$O/system" ] || fail "no_user_settings_no_uid: fresh: wrote an output"
echo "ok no_user_settings_no_uid"

scenario "inputs_sorted"
O="$T/o9"
pem "$FX/root2.der" > "$T/blocked/b.pem"
compile "$O" || fail "inputs_sorted: exit $?"
rm "$T/blocked/b.pem"
I="$O/system/current/inputs"
LC_ALL=C sort "$I" | cmp -s - "$I" || fail "inputs_sorted: not sorted"
[ "$(wc -l < "$I" | tr -d ' ')" = 3 ] || fail "inputs_sorted: $(cat "$I")"
sz() { wc -c < "$1" | tr -d ' '; }
grep -q "^$T/bundle.pem $(sz "$T/bundle.pem") [0-9][0-9]*\$" "$I" || fail "inputs_sorted: bundle line"
grep -q "^$T/distrust/inter.pem $(sz "$T/distrust/inter.pem") [0-9][0-9]*\$" "$I" || fail "inputs_sorted: distrust line"
grep -q "^$T/blocked/b.pem " "$I" || fail "inputs_sorted: blocked line"
echo "ok inputs_sorted"

scenario "inputs_prefix_rewrites: --inputs-prefix FROM=TO names inputs where they will be installed, keeping each size and mtime, and rewrites only a FROM that ends at a path component"
O="$T/o9p"
mt() { sed -n "s|^$1 [0-9][0-9]* \\([0-9][0-9]*\\)\$|\\1|p" "$2"; }
compile "$O" "$T/bundle.pem" --inputs-prefix "$T=/usr/local/mavergreen/ca-certs/share" \
  || fail "inputs_prefix_rewrites: exit $?: $(cat "$T/err")"
I="$O/system/current/inputs"
[ ! -s "$T/err" ] || fail "inputs_prefix_rewrites: stderr: $(cat "$T/err")"
if grep -q "^$T/" "$I"; then fail "inputs_prefix_rewrites: a build path survived: $(cat "$I")"; fi
grep -q "^/usr/local/mavergreen/ca-certs/share/bundle.pem $(sz "$T/bundle.pem") $(mt "$T/bundle.pem" "$T/o9/system/current/inputs")\$" "$I" \
  || fail "inputs_prefix_rewrites: bundle line: $(cat "$I")"
grep -q "^/usr/local/mavergreen/ca-certs/share/distrust/inter.pem $(sz "$T/distrust/inter.pem") [0-9][0-9]*\$" "$I" \
  || fail "inputs_prefix_rewrites: distrust line: $(cat "$I")"
LC_ALL=C sort "$I" | cmp -s - "$I" || fail "inputs_prefix_rewrites: not sorted after the rewrite"
compile "$T/o9q" "$T/bundle.pem" --inputs-prefix "${T%?}=/x" || fail "inputs_prefix_rewrites: partial-component run: $(cat "$T/err")"
grep -q "^$T/bundle.pem " "$T/o9q/system/current/inputs" \
  || fail "inputs_prefix_rewrites: a FROM ending mid-component must not match: $(cat "$T/o9q/system/current/inputs")"
rc=0; compile "$T/o9r" "$T/bundle.pem" --inputs-prefix "no-equals-sign" || rc=$?
[ "$rc" = 2 ] || fail "inputs_prefix_rewrites: --inputs-prefix without FROM=TO must exit 2, exit $rc"
echo "ok inputs_prefix_rewrites"

scenario "usage_exits_2"
O="$T/o10"
for args in "--bundle $T/bundle.pem --distrust $T/distrust --blocked $T/blocked --out $O --entries" \
            "--entries $T/case/entries --bundle $T/bundle.pem --distrust $T/distrust --blocked $T/blocked" \
            "--entries $T/case/entries --bundle $T/bundle.pem --distrust $T/distrust --blocked $T/blocked --out $O --uid x" \
            "--entries $T/case/entries --bundle $T/bundle.pem --distrust $T/distrust --blocked $T/blocked --out $O --frobnicate" \
            "--bundle $T/bundle.pem --out $O"; do
  # shellcheck disable=SC2086
  rc=0; bounded "$T/stdout" "$T/err" $args || rc=$?
  [ "$rc" = 2 ] || fail "usage_exits_2: '$args' exit $rc"
  [ -s "$T/err" ] || fail "usage_exits_2: '$args' gave no message"
done
# platform: off macOS, production mode (no --entries) is a usage error; on macOS it would read this Mac's trust
if [ "$darwin" = no ]; then
  rc=0; bounded "$T/stdout" "$T/err" --out "$O" || rc=$?
  [ "$rc" = 2 ] || fail "usage_exits_2: production mode off macOS exit $rc"
fi
[ ! -e "$O" ] || fail "usage_exits_2: wrote output"
echo "ok usage_exits_2"

scenario "missing_deny_dir_fails (an empty one is fine)"
O="$T/o11"
rc=0; bounded "$T/stdout" "$T/err" --entries "$T/case/entries" --bundle "$T/bundle.pem" \
  --distrust "$T/no-such-dir" --blocked "$T/blocked" --out "$O" || rc=$?
[ "$rc" = 1 ] || fail "missing_deny_dir_fails: exit $rc"
grep -qF "$T/no-such-dir" "$T/err" || fail "missing_deny_dir_fails: message: $(cat "$T/err")"
[ ! -e "$O/system/current" ] || fail "missing_deny_dir_fails: published"
echo "ok missing_deny_dir_fails"

scenario "deny_dirs_take_der: --distrust and --blocked read *.der as well as *.pem, as the candidate dirs do (the shared runner copies certs/x.der into them)"
O="$T/o12"
mkdir -p "$T/ddist" "$T/dblk"
cp "$FX/root2.der" "$T/ddist/"; cp "$FX/inter.der" "$T/dblk/"
rc=0; bounded "$T/stdout" "$T/err" --entries "$T/case/entries" --bundle "$T/bundle.pem" \
  --distrust "$T/ddist" --blocked "$T/dblk" --out "$O" || rc=$?
[ "$rc" = 0 ] || fail "deny_dirs_take_der: exit $rc: $(cat "$T/err")"
[ ! -s "$T/err" ] || fail "deny_dirs_take_der: stderr: $(cat "$T/err")"
printf '%s\n' "sha1 $(fp sha1 "$FX/inter.der")" "sha1 $(fp sha1 "$FX/root2.der")" \
  "sha256 $(fp sha256 "$FX/inter.der")" "sha256 $(fp sha256 "$FX/root2.der")" \
  "tbs-sha256 $(tc_tbs "$FX/inter.der" | "$OPENSSL" dgst -sha256 -r | cut -d' ' -f1)" \
  "tbs-sha256 $(tc_tbs "$FX/root2.der" | "$OPENSSL" dgst -sha256 -r | cut -d' ' -f1)" | LC_ALL=C sort > "$T/want-der-deny"
cmp -s "$O/system/current/deny" "$T/want-der-deny" || fail "deny_dirs_take_der: deny: $(cat "$O/system/current/deny")"
[ ! -s "$O/system/current/bundle-anchors.pem" ] || fail "deny_dirs_take_der: root2 still in bundle anchors"
grep -qF "$T/ddist/root2.der " "$O/system/current/inputs" || fail "deny_dirs_take_der: inputs lacks root2.der"
echo "ok deny_dirs_take_der"

scenario "deny_dir_junk_der_fails: a *.der in --distrust or --blocked that is not a certificate is the same hard error as a *.pem with none: exit 1, one line naming it, nothing published"
# spec: src/compile/main.c read_cert_dir
for k in distrust blocked; do
  O="$T/o12j-$k"; rm -rf "$T/jd" "$T/jb"; mkdir -p "$T/jd" "$T/jb"
  printf 'not a certificate\n' > "$T/j$(echo $k | cut -c1)/junk.der"
  rc=0; bounded "$T/stdout" "$T/err" --entries "$T/case/entries" --bundle "$T/bundle.pem" \
    --distrust "$T/jd" --blocked "$T/jb" --out "$O" || rc=$?
  [ "$rc" = 1 ] || fail "deny_dir_junk_der_fails: $k: exit $rc"
  [ "$(wc -l < "$T/err" | tr -d ' ')" = 1 ] && grep -qF "junk.der: no readable certificate" "$T/err" \
    || fail "deny_dir_junk_der_fails: $k: stderr: $(cat "$T/err")"
  [ ! -e "$O/system/current" ] || fail "deny_dir_junk_der_fails: $k: published"
done
echo "ok deny_dir_junk_der_fails"

scenario "deny_dir_junk_pem_block_fails: in --distrust or --blocked, a *.pem whose CERTIFICATE block decodes to something other than a certificate is the same hard error, alone or after a good block"
# spec: src/compile/main.c read_cert_dir
junk_block() { printf -- '-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n' "$(printf 'not a certificate' | openssl base64 -A)"; }
for k in distrust blocked; do
  for shape in alone after-good; do
    O="$T/o12p-$k-$shape"; rm -rf "$T/jd" "$T/jb"; mkdir -p "$T/jd" "$T/jb"
    f="$T/j$(echo $k | cut -c1)/junk.pem"
    : > "$f"
    [ "$shape" = alone ] || pem "$FX/root2.der" >> "$f"
    junk_block >> "$f"
    rc=0; bounded "$T/stdout" "$T/err" --entries "$T/case/entries" --bundle "$T/bundle.pem" \
      --distrust "$T/jd" --blocked "$T/jb" --out "$O" || rc=$?
    [ "$rc" = 1 ] || fail "deny_dir_junk_pem_block_fails: $k $shape: exit $rc"
    [ "$(wc -l < "$T/err" | tr -d ' ')" = 1 ] && grep -qF "junk.pem: no readable certificate" "$T/err" \
      || fail "deny_dir_junk_pem_block_fails: $k $shape: stderr: $(cat "$T/err")"
    [ ! -e "$O/system/current" ] || fail "deny_dir_junk_pem_block_fails: $k $shape: published"
  done
done
echo "ok deny_dir_junk_pem_block_fails"

scenario "the trust-settings plist path (--admin-plist/--user-plist)"
# spec: src/compile/tsplist.c, src/compile/userplist.c -- the admin and user domains read from trust-settings plists
tbs() {
  openssl asn1parse -inform DER -in "$2" | awk -v want="$1" '
    /:d=2 / {
      split($1, a, ":"); off = a[1]
      hl = $0; sub(/.*hl=/, "", hl); sub(/ .*/, "", hl)
      l = $0; sub(/.* l= */, "", l); sub(/ .*/, "", l)
      if ($0 ~ /prim: INTEGER/) ni++
      if ($0 ~ /cons: SEQUENCE/) ns++
      if ((want == "i1" && $0 ~ /prim: INTEGER/ && ni == 1) || (want == "s2" && $0 ~ /cons: SEQUENCE/ && ns == 2)) {
        print off, hl, l; exit
      }
    }'
}
cut_b64() { dd if="$1" bs=1 skip="$2" count="$3" 2>/dev/null | openssl base64 -A; }
tsentry() {
  set -- "$1" "$2" $(tbs s2 "$1") $(tbs i1 "$1")
  printf '\t\t<key>%s</key>\n\t\t<dict>\n' "$(fp sha1 "$1" | tr 'a-f' 'A-F')"
  printf '\t\t\t<key>issuerName</key>\n\t\t\t<data>%s</data>\n' "$(cut_b64 "$1" "$3" "$(($4 + $5))")"
  printf '\t\t\t<key>modDate</key>\n\t\t\t<date>2026-10-12T16:54:28Z</date>\n'
  printf '\t\t\t<key>serialNumber</key>\n\t\t\t<data>%s</data>\n' "$(cut_b64 "$1" "$(($6 + $7))" "$8")"
  [ -z "$2" ] || printf '\t\t\t<key>trustSettings</key>\n\t\t\t%s\n' "$2"
  printf '\t\t</dict>\n'
}
tsplist() {
  o="$1"; shift
  { printf '<?xml version="1.0" encoding="UTF-8"?>\n'
    printf '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
    printf '<plist version="1.0">\n<dict>\n\t<key>trustList</key>\n\t<dict>\n'
    for e in "$@"; do printf '%s\n' "$e"; done
    printf '\t</dict>\n\t<key>trustVersion</key>\n\t<integer>1</integer>\n</dict>\n</plist>\n'
  } > "$o"
}
DENY='<array><dict><key>kSecTrustSettingsPolicy</key><data>KoZIhvdjZAED</data><key>kSecTrustSettingsResult</key><integer>3</integer></dict></array>'
mkdir "$T/nocerts" "$T/noblocked" "$T/blocked2"
pem "$FX/root2.der" > "$T/blocked2/root2.pem"
pcompile() {
  out="$1" bundle="$2" blk="$3"; shift 3
  bounded "$T/stdout" "$T/err" --bundle "$bundle" --distrust "$T/distrust" --blocked "$blk" --out "$out" "$@"
}
deny_lines() { for d in "$@"; do printf '%s\n' "$d"; done | LC_ALL=C sort > "$T/want-deny"; }
INTER_DENY="$(deny3 "$FX/inter.der")"

scenario "admin_plist_deny_blocked_cert: the Deny's certificate is only in --blocked"
O="$T/p1"
tsplist "$T/p1.plist" "$(tsentry "$FX/root2.der" "$DENY")"
pcompile "$O" "$T/root.pem" "$T/blocked2" --admin-plist "$T/p1.plist" --admin-certs "$T/nocerts" \
  || fail "admin_plist_deny_blocked_cert: exit $?: $(cat "$T/err")"
[ ! -s "$T/err" ] || fail "admin_plist_deny_blocked_cert: stderr: $(cat "$T/err")"
deny_lines "$INTER_DENY" "$(deny3 "$FX/root2.der")"
cmp -s "$O/system/current/deny" "$T/want-deny" || fail "admin_plist_deny_blocked_cert: deny: $(cat "$O/system/current/deny")"
[ ! -s "$O/system/current/keychain-anchors.pem" ] || fail "admin_plist_deny_blocked_cert: keychain anchors"
cmp -s "$O/system/current/bundle-anchors.pem" "$T/root.pem" || fail "admin_plist_deny_blocked_cert: bundle anchors"
echo "ok admin_plist_deny_blocked_cert"

scenario "admin_plist_deny_bundle_cert: the Deny's certificate is only in the bundle; it is the candidate that gives sha256 (nothing else denies root2 here)"
O="$T/p2"
pcompile "$O" "$T/bundle.pem" "$T/noblocked" --admin-plist "$T/p1.plist" --admin-certs "$T/nocerts" \
  || fail "admin_plist_deny_bundle_cert: exit $?: $(cat "$T/err")"
cmp -s "$O/system/current/deny" "$T/want-deny" || fail "admin_plist_deny_bundle_cert: deny: $(cat "$O/system/current/deny")"
[ ! -s "$O/system/current/bundle-anchors.pem" ] || fail "admin_plist_deny_bundle_cert: root2 still in bundle anchors"
echo "ok admin_plist_deny_bundle_cert"

scenario "admin_plist_deny_nowhere: no candidate anywhere gives sha1 only"
O="$T/p3"
tsplist "$T/p3.plist" "$(tsentry "$FX/root.der" "$DENY")"
pcompile "$O" "$T/bundle.pem" "$T/noblocked" --admin-plist "$T/p3.plist" --admin-certs "$T/nocerts" \
  || fail "admin_plist_deny_nowhere: exit $?: $(cat "$T/err")"
deny_lines "$INTER_DENY" "sha1 $(fp sha1 "$FX/root.der")"
cmp -s "$O/system/current/deny" "$T/want-deny" || fail "admin_plist_deny_nowhere: deny: $(cat "$O/system/current/deny")"
cmp -s "$O/system/current/bundle-anchors.pem" "$T/bundle.pem" || fail "admin_plist_deny_nowhere: bundle anchors"
echo "ok admin_plist_deny_nowhere"

scenario "admin_plist_trust_from_certs_dir: *.der and multi-cert *.pem candidates; a TrustRoot anchors"
O="$T/p4"
mkdir "$T/acerts"
cp "$FX/root.der" "$T/acerts/a.der"
{ pem "$FX/inter.der"; pem "$FX/root2.der"; } > "$T/acerts/b.pem"
printf 'not a candidate\n' > "$T/acerts/readme.txt"
tsplist "$T/p4.plist" "$(tsentry "$FX/root.der" '<array/>')" "$(tsentry "$FX/root2.der" '<array/>')"
pcompile "$O" "$T/no-such-bundle.pem" "$T/noblocked" --admin-plist "$T/p4.plist" --admin-certs "$T/acerts" \
  || fail "admin_plist_trust_from_certs_dir: exit $?: $(cat "$T/err")"
[ ! -s "$T/err" ] || fail "admin_plist_trust_from_certs_dir: stderr: $(cat "$T/err")"
{ pem "$FX/root.der"; pem "$FX/root2.der"; } > "$T/want-anchors"
sort_pem() { awk '/BEGIN/{b=""} {b=b $0 "|"} /END/{print b}' "$1" | LC_ALL=C sort; }
[ "$(sort_pem "$O/system/current/keychain-anchors.pem")" = "$(sort_pem "$T/want-anchors")" ] \
  || fail "admin_plist_trust_from_certs_dir: keychain anchors: $(cat "$O/system/current/keychain-anchors.pem")"
I="$O/system/current/inputs"
for f in "$T/p4.plist" "$T/acerts/a.der" "$T/acerts/b.pem"; do
  grep -q "^$f $(wc -c < "$f" | tr -d ' ') [0-9][0-9]*\$" "$I" || fail "admin_plist_trust_from_certs_dir: inputs lack $f: $(cat "$I")"
done
! grep -q readme "$I" || fail "admin_plist_trust_from_certs_dir: readme.txt read"
echo "ok admin_plist_trust_from_certs_dir"

scenario "user_plist_cli_end_to_end: --entries anchors root for admin; the user's plist denies it"
O="$T/p5"
mkdir "$T/ucerts"
pem "$FX/root.der" > "$T/ucerts/root.pem"
tsplist "$T/p5.plist" "$(tsentry "$FX/root.der" "$DENY")"
cp "$T/case/entries" "$T/case/entries-both"
cp "$T/case/entries-admin" "$T/case/entries"
compile "$O" "$T/bundle.pem" --uid 501 --user-plist "$T/p5.plist" --user-certs "$T/ucerts" \
  || fail "user_plist_cli_end_to_end: exit $?: $(cat "$T/err")"
cp "$T/case/entries-both" "$T/case/entries"
[ ! -s "$T/err" ] || fail "user_plist_cli_end_to_end: stderr: $(cat "$T/err")"
deny_lines "$INTER_DENY" "$(deny3 "$FX/root.der")"
cmp -s "$O/uid/501/current/deny" "$T/want-deny" || fail "user_plist_cli_end_to_end: deny: $(cat "$O/uid/501/current/deny")"
[ ! -s "$O/uid/501/current/keychain-anchors.pem" ] || fail "user_plist_cli_end_to_end: root still anchored"
[ ! -e "$O/system" ] || fail "user_plist_cli_end_to_end: system/ was written"
echo "ok user_plist_cli_end_to_end"

scenario "plist_debug_silent: CA_CERTS_COMPILE_DEBUG=1 prints nothing new in portable mode"
O="$T/p6"
rc=0; ( CA_CERTS_COMPILE_DEBUG=1; export CA_CERTS_COMPILE_DEBUG
  pcompile "$O" "$T/bundle.pem" "$T/noblocked" --admin-plist "$T/p4.plist" --admin-certs "$T/acerts" ) || rc=$?
[ "$rc" = 0 ] || fail "plist_debug_silent: exit $rc"
[ ! -s "$T/err" ] && [ ! -s "$T/stdout" ] || fail "plist_debug_silent: output: $(cat "$T/err" "$T/stdout")"
echo "ok plist_debug_silent"

scenario "plist_flag_errors"
O="$T/p7"
for args in "--user-plist $T/p5.plist --user-certs $T/ucerts" \
            "--admin-plist $T/p1.plist" \
            "--admin-certs $T/nocerts" \
            "--uid 501 --user-plist $T/p5.plist" \
            "--uid 501 --user-certs $T/ucerts" \
            "--admin-plist $T/p1.plist --admin-certs $T/nocerts --admin-plist $T/p1.plist"; do
  # shellcheck disable=SC2086
  rc=0; pcompile "$O" "$T/bundle.pem" "$T/noblocked" $args || rc=$?
  [ "$rc" = 2 ] || fail "plist_flag_errors: '$args' exit $rc"
  [ -s "$T/err" ] || fail "plist_flag_errors: '$args' gave no message"
done
scenario "an unreadable plist or certs dir is an error (exit 1); a malformed plist is not (plist_void_one_stderr_line)"
for args in "--admin-plist $T/p1.plist --admin-certs $T/no-such-dir" \
            "--admin-plist $T/no-such.plist --admin-certs $T/nocerts" \
            "--uid 501 --user-plist $T/no-such.plist --user-certs $T/nocerts"; do
  # shellcheck disable=SC2086
  rc=0; pcompile "$O" "$T/bundle.pem" "$T/noblocked" $args || rc=$?
  [ "$rc" = 1 ] || fail "plist_flag_errors: '$args' exit $rc"
  case "$args" in
    *no-such-dir*) want="$T/no-such-dir" ;; *) want="$T/no-such.plist" ;;
  esac
  grep -qF "$want" "$T/err" || fail "plist_flag_errors: '$args' message: $(cat "$T/err")"
done
[ ! -e "$O/system/current" ] && [ ! -e "$O/uid" ] || fail "plist_flag_errors: published"
echo "ok plist_flag_errors"

scenario "plist_void_one_stderr_line: a plist Apple would refuse to load voids its domain (spec, \"Amendment (2026-12-13, shipyard ruling A)\"): the build is still published, without that domain, with exactly one stderr line naming the file and the first failing check; exit 0"
printf '<plist><dict><key>trustList</key><dict>\n' > "$T/bad.plist"
tsplist "$T/void.plist" "$(tsentry "$FX/root2.der" "$DENY")" "$(tsentry "$FX/root.der" '<dict/>')"
n=0
for args in "--admin-plist $T/bad.plist --admin-certs $T/nocerts" \
            "--admin-plist $T/void.plist --admin-certs $T/nocerts" \
            "--uid 501 --user-plist $T/void.plist --user-certs $T/nocerts"; do
  n=$((n + 1)); O="$T/v$n"
  # shellcheck disable=SC2086
  rc=0; pcompile "$O" "$T/bundle.pem" "$T/noblocked" $args || rc=$?
  [ "$rc" = 0 ] || fail "plist_void_one_stderr_line: '$args' exit $rc: $(cat "$T/err")"
  [ "$(wc -l < "$T/err" | tr -d ' ')" = 1 ] || fail "plist_void_one_stderr_line: '$args' stderr: $(cat "$T/err")"
  case "$args" in
    *bad.plist*) want="$T/bad.plist" ;;
    *) want="$T/void.plist"; grep -q 'trustList record 1: trustSettings is not an array' "$T/err" \
         || fail "plist_void_one_stderr_line: '$args' names no check: $(cat "$T/err")" ;;
  esac
  grep -qF "$want" "$T/err" || fail "plist_void_one_stderr_line: '$args' message: $(cat "$T/err")"
  case "$args" in --uid*) sub=uid/501 ;; *) sub=system ;; esac
  [ -f "$O/$sub/current/format" ] || fail "plist_void_one_stderr_line: '$args' not published"
  # spec: src/compile/tsplist.c -- a plist Apple would refuse voids its domain; root2's Deny went with its domain: only ca-certs' own denies remain, and root2 stays a bundle anchor
  deny_lines "$INTER_DENY"
  cmp -s "$O/$sub/current/deny" "$T/want-deny" || fail "plist_void_one_stderr_line: '$args' deny: $(cat "$O/$sub/current/deny")"
  cmp -s "$O/$sub/current/bundle-anchors.pem" "$T/bundle.pem" || fail "plist_void_one_stderr_line: '$args' bundle anchors"
  grep -q "^$want " "$O/$sub/current/inputs" || fail "plist_void_one_stderr_line: '$args' inputs lack $want"
done
echo "ok plist_void_one_stderr_line"

scenario "system_plist_records: --system-plist/--system-certs are the system domain's own records, below admin, above the root store's TrustRoot"
# spec: src/compile/resolve.c cert_result -- user, then admin, then the system records, then the root store
mkdir "$T/sys" "$T/scerts"
cp "$FX/root.der" "$T/scerts/root.der"
printf 'entry=system %s []\n' "$FX/root.der" > "$T/sys/entries"
tsplist "$T/sys/deny.plist" "$(tsentry "$FX/root.der" "$DENY")"
TRUST='<array><dict><key>kSecTrustSettingsPolicy</key><data>KoZIhvdjZAED</data><key>kSecTrustSettingsResult</key><integer>1</integer></dict></array>'
tsplist "$T/sys/trust.plist" "$(tsentry "$FX/root.der" "$TRUST")"
ROOT_DENY="$(deny3 "$FX/root.der")"
O="$T/s1"
pcompile "$O" "$T/bundle.pem" "$T/noblocked" --entries "$T/sys/entries" \
  --system-plist "$T/sys/deny.plist" --system-certs "$T/scerts" || fail "system_plist_records: exit $?: $(cat "$T/err")"
[ ! -s "$T/err" ] || fail "system_plist_records: stderr: $(cat "$T/err")"
deny_lines "$INTER_DENY" "$ROOT_DENY"
cmp -s "$O/system/current/deny" "$T/want-deny" || fail "system_plist_records: deny: $(cat "$O/system/current/deny")"
[ ! -s "$O/system/current/keychain-anchors.pem" ] || fail "system_plist_records: root still anchored"
grep -q "^$T/sys/deny.plist " "$O/system/current/inputs" || fail "system_plist_records: inputs lack the plist"
scenario "an admin TrustRoot decides first"
O="$T/s2"
pcompile "$O" "$T/bundle.pem" "$T/noblocked" --entries "$T/sys/entries" --admin-plist "$T/sys/trust.plist" \
  --admin-certs "$T/scerts" --system-plist "$T/sys/deny.plist" --system-certs "$T/scerts" \
  || fail "system_plist_records: admin: exit $?: $(cat "$T/err")"
deny_lines "$INTER_DENY"
cmp -s "$O/system/current/deny" "$T/want-deny" || fail "system_plist_records: admin: deny: $(cat "$O/system/current/deny")"
cmp -s "$O/system/current/keychain-anchors.pem" "$T/root.pem" || fail "system_plist_records: admin: root not anchored"
scenario "a void system plist: one stderr line, and the root store's TrustRoot stands"
O="$T/s3"
pcompile "$O" "$T/bundle.pem" "$T/noblocked" --entries "$T/sys/entries" \
  --system-plist "$T/void.plist" --system-certs "$T/scerts" || fail "system_plist_records: void: exit $?"
[ "$(wc -l < "$T/err" | tr -d ' ')" = 1 ] && grep -qF -- "--system-plist $T/void.plist: domain void" "$T/err" \
  || fail "system_plist_records: void: stderr: $(cat "$T/err")"
cmp -s "$O/system/current/keychain-anchors.pem" "$T/root.pem" || fail "system_plist_records: void: root not anchored"
scenario "the pair goes together"
for args in "--system-plist $T/sys/deny.plist" "--system-certs $T/scerts"; do
  # shellcheck disable=SC2086
  rc=0; pcompile "$T/s4" "$T/bundle.pem" "$T/noblocked" --entries "$T/sys/entries" $args || rc=$?
  [ "$rc" = 2 ] || fail "system_plist_records: '$args' exit $rc"
done
echo "ok system_plist_records"

scenario "default_root_record_cli: kSecTrustRecordDefaultRootCert in a plist reaches every root (as Apple's isRootCert has it) with no record of its own in that domain"
# spec: src/compile/tsplist.c default_key, src/compile/resolve.c domain_result
DEFREC='		<key>kSecTrustRecordDefaultRootCert</key>
		<dict>
			<key>issuerName</key>
			<data></data>
			<key>modDate</key>
			<date>2026-12-13T00:00:00Z</date>
			<key>serialNumber</key>
			<data></data>
			<key>trustSettings</key>
			'"$DENY"'
		</dict>'
tsplist "$T/sys/default-deny.plist" "$DEFREC"
mkdir "$T/dcerts"
cp "$FX/root.der" "$FX/inter.der" "$T/dcerts/"
O="$T/d1"
pcompile "$O" "$T/bundle.pem" "$T/noblocked" --admin-plist "$T/sys/default-deny.plist" --admin-certs "$T/dcerts" \
  || fail "default_root_record_cli: exit $?: $(cat "$T/err")"
[ ! -s "$T/err" ] || fail "default_root_record_cli: stderr: $(cat "$T/err")"
deny_lines "$INTER_DENY" "$ROOT_DENY" "$(deny3 "$FX/root2.der")"
cmp -s "$O/system/current/deny" "$T/want-deny" || fail "default_root_record_cli: deny: $(cat "$O/system/current/deny")"
[ ! -s "$O/system/current/bundle-anchors.pem" ] || fail "default_root_record_cli: root2 still a bundle anchor"
scenario "a record of root's own in admin keeps the default off it"
O="$T/d2"
tsplist "$T/sys/default-and-own.plist" "$DEFREC" "$(tsentry "$FX/root.der" "$TRUST")"
pcompile "$O" "$T/no-such-bundle.pem" "$T/noblocked" --admin-plist "$T/sys/default-and-own.plist" --admin-certs "$T/dcerts" \
  || fail "default_root_record_cli: own: exit $?: $(cat "$T/err")"
deny_lines "$INTER_DENY"
cmp -s "$O/system/current/deny" "$T/want-deny" || fail "default_root_record_cli: own: deny: $(cat "$O/system/current/deny")"
cmp -s "$O/system/current/keychain-anchors.pem" "$T/root.pem" || fail "default_root_record_cli: own: root not anchored"
echo "ok default_root_record_cli"

scenario "plist_key_and_result_rules_cli: a lowercase key never matches; a Result outside 0..4 stops the search"
O="$T/k1"
tsentry "$FX/root.der" "$DENY" > "$T/sys/e"
k="$(fp sha1 "$FX/root.der" | tr 'a-f' 'A-F')"
tsplist "$T/sys/lower.plist" "$(sed "s/$k/$(echo "$k" | tr 'A-F' 'a-f')/" "$T/sys/e")"
grep -q '<key>[0-9a-f]\{40\}</key>' "$T/sys/lower.plist" || fail "plist_key_and_result_rules_cli: no lowercase key"
pcompile "$O" "$T/bundle.pem" "$T/noblocked" --entries "$T/sys/entries" --admin-plist "$T/sys/lower.plist" \
  --admin-certs "$T/scerts" || fail "plist_key_and_result_rules_cli: lower: exit $?"
[ ! -s "$T/err" ] || fail "plist_key_and_result_rules_cli: lower: stderr: $(cat "$T/err")"
deny_lines "$INTER_DENY"
cmp -s "$O/system/current/deny" "$T/want-deny" || fail "plist_key_and_result_rules_cli: lower: deny: $(cat "$O/system/current/deny")"
cmp -s "$O/system/current/keychain-anchors.pem" "$T/root.pem" || fail "plist_key_and_result_rules_cli: lower: root not anchored"
scenario "admin Result 7 then Deny: 7 is final and decides; the system Deny never counts, and 10.9's TP trusts the root where it sits"
O="$T/k2"
R7='<array><dict><key>kSecTrustSettingsResult</key><integer>7</integer></dict><dict><key>kSecTrustSettingsResult</key><integer>3</integer></dict></array>'
tsplist "$T/sys/r7.plist" "$(tsentry "$FX/root.der" "$R7")"
pcompile "$O" "$T/bundle.pem" "$T/noblocked" --entries "$T/sys/entries" --admin-plist "$T/sys/r7.plist" \
  --admin-certs "$T/scerts" --system-plist "$T/sys/deny.plist" --system-certs "$T/scerts" \
  || fail "plist_key_and_result_rules_cli: r7: exit $?: $(cat "$T/err")"
[ ! -s "$T/err" ] || fail "plist_key_and_result_rules_cli: r7: stderr: $(cat "$T/err")"
cmp -s "$O/system/current/deny" "$T/want-deny" || fail "plist_key_and_result_rules_cli: r7: deny: $(cat "$O/system/current/deny")"
cmp -s "$O/system/current/keychain-anchors.pem" "$T/root.pem" || fail "plist_key_and_result_rules_cli: r7: root not anchored"
echo "ok plist_key_and_result_rules_cli"

scenario "uid_dir_written_when_voided (portable): a malformed user plist voids the user domain, and uid/N is still published, with one stderr line; exit 0"
O="$T/u1"
rc=0; pcompile "$O" "$T/bundle.pem" "$T/noblocked" --uid 501 --user-plist "$T/bad.plist" --user-certs "$T/nocerts" || rc=$?
[ "$rc" = 0 ] || fail "uid_dir_written_when_voided: exit $rc: $(cat "$T/err")"
[ "$(wc -l < "$T/err" | tr -d ' ')" = 1 ] && grep -qF "$T/bad.plist" "$T/err" \
  || fail "uid_dir_written_when_voided: stderr: $(cat "$T/err")"
complete "$O/uid/501/current"
echo "ok uid_dir_written_when_voided"

scenario "compile_and_remove_uid_race: uid/N removed while a compile of N waits for the lock. A stand-in remover takes .lock as remove_uid does, waits until the compile has started (and, before the fix, made uid/N's directories outside the lock), then renames uid/N away and deletes it, as remove_uid does, and lets go. The compile must still publish uid/N."
O="$T/r1"
compile "$O" "$T/bundle.pem" --uid 501 || fail "compile_and_remove_uid_race: first run: $(cat "$T/err")"
rm -f "$T/held" "$T/started"
perl -e '
  use Fcntl qw(:flock);
  my ($o, $held, $started) = @ARGV;
  open(my $l, ">>", "$o/.lock") or die "open: $!"; flock($l, LOCK_EX) or die "flock: $!";
  open(my $h, ">", $held) or die; close $h;
  for (1 .. 200) { last if -e $started; select(undef, undef, undef, 0.1) }
  select(undef, undef, undef, 1);
  rename("$o/uid/501", "$o/uid/501.tmp") or die "rename: $!";
  system("rm", "-rf", "$o/uid/501.tmp") == 0 or die "rm";
' "$O" "$T/held" "$T/started" 2>"$T/remover.err" &
rp=$!
( watchdog "$rp" >/dev/null 2>&1 </dev/null & ) || fail "could not start a watchdog"
i=0; while [ ! -e "$T/held" ]; do i=$((i + 1)); [ "$i" -le 300 ] || fail "compile_and_remove_uid_race: remover never took the lock"; sleep 0.1; done
"$B" --entries "$T/case/entries" --bundle "$T/bundle.pem" --distrust "$T/distrust" --blocked "$T/blocked" \
  --out "$O" --uid 501 >"$T/stdout" 2>"$T/err" &
cp=$!
( watchdog "$cp" >/dev/null 2>&1 </dev/null & ) || fail "could not start a watchdog"
: > "$T/started"
wait "$rp" || fail "compile_and_remove_uid_race: remover failed: $(cat "$T/remover.err")"
rc=0; wait "$cp" || rc=$?
[ "$rc" = 0 ] || fail "compile_and_remove_uid_race: compile exit $rc: $(cat "$T/err")"
complete "$O/uid/501/current"
[ "$(target "$O/uid/501/current")" = build-1 ] || fail "compile_and_remove_uid_race: current -> $(target "$O/uid/501/current")"
echo "ok compile_and_remove_uid_race"

# spec: src/compile/contract.c -- the contract bundle and the receipt's bundle-omitted lines follow every system
#       build. Portable mode touches them only when asked with --contract-tree TREE, a test-only flag standing
#       in for production's installed tree: TREE/etc/openssl/certs/ca-certificates.crt, and the receipt at
#       TREE/../var/ca-certs/receipt
scenario "setup: root and root2 shipped in the bundle; the admin domain denies root2"
mkdir -p "$T/kcase/certs"
cp "$FX/root2.der" "$T/kcase/certs/"
printf 'entry=admin certs/root2.der result:Deny\n' > "$T/kcase/entries"
cat "$T/root.pem" "$T/bundle.pem" > "$T/both.pem"
ROOT1="$(fp sha1 "$FX/root.der" | tr 'a-f' 'A-F')"; ROOT2="$(fp sha1 "$FX/root2.der" | tr 'a-f' 'A-F')"
ctree() {  # a fresh installed-tree stand-in, its contract bundle holding "shipped", and a receipt
  CT="$T/$1/usr/local/mavergreen/ca-certs"; CR="$T/$1/usr/local/mavergreen/var/ca-certs/receipt"
  mkdir -p "$CT/etc/openssl/certs" "${CR%/*}"
  printf 'shipped\n' > "$CT/etc/openssl/certs/ca-certificates.crt"
  printf 'nss 3.130.0\nbundle-omitted %s\nkeychain yes\n' "$ROOT1" > "$CR"
}
kcompile() {
  out="$1" bundle="$2"; shift 2
  bounded "$T/stdout" "$T/err" --entries "$T/kcase/entries" --bundle "$bundle" \
    --distrust "$T/distrust" --blocked "$T/blocked" --out "$out" "$@"
}

scenario "contract_tree_publishes_bundle_and_receipt: the contract bundle is system/current's bundle-anchors.pem, 0644, replaced whole; the receipt's bundle-omitted lines name exactly the shipped roots left out, its other lines kept in place"
ctree k1; O="$T/k1/out"
kcompile "$O" "$T/both.pem" --contract-tree "$CT" || fail "contract_tree_publishes_bundle_and_receipt: exit $?: $(cat "$T/err")"
[ ! -s "$T/err" ] || fail "contract_tree_publishes_bundle_and_receipt: stderr: $(cat "$T/err")"
cmp -s "$CT/etc/openssl/certs/ca-certificates.crt" "$O/system/current/bundle-anchors.pem" \
  || fail "contract_tree_publishes_bundle_and_receipt: the contract bundle is not system/current/bundle-anchors.pem"
cmp -s "$CT/etc/openssl/certs/ca-certificates.crt" "$T/root.pem" \
  || fail "contract_tree_publishes_bundle_and_receipt: the contract bundle is not the shipped bundle less root2"
[ "$(mode "$CT/etc/openssl/certs/ca-certificates.crt")" = -rw-r--r-- ] \
  || fail "contract_tree_publishes_bundle_and_receipt: the contract bundle is $(mode "$CT/etc/openssl/certs/ca-certificates.crt")"
printf 'nss 3.130.0\nkeychain yes\nbundle-omitted %s\n' "$ROOT2" > "$T/want-receipt"
cmp -s "$CR" "$T/want-receipt" || fail "contract_tree_publishes_bundle_and_receipt: receipt: $(cat "$CR")"
[ "$(cd "$CT/etc/openssl/certs" && echo *)" = ca-certificates.crt ] \
  || fail "contract_tree_publishes_bundle_and_receipt: left behind: $(cd "$CT/etc/openssl/certs" && echo *)"
[ "$(cd "${CR%/*}" && echo *)" = receipt ] || fail "contract_tree_publishes_bundle_and_receipt: left behind: $(cd "${CR%/*}" && echo *)"
scenario "...and a second run, with nothing changed, leaves the receipt alone"
ls -li "$CR" | awk '{ print $1 }' > "$T/inode-before"
kcompile "$O" "$T/both.pem" --contract-tree "$CT" || fail "contract_tree_publishes_bundle_and_receipt: second run: $(cat "$T/err")"
cmp -s "$CR" "$T/want-receipt" || fail "contract_tree_publishes_bundle_and_receipt: second run: receipt: $(cat "$CR")"
ls -li "$CR" | awk '{ print $1 }' > "$T/inode-after"
[ "$(cat "$T/inode-before")" = "$(cat "$T/inode-after")" ] || fail "contract_tree_publishes_bundle_and_receipt: an unchanged receipt was rewritten"
echo "ok contract_tree_publishes_bundle_and_receipt"

scenario "contract_tree_keeps_kept_lines_in_place: a bundle-omitted line that still holds stays where it is"
ctree k2; O="$T/k2/out"
printf 'nss 3.130.0\nbundle-omitted %s\nkeychain yes\n' "$ROOT2" > "$CR"
cp "$CR" "$T/want-receipt"
kcompile "$O" "$T/both.pem" --contract-tree "$CT" || fail "contract_tree_keeps_kept_lines_in_place: exit $?: $(cat "$T/err")"
cmp -s "$CR" "$T/want-receipt" || fail "contract_tree_keeps_kept_lines_in_place: receipt: $(cat "$CR")"
echo "ok contract_tree_keeps_kept_lines_in_place"

scenario "contract_tree_creates_receipt: no receipt yet, roots left out: one is written; none left out: none is"
ctree k3; O="$T/k3/out"
rm "$CR"
kcompile "$O" "$T/both.pem" --contract-tree "$CT" || fail "contract_tree_creates_receipt: exit $?: $(cat "$T/err")"
[ "$(cat "$CR")" = "bundle-omitted $ROOT2" ] || fail "contract_tree_creates_receipt: receipt: $(cat "$CR")"
[ "$(mode "$CR")" = -rw-r--r-- ] || fail "contract_tree_creates_receipt: the receipt is $(mode "$CR")"
rm "$CR"
kcompile "$O" "$T/root.pem" --contract-tree "$CT" || fail "contract_tree_creates_receipt: exit $?: $(cat "$T/err")"
[ ! -e "$CR" ] || fail "contract_tree_creates_receipt: nothing was left out, yet a receipt was written: $(cat "$CR")"
echo "ok contract_tree_creates_receipt"

scenario "portable_never_touches_etc: without --contract-tree, or for a uid, the contract bundle and the receipt stay as they were"
ctree k4; O="$T/k4/out"
cp "$CT/etc/openssl/certs/ca-certificates.crt" "$T/k4-bundle"; cp "$CR" "$T/k4-receipt"
kcompile "$O" "$T/both.pem" || fail "portable_never_touches_etc: exit $?: $(cat "$T/err")"
kcompile "$O" "$T/both.pem" --uid 501 --contract-tree "$CT" || fail "portable_never_touches_etc: --uid: exit $?: $(cat "$T/err")"
cmp -s "$CT/etc/openssl/certs/ca-certificates.crt" "$T/k4-bundle" || fail "portable_never_touches_etc: the contract bundle changed"
cmp -s "$CR" "$T/k4-receipt" || fail "portable_never_touches_etc: the receipt changed: $(cat "$CR")"
echo "ok portable_never_touches_etc"

scenario "contract_kept_without_bundle_anchors: a system build with no bundle anchors (a bad shipped bundle, or every root denied) never empties the contract bundle; the bad bundle's one stderr line is all"
ctree k5; O="$T/k5/out"
cp "$CT/etc/openssl/certs/ca-certificates.crt" "$T/k5-bundle"; cp "$CR" "$T/k5-receipt"
kcompile "$O" "$T/empty.pem" --contract-tree "$CT" || fail "contract_kept_without_bundle_anchors: exit $?: $(cat "$T/err")"
[ "$(wc -l < "$T/err" | tr -d ' ')" = 1 ] || fail "contract_kept_without_bundle_anchors: stderr: $(cat "$T/err")"
kcompile "$O" "$T/bundle.pem" --contract-tree "$CT" || fail "contract_kept_without_bundle_anchors: every root denied: exit $?: $(cat "$T/err")"
cmp -s "$CT/etc/openssl/certs/ca-certificates.crt" "$T/k5-bundle" || fail "contract_kept_without_bundle_anchors: the contract bundle changed"
cmp -s "$CR" "$T/k5-receipt" || fail "contract_kept_without_bundle_anchors: the receipt changed: $(cat "$CR")"
echo "ok contract_kept_without_bundle_anchors"

scenario "contract_kept_debug_line: under CA_CERTS_COMPILE_DEBUG=1 a kept contract bundle says so in one line; without it, nothing"
[ ! -s "$T/err" ] || fail "contract_kept_debug_line: silent without debug: $(cat "$T/err")"
rc=0; ( CA_CERTS_COMPILE_DEBUG=1; export CA_CERTS_COMPILE_DEBUG
  kcompile "$O" "$T/bundle.pem" --contract-tree "$CT" ) || rc=$?
[ "$rc" = 0 ] && [ "$(wc -l < "$T/err" | tr -d ' ')" = 1 ] && grep -q 'contract bundle kept' "$T/err" \
  || fail "contract_kept_debug_line: exit $rc: $(cat "$T/err")"
echo "ok contract_kept_debug_line"

scenario "contract_debris_cleared: a .tmp left beside the contract bundle or the receipt by a run that died is removed under the lock, even when nothing is replaced; the named files stay"
for b in "$T/empty.pem" "$T/both.pem"; do
  ctree k6; O="$T/k6/out"
  printf 'nss 3.130.0\nkeychain yes\nbundle-omitted %s\n' "$ROOT2" > "$CR"
  [ "$b" = "$T/both.pem" ] || cp "$CR" "$T/k6-receipt"
  cp "$CT/etc/openssl/certs/ca-certificates.crt" "$T/k6-bundle"
  printf 'half\n' > "$CT/etc/openssl/certs/ca-certificates.crt.tmp"
  printf 'half\n' > "${CR%/*}/receipt.compile.tmp"
  kcompile "$O" "$b" --contract-tree "$CT" || fail "contract_debris_cleared: $b: exit $?: $(cat "$T/err")"
  [ "$(cd "$CT/etc/openssl/certs" && echo *)" = ca-certificates.crt ] \
    || fail "contract_debris_cleared: $b: left: $(cd "$CT/etc/openssl/certs" && echo *)"
  [ "$(cd "${CR%/*}" && echo *)" = receipt ] || fail "contract_debris_cleared: $b: left: $(cd "${CR%/*}" && echo *)"
  if [ "$b" = "$T/empty.pem" ]; then
    cmp -s "$CT/etc/openssl/certs/ca-certificates.crt" "$T/k6-bundle" || fail "contract_debris_cleared: the kept contract bundle changed"
    cmp -s "$CR" "$T/k6-receipt" || fail "contract_debris_cleared: the kept receipt changed"
  else
    cmp -s "$CT/etc/openssl/certs/ca-certificates.crt" "$T/root.pem" || fail "contract_debris_cleared: the contract bundle was not published"
  fi
done
echo "ok contract_debris_cleared"

scenario "gc_failure_after_publish: a build that can't be collected after a successful publish is one stderr line, and exit 0: the new build is current"
# spec: src/compile/write.c write_build -- collection follows the publish; its failure leaves debris, not a failed run
if [ "$(id -u)" != 0 ]; then
  O="$T/gc"
  for i in 1 2; do compile "$O" || fail "gc_failure_after_publish: seeding $i: $(cat "$T/err")"; done
  chmod 555 "$O/system/build-1"
  rc=0; compile "$O" || rc=$?
  chmod 755 "$O/system/build-1"
  [ "$rc" = 0 ] || fail "gc_failure_after_publish: exit $rc: $(cat "$T/err")"
  [ "$(wc -l < "$T/err" | tr -d ' ')" = 1 ] && grep -qF "$O/system/build-1" "$T/err" \
    || fail "gc_failure_after_publish: stderr: $(cat "$T/err")"
  [ "$(target "$O/system/current")" = build-3 ] || fail "gc_failure_after_publish: current -> $(target "$O/system/current")"
  echo "ok gc_failure_after_publish"
fi

# spec: src/compile/main.c standalone, src/compile/standalone.c -- --standalone compiles the invoking user's output in
#       the unpacked tree it runs from, over the tree's Mavericks fixture; its admin and user domains are test hooks here
scenario "setup: a standalone tree, its compiler at libexec/, the Mavericks fixture, the bundle (root2), inter.der withdrawn, and its seed compiled as build/compile-store.sh does"
me="$(id -u)"
stree() {
  ( umask 022
    mkdir -p "$1/libexec" "$1/share/ca-certs/distrust" "$1/share/ca-certs/blocked" "$1/var/trust" || exit 1
    cp "$B" "$1/libexec/ca-certs-compile" || exit 1
    cp -R "$R/ingredients/mavericks-109-roots" "$1/share/ca-certs/" || exit 1
    cp "$T/bundle.pem" "$1/share/ca-certs/ca-certificates.crt" || exit 1
    cp "$T/distrust/inter.pem" "$1/share/ca-certs/distrust/" || exit 1
    w="$(mktemp -d "$T/seed.XXXXXX")" || exit 1
    ln -s "$1/share/ca-certs/mavericks-109-roots/certs" "$w/certs" || exit 1
    for c in "$1"/share/ca-certs/mavericks-109-roots/certs/*.der; do printf 'entry=system certs/%s []\n' "${c##*/}"; done > "$w/entries"
    FXT="$1/share/ca-certs/mavericks-109-roots"
    "$B" --entries "$w/entries" --system-plist "$FXT/SystemTrustSettings.plist" --system-certs "$FXT/certs" \
      --bundle "$1/share/ca-certs/ca-certificates.crt" --distrust "$1/share/ca-certs/distrust" \
      --blocked "$1/share/ca-certs/blocked" --out "$1/var/trust" ) || fail "could not make a standalone tree at $1"
}
mkdir -p "$T/sa-none" "$T/sa-ucerts"
tsplist "$T/sa-empty.plist"
SAP="$T/sa-empty.plist" SAC="$T/sa-none" SUP="$T/sa-empty.plist" SUC="$T/sa-none"
srun() {  # $1: the tree; the rest: its arguments, --standalone by default; the domains from SAP/SAC and SUP/SUC
  tree="$1"; shift
  [ $# -gt 0 ] || set -- --standalone
  ( B="$tree/libexec/ca-certs-compile"
    CA_CERTS_STANDALONE_ADMIN_PLIST="$SAP" CA_CERTS_STANDALONE_ADMIN_CERTS="$SAC"
    CA_CERTS_STANDALONE_USER_PLIST="$SUP" CA_CERTS_STANDALONE_USER_CERTS="$SUC"
    export CA_CERTS_STANDALONE_ADMIN_PLIST CA_CERTS_STANDALONE_ADMIN_CERTS CA_CERTS_STANDALONE_USER_PLIST CA_CERTS_STANDALONE_USER_CERTS
    bounded "$T/stdout" "$T/err" "$@" )
}
same_lines() { [ "$(LC_ALL=C sort "$1")" = "$(LC_ALL=C sort "$2")" ]; }

scenario "standalone_usage_exits_2: --standalone takes no other argument"
ST="$T/sa-usage"; stree "$ST"
for args in "--standalone --out $T/elsewhere" "--out $T/elsewhere --standalone" "--standalone --standalone" \
            "--standalone --uid $me" "--standalone x" "--entries $T/case/entries --standalone"; do
  # shellcheck disable=SC2086
  rc=0; srun "$ST" $args || rc=$?
  [ "$rc" = 2 ] && [ -s "$T/err" ] || fail "standalone_usage_exits_2: '$args' exit $rc: $(cat "$T/err")"
done
[ ! -e "$ST/var/trust/uid" ] && [ ! -e "$T/elsewhere" ] || fail "standalone_usage_exits_2: wrote output"
echo "ok standalone_usage_exits_2"

if [ "$me" = 0 ]; then
  scenario "standalone_refuses_root: root uses the installed product; one stderr line, exit 1"
  ST="$T/sa-root"; stree "$ST"
  rc=0; srun "$ST" || rc=$?
  [ "$rc" = 1 ] && [ "$(wc -l < "$T/err" | tr -d ' ')" = 1 ] && grep -q 'root' "$T/err" \
    || fail "standalone_refuses_root: exit $rc: $(cat "$T/err")"
  [ ! -e "$ST/var/trust/uid" ] || fail "standalone_refuses_root: wrote uid/"
  echo "ok standalone_refuses_root"
  echo "skip: the rest of --standalone's cases need a user other than root"
else
  # platform: off macOS the mode has no Security.framework to read its admin and user domains from: only the test hooks stand in
  if [ "$darwin" = no ]; then
    scenario "standalone_not_available_without_hooks: one stderr line, exit 1, nothing written"
    ST="$T/sa-nohooks"; stree "$ST"
    rc=0; ( SAP="" SAC="" SUP="" SUC=""; srun "$ST" ) || rc=$?
    [ "$rc" = 1 ] && [ "$(wc -l < "$T/err" | tr -d ' ')" = 1 ] && grep -q 'not available in this build' "$T/err" \
      || fail "standalone_not_available_without_hooks: exit $rc: $(cat "$T/err")"
    [ ! -e "$ST/var/trust/uid" ] || fail "standalone_not_available_without_hooks: wrote uid/"
    echo "ok standalone_not_available_without_hooks"
  fi

  scenario "standalone_space_in_path: unpacked under a path with a space, reached through a symlinked parent, it writes <tree>/var/trust/uid/<uid>/current; with no admin or user settings, its trust is the seed's; inputs name the tree's files relative to it"
  ST="$T/a b/ca-certs-1"; stree "$ST"
  ln -s "$T/a b" "$T/linked"
  cp -R "$ST/var/trust/system" "$T/sa-seed"
  rc=0; srun "$T/linked/ca-certs-1" || rc=$?
  [ "$rc" = 0 ] && [ ! -s "$T/err" ] && [ ! -s "$T/stdout" ] || fail "standalone_space_in_path: exit $rc: $(cat "$T/err")"
  U="$ST/var/trust/uid/$me/current"
  complete "$U"
  [ "$(target "$U")" = build-1 ] || fail "standalone_space_in_path: current -> $(target "$U")"
  for f in keychain-anchors.pem bundle-anchors.pem deny; do
    same_lines "$U/$f" "$ST/var/trust/system/current/$f" || fail "standalone_space_in_path: $f differs from the seed's"
  done
  diff -r "$T/sa-seed" "$ST/var/trust/system" >/dev/null || fail "standalone_space_in_path: system/ changed"
  grep -q "^share/ca-certs/ca-certificates.crt [0-9]* [0-9]*\$" "$U/inputs" || fail "standalone_space_in_path: inputs: $(cat "$U/inputs")"
  grep -q "^share/ca-certs/mavericks-109-roots/SystemTrustSettings.plist " "$U/inputs" || fail "standalone_space_in_path: no fixture in inputs"
  if grep -q "^$T/a b/\|^$T/linked/" "$U/inputs"; then fail "standalone_space_in_path: an absolute tree path in inputs"; fi
  [ ! -e "$ST/var/trust/.tmp-keychains" ] || fail "standalone_space_in_path: keychain copies left"
  echo "ok standalone_space_in_path"

  scenario "standalone_layers_admin_and_user: an admin Deny of a fixture root and a user TrustRoot of root.der land in uid/<uid>/, and not in system/"
  ST="$T/sa-layers"; stree "$ST"
  SEED="$ST/var/trust/system/current"
  ADENY=""
  for c in "$ST"/share/ca-certs/mavericks-109-roots/certs/*.der; do
    if ! grep -q "$(fp sha256 "$c")" "$SEED/deny"; then ADENY="$c"; break; fi
  done
  [ -n "$ADENY" ] || fail "standalone_layers_admin_and_user: every fixture root is denied already"
  tsplist "$T/sa-admin.plist" "$(tsentry "$ADENY" "$DENY")"
  cp "$FX/root.der" "$T/sa-ucerts/"
  tsplist "$T/sa-user.plist" "$(tsentry "$FX/root.der" '<array/>')"
  rc=0; ( SAP="$T/sa-admin.plist" SUP="$T/sa-user.plist" SUC="$T/sa-ucerts"; srun "$ST" ) || rc=$?
  [ "$rc" = 0 ] && [ ! -s "$T/err" ] || fail "standalone_layers_admin_and_user: exit $rc: $(cat "$T/err")"
  U="$ST/var/trust/uid/$me/current"
  complete "$U"
  deny3 "$ADENY" > "$T/sa-want"
  while IFS= read -r l; do grep -qxF "$l" "$U/deny" || fail "standalone_layers_admin_and_user: deny lacks $l"; done < "$T/sa-want"
  if grep -qF "$(pem "$ADENY" | sed -n 2p)" "$U/keychain-anchors.pem"; then fail "standalone_layers_admin_and_user: the denied root is still anchored"; fi
  grep -qF "$(sed -n 2p "$T/root.pem")" "$U/keychain-anchors.pem" || fail "standalone_layers_admin_and_user: the user's root is not anchored"
  if grep -qF "$(sed -n 2p "$T/root.pem")" "$SEED/keychain-anchors.pem"; then fail "standalone_layers_admin_and_user: system/ changed"; fi
  echo "ok standalone_layers_admin_and_user"

  scenario "standalone_refuses_unsafe_tree: a tree, or a path in it, that is group- or world-writable or not a real directory is refused with one stderr line naming the rule, exit 1, and uid/ untouched"
  ST="$T/sa-unsafe"; stree "$ST"
  srun "$ST" || fail "standalone_refuses_unsafe_tree: first run: $(cat "$T/err")"
  ls -lR "$ST/var/trust" > "$T/sa-before"
  for how in tree-gw tree-ow var-gw trust-gw certs-gw trust-link var-file; do
    case "$how" in
      tree-gw) chmod g+w "$ST"; why=writable ;;
      tree-ow) chmod o+w "$ST"; why=writable ;;
      var-gw) chmod g+w "$ST/var"; why=writable ;;
      trust-gw) chmod g+w "$ST/var/trust"; why=writable ;;
      certs-gw) chmod g+w "$ST/share/ca-certs/mavericks-109-roots/certs"; why=writable ;;
      trust-link) mv "$ST/var/trust" "$T/sa-moved"; ln -s "$T/sa-moved" "$ST/var/trust"; why=symlink ;;
      var-file) mv "$ST/var" "$T/sa-moved-var"; : > "$ST/var"; why="not a directory" ;;
    esac
    rc=0; srun "$ST" || rc=$?
    [ "$rc" = 1 ] && [ "$(wc -l < "$T/err" | tr -d ' ')" = 1 ] && grep -q "$why" "$T/err" \
      || fail "standalone_refuses_unsafe_tree: $how: exit $rc: $(cat "$T/err")"
    case "$how" in
      trust-link) rm "$ST/var/trust"; mv "$T/sa-moved" "$ST/var/trust" ;;
      var-file) rm "$ST/var"; mv "$T/sa-moved-var" "$ST/var" ;;
      *) chmod go-w "$ST" "$ST/var" "$ST/var/trust" "$ST/share/ca-certs/mavericks-109-roots/certs" ;;
    esac
    ls -lR "$ST/var/trust" > "$T/sa-after"
    cmp -s "$T/sa-before" "$T/sa-after" || fail "standalone_refuses_unsafe_tree: $how: var/trust changed"
  done
  echo "ok standalone_refuses_unsafe_tree"

  scenario "standalone_failed_read_keeps_current: an admin or user trust-settings read that fails (here a hook file missing or unreadable) fails the run, exit 1 with one stderr line naming it, and current stays on its earlier build; it never counts as no settings"
  ST="$T/sa-failread"; stree "$ST"
  srun "$ST" || fail "standalone_failed_read_keeps_current: first run: $(cat "$T/err")"
  U="$ST/var/trust/uid/$me"
  cp "$T/sa-empty.plist" "$T/sa-unreadable.plist"
  chmod 000 "$T/sa-unreadable.plist"
  for how in admin-missing admin-unreadable user-missing user-unreadable; do
    case "$how" in
      *-missing) f="$T/sa-no-such.plist" ;;
      *) f="$T/sa-unreadable.plist" ;;
    esac
    rc=0
    case "$how" in
      admin-*) ( SAP="$f"; srun "$ST" ) || rc=$? ;;
      *) ( SUP="$f"; srun "$ST" ) || rc=$? ;;
    esac
    [ "$rc" = 1 ] && [ "$(wc -l < "$T/err" | tr -d ' ')" = 1 ] && grep -qF "$f" "$T/err" \
      || fail "standalone_failed_read_keeps_current: $how: exit $rc: $(cat "$T/err")"
    [ "$(target "$U/current")" = build-1 ] && [ "$(cd "$U" && echo build-*)" = build-1 ] \
      || fail "standalone_failed_read_keeps_current: $how: $(cd "$U" && echo *)"
    complete "$U/current"
  done
  chmod 644 "$T/sa-unreadable.plist"
  echo "ok standalone_failed_read_keeps_current"

  scenario "standalone_concurrent_runs: runs at once all exit 0, serialized by the output lock; current is always a complete build"
  ST="$T/sa-conc"; stree "$ST"
  pids=""
  for i in 1 2 3 4; do
    ( CA_CERTS_STANDALONE_ADMIN_PLIST="$SAP" CA_CERTS_STANDALONE_ADMIN_CERTS="$SAC"
      CA_CERTS_STANDALONE_USER_PLIST="$SUP" CA_CERTS_STANDALONE_USER_CERTS="$SUC"
      export CA_CERTS_STANDALONE_ADMIN_PLIST CA_CERTS_STANDALONE_ADMIN_CERTS CA_CERTS_STANDALONE_USER_PLIST CA_CERTS_STANDALONE_USER_CERTS
      exec "$ST/libexec/ca-certs-compile" --standalone ) >"$T/sc$i.out" 2>"$T/sc$i.err" &
    pids="$pids $!"
  done
  for p in $pids; do ( watchdog "$p" >/dev/null 2>&1 </dev/null & ) || fail "could not start a watchdog"; done
  for p in $pids; do wait "$p" || fail "standalone_concurrent_runs: a run failed: $(cat "$T"/sc*.err)"; done
  U="$ST/var/trust/uid/$me"
  complete "$U/current"
  for d in "$U"/build-*; do complete "$d"; done
  [ "$(cd "$U" && echo build-*)" = "build-3 build-4" ] || fail "standalone_concurrent_runs: $(cd "$U" && echo build-*)"
  echo "ok standalone_concurrent_runs"

  scenario "standalone_killed_keeps_current: a run killed (SIGKILL) once its tmp build is written leaves current on the previous build; the next run clears it"
  ST="$T/sa-kill"; stree "$ST"
  srun "$ST" || fail "standalone_killed_keeps_current: first run: $(cat "$T/err")"
  U="$ST/var/trust/uid/$me"
  ( CA_CERTS_COMPILE_HANG_AFTER=inputs
    CA_CERTS_STANDALONE_ADMIN_PLIST="$SAP" CA_CERTS_STANDALONE_ADMIN_CERTS="$SAC"
    CA_CERTS_STANDALONE_USER_PLIST="$SUP" CA_CERTS_STANDALONE_USER_CERTS="$SUC"
    export CA_CERTS_COMPILE_HANG_AFTER CA_CERTS_STANDALONE_ADMIN_PLIST CA_CERTS_STANDALONE_ADMIN_CERTS CA_CERTS_STANDALONE_USER_PLIST CA_CERTS_STANDALONE_USER_CERTS
    exec "$ST/libexec/ca-certs-compile" --standalone ) >"$T/sk.out" 2>"$T/sk.err" &
  kp=$!
  ( watchdog "$kp" >/dev/null 2>&1 </dev/null & ) || fail "could not start a watchdog"
  i=0; while [ ! -f "$U/build-2.tmp/inputs" ]; do
    i=$((i + 1)); [ "$i" -le 300 ] || { kill -9 "$kp"; fail "standalone_killed_keeps_current: no tmp build: $(cat "$T/sk.err")"; }
    sleep 0.1
  done
  kill -9 "$kp"; wait "$kp" 2>/dev/null || :
  [ "$(target "$U/current")" = build-1 ] || fail "standalone_killed_keeps_current: current -> $(target "$U/current")"
  complete "$U/current"
  srun "$ST" || fail "standalone_killed_keeps_current: next run: $(cat "$T/err")"
  [ "$(target "$U/current")" = build-2 ] && [ "$(cd "$U" && echo *.tmp)" = "*.tmp" ] \
    || fail "standalone_killed_keeps_current: after: current -> $(target "$U/current"), $(cd "$U" && echo *)"
  echo "ok standalone_killed_keeps_current"
fi

scenario "production mode's user domain (Darwin): the Trust Settings directory is a test hook, CA_CERTS_TRUST_SETTINGS_DIR, beside CA_CERTS_TREE; this user's own GeneratedUID names the plist"
# platform: macOS-only -- reads this Mac's trust settings (system, admin) and this user's keychains
if [ "$darwin" = yes ]; then
  me="$(id -u)"
  guid="$(dscl . -read "/Users/$(id -un)" GeneratedUID | sed 's/^GeneratedUID: *//')"
  case "$guid" in ????????-????-????-????-????????????) ;; *) fail "production: no GeneratedUID for $(id -un): $guid" ;; esac
  # spec: src/compile/main.c user_outputs_supported -- outcome (b): from macOS 11 (Darwin 20) on, no per-user outputs
  if [ "$(uname -r | cut -d. -f1)" -ge 20 ]; then users=no; else users=yes; fi
  TS="$T/ts"; PT="$T/ptree"
  mkdir -p "$TS" "$PT/share/ca-certs/distrust" "$PT/share/ca-certs/blocked"
  cp "$T/bundle.pem" "$PT/share/ca-certs/ca-certificates.crt"
  cp "$T/distrust/inter.pem" "$PT/share/ca-certs/distrust/"
  prod() {
    out="$1"; shift
    ( CA_CERTS_TREE="$PT" CA_CERTS_TRUST_SETTINGS_DIR="$TS"; export CA_CERTS_TREE CA_CERTS_TRUST_SETTINGS_DIR
      bounded "$T/stdout" "$T/err" --out "$out" "$@" )
  }
  uids() { for u in "$1"/uid/*; do [ -e "$u" ] && printf '%s ' "${u##*/}"; done | sed 's/ $//'; }
  UP="$TS/$guid.plist"

  scenario "production_uid_dir_written_when_voided: a user file CF can't read voids the user domain, as Apple's initFromData does; uid/N is still published, with one stderr line naming the file"
  O="$T/w1"
  printf 'not a property list\n' > "$UP"
  rc=0; prod "$O" --uid "$me" || rc=$?
  if [ "$users" = yes ]; then
    [ "$rc" = 0 ] || fail "production_uid_dir_written_when_voided: exit $rc: $(cat "$T/err")"
    [ "$(wc -l < "$T/err" | tr -d ' ')" = 1 ] && grep -qF "$UP" "$T/err" \
      || fail "production_uid_dir_written_when_voided: stderr: $(cat "$T/err")"
    complete "$O/uid/$me/current"
    [ ! -e "$O/system" ] || fail "production_uid_dir_written_when_voided: --uid wrote system/"
    scenario "...and a well-formed plist Apple would refuse voids it too, naming the check"
    cp "$T/void.plist" "$UP"
    rc=0; prod "$O" --uid "$me" || rc=$?
    [ "$rc" = 0 ] && [ "$(wc -l < "$T/err" | tr -d ' ')" = 1 ] && grep -q 'trustSettings is not an array' "$T/err" \
      || fail "production_uid_dir_written_when_voided: void.plist: exit $rc: $(cat "$T/err")"
  else
    [ "$rc" = 0 ] && [ ! -s "$T/err" ] && [ ! -e "$O/uid/$me" ] \
      || fail "production_uid_dir_written_when_voided: macOS 11+: exit $rc, $(uids "$O"): $(cat "$T/err")"
  fi
  echo "ok production_uid_dir_written_when_voided"

  scenario "production_user_outputs: system/ and then every user with a plist; an orphan plist (no local account) is ignored; a uid/ without a plist is removed; XML and binary plists alike"
  O="$T/w2"
  tsplist "$UP" "$(tsentry "$FX/root2.der" "$DENY")"
  : > "$TS/12345678-9ABC-4DEF-8123-456789ABCDEF.plist"
  : > "$TS/Admin.plist.not-a-user"
  compile "$O" "$T/bundle.pem" --uid 99999 || fail "production_user_outputs: seeding uid/99999: $(cat "$T/err")"
  for form in xml binary; do
    # platform: guarded macOS-only call -- this whole block runs only when [ "$darwin" = yes ]
    [ "$form" = xml ] || plutil -convert binary1 "$UP" || fail "production_user_outputs: plutil"
    rc=0; prod "$O" || rc=$?
    [ "$rc" = 0 ] && [ ! -s "$T/err" ] || fail "production_user_outputs: $form: exit $rc: $(cat "$T/err")"
    complete "$O/system/current"
    if grep -q "$(fp sha256 "$FX/root2.der")" "$O/system/current/deny"; then
      fail "production_user_outputs: the user's Deny reached system/"
    fi
    if [ "$users" = yes ]; then
      [ "$(uids "$O")" = "$me" ] || fail "production_user_outputs: $form: uid/ holds $(uids "$O")"
      complete "$O/uid/$me/current"
      deny3 "$FX/root2.der" > "$T/root2-deny"
      while IFS= read -r h; do
        grep -qx "$h" "$O/uid/$me/current/deny" || fail "production_user_outputs: $form: uid deny lacks $h"
      done < "$T/root2-deny"
      [ ! -s "$O/uid/$me/current/bundle-anchors.pem" ] || fail "production_user_outputs: $form: root2 still a bundle anchor"
      I="$O/uid/$me/current/inputs"
      grep -q "^$UP $(wc -c < "$UP" | tr -d ' ') " "$I" || fail "production_user_outputs: $form: inputs lack the plist: $(cat "$I")"
      LC_ALL=C sort -u "$I" | cmp -s - "$I" || fail "production_user_outputs: $form: inputs not sorted and unique"
      # spec: payload/Library/LaunchDaemons/dev.mavergreen.ca-certs.compile.plist WatchPaths -- the daemon does not watch a user's keychains, so they stay out of inputs
      ! grep -qF "$HOME/Library/Keychains/" "$I" || fail "production_user_outputs: $form: inputs name a user keychain: $(grep -F "$HOME/Library/Keychains/" "$I")"
    else
      [ -z "$(uids "$O")" ] || fail "production_user_outputs: macOS 11+: uid/ holds $(uids "$O")"
    fi
  done
  scenario "the plist goes: so does uid/N"
  rm "$UP"
  rc=0; prod "$O" || rc=$?
  [ "$rc" = 0 ] && [ ! -s "$T/err" ] || fail "production_user_outputs: after removal: exit $rc: $(cat "$T/err")"
  [ -z "$(uids "$O")" ] || fail "production_user_outputs: after removal: uid/ holds $(uids "$O")"
  scenario "--uid of a user without a plist removes just that user"
  compile "$O" "$T/bundle.pem" --uid "$me" || fail "production_user_outputs: reseeding"
  compile "$O" "$T/bundle.pem" --uid 99999 || fail "production_user_outputs: reseeding"
  rc=0; prod "$O" --uid "$me" || rc=$?
  [ "$rc" = 0 ] && [ ! -s "$T/err" ] && [ "$(uids "$O")" = 99999 ] \
    || fail "production_user_outputs: --uid without a plist: exit $rc, $(uids "$O"): $(cat "$T/err")"
  rm -f "$TS"/*
  echo "ok production_user_outputs"

  scenario "production_alias_uuid_ignored: a compatibility UUID (FFFFEEEE-DDDD-CCCC-BBBB-AAAA<uid>) maps to this uid, but Apple reads only the user's own GeneratedUID file, so it is ignored"
  O="$T/w3"
  tsplist "$TS/FFFFEEEE-DDDD-CCCC-BBBB-AAAA$(printf '%08X' "$me").plist" "$(tsentry "$FX/root2.der" "$DENY")"
  rc=0; prod "$O" || rc=$?
  [ "$rc" = 0 ] && [ ! -s "$T/err" ] && [ -z "$(uids "$O")" ] \
    || fail "production_alias_uuid_ignored: exit $rc, uid/ holds $(uids "$O"): $(cat "$T/err")"
  rm -f "$TS"/*
  echo "ok production_alias_uuid_ignored"

  scenario "production_unreadable_plist_skipped: not as root, a user file it may not read (EACCES) is skipped silently: nothing written, and an existing uid/N kept. (As root EACCES fails the run instead; unit unreadable_user_plist_decision covers that branch.)"
  if [ "$(id -u)" != 0 ] && [ "$users" = yes ]; then
    O="$T/w4"
    compile "$O" "$T/bundle.pem" --uid "$me" || fail "production_unreadable_plist_skipped: seeding"
    tsplist "$UP" "$(tsentry "$FX/root2.der" "$DENY")"
    chmod 000 "$UP"
    rc=0; prod "$O" || rc=$?
    chmod 644 "$UP"
    [ "$rc" = 0 ] && [ ! -s "$T/err" ] || fail "production_unreadable_plist_skipped: exit $rc: $(cat "$T/err")"
    [ "$(target "$O/uid/$me/current")" = build-1 ] || fail "production_unreadable_plist_skipped: uid/$me was rewritten or removed"
    rm -f "$TS"/*
    echo "ok production_unreadable_plist_skipped"
  fi

  scenario "production_unreadable_plist_fails_run: a user file that can't be read for any reason but ENOENT (here EISDIR), or EACCES not as root, fails the run: exit 1, one stderr line naming it, uid/N kept as it was"
  if [ "$users" = yes ]; then
    O="$T/w4b"
    compile "$O" "$T/bundle.pem" --uid "$me" || fail "production_unreadable_plist_fails_run: seeding"
    mkdir "$UP"
    rc=0; prod "$O" || rc=$?
    rmdir "$UP"
    [ "$rc" = 1 ] || fail "production_unreadable_plist_fails_run: exit $rc: $(cat "$T/err")"
    [ "$(wc -l < "$T/err" | tr -d ' ')" = 1 ] && grep -qF "$UP" "$T/err" \
      || fail "production_unreadable_plist_fails_run: stderr: $(cat "$T/err")"
    [ "$(target "$O/uid/$me/current")" = build-1 ] || fail "production_unreadable_plist_fails_run: uid/$me was rewritten or removed"
    rm -rf "$TS"/*
    echo "ok production_unreadable_plist_fails_run"
  fi

  scenario "production_user_fifo_fails_run: a FIFO named like a user's plist is not a regular file: the run fails at once, with one stderr line naming it, instead of blocking in open; uid/N kept as it was"
  if [ "$users" = yes ]; then
    O="$T/w4c"
    compile "$O" "$T/bundle.pem" --uid "$me" || fail "production_user_fifo_fails_run: seeding"
    mkfifo "$UP"
    rc=0; prod "$O" || rc=$?
    rm -f "$UP"
    [ "$rc" = 1 ] || fail "production_user_fifo_fails_run: exit $rc (137: it hung): $(cat "$T/err")"
    [ "$(wc -l < "$T/err" | tr -d ' ')" = 1 ] && grep -qF "$UP: not a regular file" "$T/err" \
      || fail "production_user_fifo_fails_run: stderr: $(cat "$T/err")"
    [ "$(target "$O/uid/$me/current")" = build-1 ] || fail "production_user_fifo_fails_run: uid/$me was rewritten or removed"
    echo "ok production_user_fifo_fails_run"
  fi

  scenario "production_user_keychain_symlinks_refused: a user's keychain feeds their candidates only when ~/Library, ~/Library/Keychains and the keychain itself are no symlinks; CA_CERTS_USER_HOME (a test hook) stands in for the home"
  # platform: /System/Library/Keychains/SystemCACertificates.keychain is a keychain of intermediates, none in the root store, on Mac OS X 10.9 to 10.15
  SCA=/System/Library/Keychains/SystemCACertificates.keychain
  if [ "$users" = yes ] && [ -f "$SCA" ]; then
    O="$T/w4e"; H="$T/home"; E="$T/elsewhere"
    # platform: guarded macOS-only call -- security find-certificate only reads the keychain named
    security find-certificate -p "$SCA" > "$T/kc.pem" || fail "production_user_keychain_symlinks_refused: no certificate in $SCA"
    openssl x509 -in "$T/kc.pem" -outform DER -out "$T/kc.der" || fail "production_user_keychain_symlinks_refused: openssl"
    body="$(sed -n 2p "$T/kc.pem")"
    tsplist "$UP" "$(tsentry "$T/kc.der" '<array/>')"
    khome() {
      what="$1" want="$2"
      rc=0; ( CA_CERTS_USER_HOME="$H"; export CA_CERTS_USER_HOME; prod "$O" --uid "$me" ) || rc=$?
      [ "$rc" = 0 ] && [ ! -s "$T/err" ] || fail "production_user_keychain_symlinks_refused: $what: exit $rc: $(cat "$T/err")"
      if grep -qF "$body" "$O/uid/$me/current/keychain-anchors.pem"; then got=yes; else got=no; fi
      [ "$got" = "$want" ] || fail "production_user_keychain_symlinks_refused: $what: anchored $got, want $want"
    }
    mkdir -p "$H/Library/Keychains" "$E/Keychains"
    cp "$SCA" "$H/Library/Keychains/ca.keychain"; cp "$SCA" "$E/Keychains/ca.keychain"; cp "$SCA" "$E/ca.keychain"
    khome "real directories" yes
    rm "$H/Library/Keychains/ca.keychain"; ln -s "$E/ca.keychain" "$H/Library/Keychains/ca.keychain"
    khome "the keychain a symlink" no
    rm -r "$H/Library/Keychains"; ln -s "$E/Keychains" "$H/Library/Keychains"
    khome "Keychains a symlink" no
    rm -r "$H/Library"; ln -s "$E" "$H/Library"
    khome "Library a symlink" no
    rm -rf "$H" "$E"
    [ ! -e "$O/.tmp-keychains" ] || fail "production_user_keychain_symlinks_refused: $O/.tmp-keychains left behind"
    echo "ok production_user_keychain_symlinks_refused"

    scenario "production_user_keychain_capped: a user's keychain over 64 MiB is not copied or read: one stderr line naming the first, however many there are (here two, one with hard links), the run goes on and reads the user's other keychains, and its copies leave nothing behind"
    mkdir -p "$H/Library/Keychains"
    cp "$SCA" "$H/Library/Keychains/ca.keychain"
    # platform: dd with count=0 and seek makes a file of that size without writing its bytes (sparse where the file system allows)
    dd if=/dev/zero of="$H/Library/Keychains/big.keychain" bs=1 count=0 seek=67108865 2>/dev/null \
      && dd if=/dev/zero of="$H/Library/Keychains/big2.keychain" bs=1 count=0 seek=67108865 2>/dev/null \
      || fail "production_user_keychain_capped: dd"
    for l in 1 2 3; do ln "$H/Library/Keychains/big.keychain" "$H/Library/Keychains/big1$l.keychain"; done
    rc=0; ( CA_CERTS_USER_HOME="$H"; export CA_CERTS_USER_HOME; prod "$O" --uid "$me" ) || rc=$?
    [ "$rc" = 0 ] || fail "production_user_keychain_capped: exit $rc: $(cat "$T/err")"
    [ "$(wc -l < "$T/err" | tr -d ' ')" = 1 ] && grep -qF "$H/Library/Keychains/big.keychain: over 64 MiB; not read" "$T/err" \
      || fail "production_user_keychain_capped: stderr: $(cat "$T/err")"
    grep -qF "$body" "$O/uid/$me/current/keychain-anchors.pem" || fail "production_user_keychain_capped: ca.keychain not read"
    [ ! -e "$O/.tmp-keychains" ] || fail "production_user_keychain_capped: $O/.tmp-keychains left behind"
    echo "ok production_user_keychain_capped"

    scenario "production_keychain_tmp_unmakeable: when OUTROOT/.tmp-keychains can't be made, that user's keychains are skipped with one stderr line, and the run still publishes and exits 0"
    if [ "$(id -u)" != 0 ]; then
      rm "$H/Library"/Keychains/big*.keychain
      chmod 555 "$O"
      rc=0; ( CA_CERTS_USER_HOME="$H"; export CA_CERTS_USER_HOME; prod "$O" --uid "$me" ) || rc=$?
      chmod 755 "$O"
      [ "$rc" = 0 ] || fail "production_keychain_tmp_unmakeable: exit $rc: $(cat "$T/err")"
      [ "$(wc -l < "$T/err" | tr -d ' ')" = 1 ] && grep -qF "$O/.tmp-keychains: Permission denied; uid $me's keychains not read" "$T/err" \
        || fail "production_keychain_tmp_unmakeable: stderr: $(cat "$T/err")"
      complete "$O/uid/$me/current"
      ! grep -qF "$body" "$O/uid/$me/current/keychain-anchors.pem" || fail "production_keychain_tmp_unmakeable: ca.keychain read anyway"
      echo "ok production_keychain_tmp_unmakeable"
    fi
    rm -rf "$H"

    scenario "production_keychain_copies_cleared: what a killed run left in OUTROOT/.tmp-keychains is gone after the next run, even one that reads no keychain"
    mkdir -p "$O/.tmp-keychains/stale"; : > "$O/.tmp-keychains/0.keychain"
    rm -f "$TS"/*
    rc=0; prod "$O" --uid "$me" || rc=$?
    [ "$rc" = 0 ] && [ ! -s "$T/err" ] || fail "production_keychain_copies_cleared: exit $rc: $(cat "$T/err")"
    [ ! -e "$O/.tmp-keychains" ] || fail "production_keychain_copies_cleared: $O/.tmp-keychains still there: $(ls -R "$O/.tmp-keychains")"
    echo "ok production_keychain_copies_cleared"

    scenario "production_user_keychain_budget: each user's keychains share one budget, 32 files and 64 MiB in all; a hard link to a keychain already read is not read again; past the budget, one stderr line and the rest are skipped, and the run goes on"
    tsplist "$UP" "$(tsentry "$T/kc.der" '<array/>')"
    kbudget() {
      what="$1" lines="$2" grepfor="$3"
      rc=0; ( CA_CERTS_USER_HOME="$H"; export CA_CERTS_USER_HOME; prod "$O" --uid "$me" ) || rc=$?
      [ "$rc" = 0 ] && [ "$(wc -l < "$T/err" | tr -d ' ')" = "$lines" ] || fail "production_user_keychain_budget: $what: exit $rc: $(cat "$T/err")"
      [ -z "$grepfor" ] || grep -qF "$grepfor" "$T/err" || fail "production_user_keychain_budget: $what: stderr: $(cat "$T/err")"
      grep -qF "$body" "$O/uid/$me/current/keychain-anchors.pem" || fail "production_user_keychain_budget: $what: the first keychain not read"
      [ ! -e "$O/.tmp-keychains" ] || fail "production_user_keychain_budget: $what: $O/.tmp-keychains left behind"
    }
    K="$H/Library/Keychains"
    mkdir -p "$K"; cp "$SCA" "$K/a.keychain"
    i=0; while [ "$i" -lt 40 ]; do ln "$K/a.keychain" "$K/l$i.keychain"; i=$((i + 1)); done
    kbudget "40 hard links to one keychain" 0 ""
    rm -f "$K"/*
    cp "$SCA" "$K/a10.keychain"
    i=11; while [ "$i" -lt 43 ]; do printf 'not a keychain %s\n' "$i" > "$K/a$i.keychain"; i=$((i + 1)); done
    kbudget "33 keychains" 1 "$K/a42.keychain: past uid $me's keychain budget (32 files, 64 MiB)"
    rm -f "$K"/*
    cp "$SCA" "$K/a.keychain"
    # platform: dd with count=0 and seek makes a file of that size without writing its bytes (sparse where the file system allows)
    dd if=/dev/zero of="$K/b.keychain" bs=1 count=0 seek=34603008 2>/dev/null && dd if=/dev/zero of="$K/c.keychain" bs=1 count=0 seek=34603008 2>/dev/null \
      || fail "production_user_keychain_budget: dd"
    kbudget "two 33 MiB keychains" 1 "$K/c.keychain: past uid $me's keychain budget (32 files, 64 MiB)"
    echo "ok production_user_keychain_budget"

    scenario "production_keychain_budget_contained: a user whose keychains overrun the budget doesn't hold back a later user's output in the same run"
    vu="$(dscl . -list /Users UniqueID | awk -v me="$me" '$2 > me { print $1 }' | head -n 1)"
    if [ -n "$vu" ]; then
      vuid="$(id -u "$vu")"
      vguid="$(dscl . -read "/Users/$vu" GeneratedUID | sed 's/^GeneratedUID: *//')"
      i=0; while [ "$i" -lt 40 ]; do ln "$K/a.keychain" "$K/l$i.keychain"; i=$((i + 1)); done
      tsplist "$TS/$vguid.plist" "$(tsentry "$FX/root2.der" "$DENY")"
      rc=0; ( CA_CERTS_USER_HOME="$H"; export CA_CERTS_USER_HOME; prod "$O" ) || rc=$?
      [ "$rc" = 0 ] && [ "$(wc -l < "$T/err" | tr -d ' ')" = 1 ] && grep -qF "past uid $me's keychain budget" "$T/err" \
        || fail "production_keychain_budget_contained: exit $rc: $(cat "$T/err")"
      grep -qx "sha256 $(fp sha256 "$FX/root2.der")" "$O/uid/$vuid/current/deny" \
        || fail "production_keychain_budget_contained: uid/$vuid lacks the Deny of its user (uid $vuid, after uid $me)"
      echo "ok production_keychain_budget_contained"
      rm -f "$TS/$vguid.plist"
    fi

    scenario "production_user_keychain_certs_capped: at most 1024 certificates in all from a user's keychains; past that, one stderr line naming the user, and the rest are not read"
    rm -f "$K"/*
    i=10; while [ "$i" -lt 22 ]; do cp "$SCA" "$K/a$i.keychain"; i=$((i + 1)); done
    kbudget "12 keychains of 88 certificates" 1 "uid $me: past 1024 certificates in its keychains; the rest not read"
    echo "ok production_user_keychain_certs_capped"

    scenario "production_user_keychain_names_capped: at most 256 *.keychain names are considered for a user, before any is sorted or opened; past that, one stderr line"
    rm -f "$K"/*
    i=0; while [ "$i" -lt 300 ]; do ln -s /nonexistent "$K/s$i.keychain"; i=$((i + 1)); done
    rc=0; ( CA_CERTS_USER_HOME="$H"; export CA_CERTS_USER_HOME; prod "$O" --uid "$me" ) || rc=$?
    [ "$rc" = 0 ] && [ "$(wc -l < "$T/err" | tr -d ' ')" = 1 ] && grep -qF "$K: over 256 keychain names; the rest not read" "$T/err" \
      || fail "production_user_keychain_names_capped: exit $rc: $(cat "$T/err")"
    echo "ok production_user_keychain_names_capped"
    rm -f "$K"/*

    scenario "production_user_child_time_limit: each user's output is compiled in its own child with 20 s: a user that overruns is stopped, with one stderr line naming the uid, its unfinished build and keychain copy removed and its previous build kept, and the other user is still written in the same run, whichever goes first"
    if [ -n "$vu" ]; then
      O="$T/w4g"
      tsplist "$UP" "$(tsentry "$T/kc.der" '<array/>')"
      tsplist "$TS/$vguid.plist" "$(tsentry "$T/kc.der" '<array/>')"
      rc=0; prod "$O" || rc=$?
      [ "$rc" = 0 ] && [ ! -s "$T/err" ] || fail "production_user_child_time_limit: seeding: exit $rc: $(cat "$T/err")"
      before="$(target "$O/uid/$me/current")"
      tsplist "$UP" "$(tsentry "$FX/root2.der" "$DENY")"
      tsplist "$TS/$vguid.plist" "$(tsentry "$FX/root2.der" "$DENY")"
      for round in 1 2; do
        vbefore="$(target "$O/uid/$vuid/current")"
        t0="$(date +%s)"
        rc=0; ( CA_CERTS_COMPILE_SLOW_UID="$me"; export CA_CERTS_COMPILE_SLOW_UID; prod "$O" ) || rc=$?
        t1="$(date +%s)"
        [ "$rc" = 1 ] && [ "$(wc -l < "$T/err" | tr -d ' ')" = 1 ] \
          && grep -qF "uid $me: took over 20 s; stopped, its unfinished build discarded, uid/$me kept as it was" "$T/err" \
          || fail "production_user_child_time_limit: round $round: exit $rc: $(cat "$T/err")"
        [ $((t1 - t0)) -lt 60 ] || fail "production_user_child_time_limit: round $round: the run took $((t1 - t0)) s"
        [ "$(target "$O/uid/$me/current")" = "$before" ] || fail "production_user_child_time_limit: round $round: uid/$me's current moved"
        [ -z "$(ls -d "$O/uid/$me"/*.tmp 2>/dev/null)" ] || fail "production_user_child_time_limit: round $round: uid/$me holds $(ls -d "$O/uid/$me"/*.tmp)"
        [ ! -e "$O/.tmp-keychains" ] || fail "production_user_child_time_limit: round $round: the killed child's keychain copy is left: $(ls "$O/.tmp-keychains")"
        [ "$(target "$O/uid/$vuid/current")" != "$vbefore" ] || fail "production_user_child_time_limit: round $round: uid/$vuid not rewritten"
        grep -qx "sha256 $(fp sha256 "$FX/root2.der")" "$O/uid/$vuid/current/deny" \
          || fail "production_user_child_time_limit: round $round: uid/$vuid lacks its user's Deny"
        complete "$O/system/current"
      done
      echo "ok production_user_child_time_limit"

      scenario "production_users_out_of_time: each child gets at most the watchdog's time left less 10 s; once too little is left, the rest of the users get one stderr line naming them, the removal of users without settings still runs, and the next run starts the users elsewhere. CA_CERTS_COMPILE_WATCHDOG (a test hook) shortens the watchdog"
      compile "$O" "$T/bundle.pem" --uid 99999 || fail "production_users_out_of_time: seeding uid/99999"
      first1=""
      for round in 1 2; do
        [ "$round" = 1 ] || compile "$O" "$T/bundle.pem" --uid 99999 || fail "production_users_out_of_time: reseeding uid/99999"
        rc=0; ( CA_CERTS_COMPILE_SLOW_UID="$me,$vuid" CA_CERTS_COMPILE_WATCHDOG=26
                export CA_CERTS_COMPILE_SLOW_UID CA_CERTS_COMPILE_WATCHDOG; prod "$O" ) || rc=$?
        [ "$rc" = 1 ] && [ "$(wc -l < "$T/err" | tr -d ' ')" = 2 ] || fail "production_users_out_of_time: round $round: exit $rc: $(cat "$T/err")"
        first="$(sed -n 's/^ca-certs-compile: uid \([0-9]*\): took over 1[0-9] s; stopped.*/\1/p' "$T/err")"
        [ -n "$first" ] || fail "production_users_out_of_time: round $round: no user stopped within the time left: $(cat "$T/err")"
        if [ "$first" = "$me" ]; then second="$vuid"; else second="$me"; fi
        grep -qx "ca-certs-compile: out of time; not compiled, kept as they were: uid $second" "$T/err" \
          || fail "production_users_out_of_time: round $round: stderr: $(cat "$T/err")"
        [ ! -e "$O/uid/99999" ] || fail "production_users_out_of_time: round $round: uid/99999, without settings, kept"
        [ ! -e "$O/.tmp-keychains" ] || fail "production_users_out_of_time: round $round: a keychain copy is left"
        if [ "$round" = 1 ]; then first1="$first"; else [ "$first" != "$first1" ] || fail "production_users_out_of_time: uid $first went first in both runs"; fi
      done
      rm -f "$TS/$vguid.plist"
      echo "ok production_users_out_of_time"
    fi
    rm -rf "$H"; rm -f "$TS"/*
  fi

  scenario "production_strays_removed: production removes a uid/ entry no writer makes and no consumer reads (uid/0501, a crash's uid/<n>.tmp), on every macOS"
  O="$T/w4d"
  mkdir -p "$O/uid/0501" "$O/uid/77.tmp"
  : > "$O/uid/0501/format"
  rc=0; prod "$O" || rc=$?
  [ "$rc" = 0 ] && [ ! -s "$T/err" ] || fail "production_strays_removed: exit $rc: $(cat "$T/err")"
  [ ! -e "$O/uid/0501" ] && [ ! -e "$O/uid/0501.tmp" ] && [ ! -e "$O/uid/77.tmp" ] \
    || fail "production_strays_removed: uid/ holds $(ls "$O/uid" | tr '\n' ' ')"
  echo "ok production_strays_removed"

  scenario "production_relative_paths_refused: production refuses a relative --out or CA_CERTS_TREE: exit 1, one stderr line naming it, nothing written"
  O="$T/w4f"; mkdir -p "$O"
  rc=0; ( cd "$O" && CA_CERTS_TREE="$PT" CA_CERTS_TRUST_SETTINGS_DIR="$TS" "$B" --out rel >"$T/stdout" 2>"$T/err" ) || rc=$?
  [ "$rc" = 1 ] && [ "$(wc -l < "$T/err" | tr -d ' ')" = 1 ] && grep -qF "absolute" "$T/err" && grep -qF -- "--out" "$T/err" \
    || fail "production_relative_paths_refused: --out rel: exit $rc: $(cat "$T/err")"
  [ ! -e "$O/rel" ] || fail "production_relative_paths_refused: --out rel: $O/rel written"
  ln -s "$PT" "$O/tree"
  rc=0; ( cd "$O" && CA_CERTS_TREE=tree CA_CERTS_TRUST_SETTINGS_DIR="$TS" "$B" --out "$O/out" >"$T/stdout" 2>"$T/err" ) || rc=$?
  [ "$rc" = 1 ] && [ "$(wc -l < "$T/err" | tr -d ' ')" = 1 ] && grep -qF "absolute" "$T/err" && grep -qF "CA_CERTS_TREE" "$T/err" \
    || fail "production_relative_paths_refused: CA_CERTS_TREE=tree: exit $rc: $(cat "$T/err")"
  [ ! -e "$O/out" ] || fail "production_relative_paths_refused: CA_CERTS_TREE=tree: $O/out written"
  echo "ok production_relative_paths_refused"

  scenario "production_test_hooks_debug_line: under CA_CERTS_COMPILE_DEBUG=1, CA_CERTS_TREE and CA_CERTS_TRUST_SETTINGS_DIR, when set, each say so in one line; without it, nothing"
  rc=0; ( CA_CERTS_COMPILE_DEBUG=1; export CA_CERTS_COMPILE_DEBUG; prod "$T/w4e" ) || rc=$?
  [ "$rc" = 0 ] || fail "production_test_hooks_debug_line: exit $rc: $(cat "$T/err")"
  [ "$(grep -c -F "ca-certs-compile: debug: CA_CERTS_TREE=$PT " "$T/err")" = 1 ] \
    && [ "$(grep -c -F "ca-certs-compile: debug: CA_CERTS_TRUST_SETTINGS_DIR=$TS " "$T/err")" = 1 ] \
    || fail "production_test_hooks_debug_line: stderr: $(grep -v '^admin ' "$T/err")"
  rc=0; prod "$T/w4e" || rc=$?
  [ "$rc" = 0 ] && [ ! -s "$T/err" ] || fail "production_test_hooks_debug_line: without debug: exit $rc: $(cat "$T/err")"
  echo "ok production_test_hooks_debug_line"

  scenario "production_daemon_log_trimmed: when stderr is the tree's var/log/ca-certs-compile.log, the daemon's log, and it has grown past 1 MiB, the run first cuts it to its last 64 KiB, whole lines; any other stderr, or a smaller log, is left alone"
  mkdir -p "$PT/var/log"
  L="$PT/var/log/ca-certs-compile.log"
  plog() {  # stderr appended to $1, as launchd's StandardErrorPath is
    ( CA_CERTS_TREE="$PT" CA_CERTS_TRUST_SETTINGS_DIR="$TS"; export CA_CERTS_TREE CA_CERTS_TRUST_SETTINGS_DIR
      "$B" --out "$T/w6" >"$T/stdout" 2>>"$1" &
      p=$!
      ( watchdog "$p" >/dev/null 2>&1 </dev/null & ) || fail "could not start a watchdog"
      wait "$p" )
  }
  big() {
    : > "$1"; i=0
    while [ "$i" -lt 1025 ]; do printf "%0${2}d\n" "$i" >> "$1"; i=$((i + 1)); done
    [ -z "$3" ] || printf '%s\n' "$3" >> "$1"
  }
  # spec: src/compile/main.c trim_daemon_log -- the last 65536 bytes, all of them when the byte before them ends a line, else from just past their first newline
  want_tail() {
    if [ -z "$(tail -c 65537 "$1" | head -c 1 | tr -d '\n')" ]; then tail -c 65536 "$1"
    else tail -c 65536 "$1" | sed 1d; fi
  }
  for shape in "1022 the-last-line mid-line" "1023 '' aligned"; do
    eval "set -- $shape"
    big "$L" "$1" "$2"
    [ "$(wc -c < "$L" | tr -d ' ')" -gt 1048576 ] || fail "production_daemon_log_trimmed: $3: could not make a log past 1 MiB"
    want_tail "$L" > "$T/want-tail"
    case "$3" in
      aligned) [ "$(wc -c < "$T/want-tail" | tr -d ' ')" = 65536 ] || fail "production_daemon_log_trimmed: the aligned shape does not align" ;;
      *) [ "$(wc -c < "$T/want-tail" | tr -d ' ')" -lt 65536 ] || fail "production_daemon_log_trimmed: the mid-line shape aligns" ;;
    esac
    rc=0; plog "$L" || rc=$?
    [ "$rc" = 0 ] || fail "production_daemon_log_trimmed: $3: exit $rc: $(tail -c 2000 "$L")"
    cmp -s "$L" "$T/want-tail" || fail "production_daemon_log_trimmed: $3: the daemon's log holds $(wc -c < "$L" | tr -d ' ') bytes, not its last whole lines within 64 KiB ($(wc -c < "$T/want-tail" | tr -d ' '))"
  done
  big "$T/other.log" 1022 the-last-line
  osz="$(wc -c < "$T/other.log" | tr -d ' ')"
  rc=0; plog "$T/other.log" || rc=$?
  [ "$rc" = 0 ] && [ "$(wc -c < "$T/other.log" | tr -d ' ')" = "$osz" ] \
    || fail "production_daemon_log_trimmed: another file as stderr: exit $rc, $(wc -c < "$T/other.log" | tr -d ' ') bytes"
  printf 'an earlier line\n' > "$L"
  rc=0; plog "$L" || rc=$?
  [ "$rc" = 0 ] && [ "$(cat "$L")" = "an earlier line" ] || fail "production_daemon_log_trimmed: a small log: exit $rc: $(cat "$L")"
  rm -f "$T/other.log"
  echo "ok production_daemon_log_trimmed"

  scenario "production_publishes_contract: production with its own output (no --out) replaces the tree's contract bundle with system/current's bundle-anchors.pem; with --out, or with --uid, it leaves it alone"
  mkdir -p "$PT/etc/openssl/certs" "$PT/var"
  printf 'shipped\n' > "$PT/etc/openssl/certs/ca-certificates.crt"
  rc=0; prod "$T/w5" || rc=$?
  [ "$rc" = 0 ] || fail "production_publishes_contract: --out: exit $rc: $(cat "$T/err")"
  rc=0; ( CA_CERTS_TREE="$PT" CA_CERTS_TRUST_SETTINGS_DIR="$TS"; export CA_CERTS_TREE CA_CERTS_TRUST_SETTINGS_DIR
    bounded "$T/stdout" "$T/err" --uid "$me" ) || rc=$?
  [ "$rc" = 0 ] || fail "production_publishes_contract: --uid: exit $rc: $(cat "$T/err")"
  [ "$(cat "$PT/etc/openssl/certs/ca-certificates.crt")" = shipped ] || fail "production_publishes_contract: --out or --uid replaced the contract bundle"
  rc=0; ( CA_CERTS_TREE="$PT" CA_CERTS_TRUST_SETTINGS_DIR="$TS"; export CA_CERTS_TREE CA_CERTS_TRUST_SETTINGS_DIR
    bounded "$T/stdout" "$T/err" ) || rc=$?
  [ "$rc" = 0 ] && [ ! -s "$T/err" ] || fail "production_publishes_contract: exit $rc: $(cat "$T/err")"
  complete "$PT/var/trust/system/current"
  cmp -s "$PT/etc/openssl/certs/ca-certificates.crt" "$PT/var/trust/system/current/bundle-anchors.pem" \
    || fail "production_publishes_contract: the contract bundle is not system/current/bundle-anchors.pem"
  echo "ok production_publishes_contract"
fi
