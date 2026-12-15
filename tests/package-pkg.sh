#!/bin/sh
# platform: host-agnostic -- shipyard's pkg_read.sh (stevedore) reads the built pkg, and clang22's llvm-lipo its Mach-O
# spec: README.md "For other Mavergreen products" -- the bundle path is a contract; and the hook must be a real file
set -eu
R="$(cd "$(dirname "$0")/.." && pwd)"
. "$R/tests/lib/assert.sh"
PKG="$(ls "${DIST:-/nonexistent}"/ca-certs-*.pkg 2>/dev/null | head -n 1)"
[ -n "$PKG" ] || { echo "package-pkg: no DIST/ca-certs-*.pkg -- skipping"; exit 77; }
MAVERICKS_ROOT="$R"; export MAVERICKS_ROOT
. "$R/build/msc.sh"
. "$SHIPYARD/lib/mach-nm.sh"
LIPO="$(shipyard_mach_tool lipo)"
T="$(mktemp -d "${TMPDIR:-/tmp}/capkg.XXXXXX")"
trap 'rm -rf "$T"' EXIT
id="$(sh "$SHIPYARD/product-name.sh" identifier ca-certs)" || fail "ca-certs is not in shipyard's registry"
sh "$SHIPYARD/pkg_read.sh" expand "$PKG" "$T/x" || fail "pkg_read could not expand $PKG"
sh "$SHIPYARD/pkg_read.sh" payload "$T/x" "$id" "$T/root" || fail "could not unpack the $id payload"
sh "$SHIPYARD/pkg_read.sh" list "$T/x" "$id" > "$T/list" || fail "could not list the $id payload"
tree="$T/root/usr/local/mavergreen/ca-certs"
# platform: the product pkg holds several components (mavergreen-base has a postinstall of its own) and find's order is
#   unstable, so take the $id component's scripts by its PackageInfo identifier, as pkg_read.sh picks a component
comp=""
for pi in "$T"/x/*/PackageInfo; do
  [ -f "$pi" ] && grep -qF "identifier=\"$id\"" "$pi" || continue
  [ -z "$comp" ] || fail "more than one component is $id"
  comp="${pi%/PackageInfo}"
done
[ -n "$comp" ] || fail "no $id component in the pkg"
sh "$SHIPYARD/pkg_read.sh" facts "$T/x" > "$T/facts" || fail "pkg_read could not read the facts of $PKG"
for s in postinstall preinstall; do
  grep -qx "component $id script $s" "$T/facts" || fail "pkg_read reports no $s script for the $id component"
done
post="$comp/Scripts/postinstall"
[ -d "$tree" ] || fail "no usr/local/mavergreen/ca-certs in the payload"
[ -f "$post" ] || fail "no postinstall in the $id component"
[ -s "$tree/etc/openssl/certs/ca-certificates.crt" ] || fail "the reserved bundle path is empty or missing"
h="$tree/libexec/mavergreen/pre-uninstall"
[ -f "$h" ] && [ ! -h "$h" ] && [ -x "$h" ] || fail "the uninstall hook must be an executable regular file (shipyard refuses a symlink)"
[ -x "$tree/libexec/ca-certs-apply" ] || fail "the applier is missing or not executable"
[ -f "$tree/mavergreen.plist" ] || fail "no manifest"
grep -q 'ca-certs-apply' "$post" || fail "the postinstall does not run the applier"
pre="$comp/Scripts/preinstall"
[ -f "$pre" ] || fail "no preinstall in the $id component"
grep -qF 'bootout "system/$_ca_job"' "$pre" \
  || fail "the preinstall must run build/preinstall-hook.sh: a loaded compile daemon fires while the payload replaces its program"
n="$(grep -c 'BEGIN CERTIFICATE' "$tree/etc/openssl/certs/ca-certificates.crt")"
[ "$(ls "$tree/share/ca-certs/trusted" | grep -c '\.pem$')" = "$n" ] || fail "per-root files and the bundle disagree"
cmp -s "$tree/share/ca-certs/aquatransport-roots.txt" "$R/aquatransport-roots.txt" \
  || fail "the pkg must carry aquatransport-roots.txt as committed: the applier and uninstall read it to leave AquaTransport's roots alone"
cmp -s "$tree/share/ca-certs/ca-certificates.crt" "$tree/etc/openssl/certs/ca-certificates.crt" \
  || fail "the pkg must ship the bundle a second time, in share/, so the applier can rebuild the contract copy from it"
[ "$(wc -l < "$tree/share/ca-certs/ca-certificates.sha1" | tr -d ' ')" = "$n" ] || fail "the pkg must ship ca-certificates.sha1, one SHA-1 per certificate"
for w in "$R"/aquatransport-withdrawn/*.pem; do
  cmp -s "$w" "$tree/share/ca-certs/aquatransport-withdrawn/${w##*/}" \
    || fail "the pkg must carry aquatransport-withdrawn/${w##*/} as committed: the applier removes AquaTransport's withdrawn deny with it"
done
[ -s "$tree/share/ca-certs/blocked.entries" ] || fail "the pkg must ship blocked.entries: the applier blocks by issuer and serial"
ls "$tree"/share/ca-certs/blocked/*.pem >/dev/null 2>&1 || fail "the pkg must ship blocked/*.pem"
owners="$(awk -F '\t' '$1 ~ /^\.\/usr\/local\/mavergreen\/ca-certs(\/|$)/ { print $3 "/" $4 }' "$T/list" | sort -u)"
[ "$owners" = 0/0 ] || fail "every file under usr/local/mavergreen/ca-certs must be root's (a consumer refuses a bundle anyone else could write); owners: $owners"

scenario pkg_has_compiler_universal
c="$tree/libexec/ca-certs-compile"
[ -f "$c" ] && [ ! -h "$c" ] && [ -x "$c" ] || fail "libexec/ca-certs-compile must be an executable regular file: the LaunchDaemon and the applier run it"
archs="$("$LIPO" -archs "$c")" || fail "$LIPO cannot read libexec/ca-certs-compile"
case " $archs " in
  *" x86_64 "*) ;; *) fail "ca-certs-compile has no x86_64 slice (has: $archs): every Intel Mac, 10.9 included, runs it" ;;
esac
case " $archs " in
  *" arm64 "*) ;; *) fail "ca-certs-compile has no arm64 slice (has: $archs): an Apple Silicon Mac's LaunchDaemon must not need Rosetta" ;;
esac

scenario pkg_has_build0
sys="$tree/var/trust/system"
# spec: build/postinstall-hook.sh -- the pkg ships the seed build-0 but no system/current: Installer would lay a
#       shipped link over an upgrade's installed current, publishing the seed over a stricter store
[ ! -e "$sys/current" ] && [ ! -h "$sys/current" ] || fail "the pkg must not carry var/trust/system/current: an upgrade would publish the seed over the installed store"
grep -q '^\./usr/local/mavergreen/ca-certs/var/trust/system/current	' "$T/list" && fail "the pkg's payload list names var/trust/system/current"
b0="$sys/build-0"
[ -d "$b0" ] && [ ! -h "$b0" ] || fail "no var/trust/system/build-0 directory"
[ "$(ls -A "$sys" | LC_ALL=C sort | tr '\n' ' ')" = "build-0 " ] || fail "var/trust/system must hold only build-0, holds: $(ls -A "$sys" | tr '\n' ' ')"
[ "$(ls -A "$tree/var/trust" | LC_ALL=C sort | tr '\n' ' ')" = "system " ] \
  || fail "var/trust must ship only system/ (no .lock, no uid/), holds: $(ls -A "$tree/var/trust" | tr '\n' ' ')"
[ "$(cat "$b0/format")" = "mavergreen-trust 2" ] || fail "build-0's format must be the single line 'mavergreen-trust 2'"
for f in keychain-anchors.pem bundle-anchors.pem deny inputs; do
  [ -f "$b0/$f" ] || fail "build-0 has no $f"
done
fx="$tree/share/ca-certs/mavericks-109-roots"
[ -d "$fx/certs" ] && [ -f "$fx/SystemTrustSettings.plist" ] || fail "the pkg must carry the Mavericks roots fixture as share/ca-certs/mavericks-109-roots/"
[ "$(grep -c 'BEGIN CERTIFICATE' "$b0/keychain-anchors.pem")" -gt 0 ] || fail "build-0 is compiled with the Mavericks roots as its system domain, so keychain-anchors.pem must hold them"
grep -q 'BEGIN CERTIFICATE' "$b0/bundle-anchors.pem" || fail "build-0's bundle-anchors.pem holds no certificate"
if [ "$(grep -c -v -E '^(sha256 [0-9a-f]{64}|sha1 [0-9a-f]{40}|tbs-sha256 [0-9a-f]{64})$' "$b0/deny")" -ne 0 ]; then
  fail "build-0's deny has a line other than 'sha256 <hex>', 'sha1 <hex>' or 'tbs-sha256 <hex>'"
fi
LC_ALL=C sort -u -c "$b0/deny" 2>/dev/null || fail "build-0's deny must be sorted without duplicates"
fp() { openssl x509 -noout -fingerprint "-$1" -in "$2" | sed 's/^[^=]*=//' | tr -d : | tr 'A-F' 'a-f'; }
nd=0
for pem in "$tree"/share/ca-certs/distrust/*.pem "$tree"/share/ca-certs/blocked/*.pem; do
  [ -f "$pem" ] || continue
  for alg in sha256 sha1; do
    h="$(fp "$alg" "$pem")" || fail "openssl cannot read $pem"
    grep -qx "$alg $h" "$b0/deny" || fail "build-0's deny lacks '$alg $h' for ${pem#"$tree"/}"
    [ "$alg" = sha1 ] || printf '%s\n' "$h" >> "$T/denied-all"
  done
  nd=$((nd + 1))
done
[ "$nd" -gt 0 ] || fail "no distrust or blocked certificates to check build-0's deny against"
LC_ALL=C sort -u "$T/denied-all" > "$T/denied"
# spec: ingredients/mavericks-109-roots/PROVENANCE -- build-0 compiles the fixture, so its deny adds a sha1 line per Deny entry of the plist
sha1s_listed="$T/sha1-listed"; : > "$sha1s_listed"
for pem in "$tree"/share/ca-certs/distrust/*.pem "$tree"/share/ca-certs/blocked/*.pem; do
  [ -f "$pem" ] || continue
  printf '%s\n' "$(fp sha1 "$pem")" >> "$sha1s_listed"
done
awk '/^\t\t<key>[0-9A-F]+<\/key>$/ { k = $0; sub(/^\t\t<key>/, "", k); sub(/<\/key>$/, "", k); k = tolower(k) }
     /kSecTrustSettingsResult/ { r = 1; next }
     r && /<integer>3<\/integer>/ { print k }
     { r = 0 }' "$fx/SystemTrustSettings.plist" > "$T/plist-deny"
[ -s "$T/plist-deny" ] || fail "found no Deny entry in the fixture's SystemTrustSettings.plist to check build-0's deny against"
cat "$sha1s_listed" "$T/plist-deny" | LC_ALL=C sort -u > "$T/sha1-want"
sed -n 's/^sha1 //p' "$b0/deny" | LC_ALL=C sort -u > "$T/sha1-have"
cmp -s "$T/sha1-want" "$T/sha1-have" \
  || fail "build-0's deny must hold a sha1 line for each distrust and blocked certificate and each Deny entry of the fixture's plist, and no other; these differ: $(LC_ALL=C diff "$T/sha1-want" "$T/sha1-have" | grep '^[<>]' | head -3 | tr '\n' ' ')"
sed -n 's/^sha256 //p' "$b0/deny" | LC_ALL=C sort -u > "$T/sha256-have"
LC_ALL=C comm -23 "$T/sha256-have" "$T/denied" > "$T/sha256-extra"
while read -r h; do
  [ -f "$fx/certs/$h.der" ] && [ "$(shasum -a 256 < "$fx/certs/$h.der" | awk '{ print $1 }')" = "$h" ] \
    || fail "build-0's deny has a sha256 line that is neither a distrust or blocked certificate's nor a fixture certificate's: $h"
done < "$T/sha256-extra"
LC_ALL=C comm -13 "$T/sha256-have" "$T/denied" | grep -q . && fail "build-0's deny lacks a sha256 line for a distrust or blocked certificate"
n256="$(wc -l < "$T/sha256-have" | tr -d ' ')"
[ "$(grep -c '^tbs-sha256 ' "$b0/deny")" = "$n256" ] \
  || fail "build-0's deny must hold one tbs-sha256 line for each of its $n256 sha256 lines, holds $(grep -c '^tbs-sha256 ' "$b0/deny")"
fps() {
  rm -rf "$T/split"; mkdir "$T/split"
  awk -v d="$T/split" '/-----BEGIN CERTIFICATE-----/ { n++; f = d "/" n ".pem" } f { print > f } /-----END CERTIFICATE-----/ { close(f); f = "" }' "$1"
  : > "$2"
  for c in "$T"/split/*.pem; do
    [ -f "$c" ] || continue
    fp sha256 "$c" >> "$2" || fail "openssl cannot read a certificate in $1"
  done
}
fps "$b0/bundle-anchors.pem" "$T/anchors"
fps "$tree/share/ca-certs/ca-certificates.crt" "$T/bundle-all"
LC_ALL=C sort -u "$T/bundle-all" > "$T/bundle"
if grep -qx -F -f "$T/anchors" "$T/denied"; then
  fail "build-0's bundle-anchors.pem holds a certificate its deny names: $(grep -x -F -f "$T/anchors" "$T/denied" | head -1)"
fi
nb="$(wc -l < "$T/bundle" | tr -d ' ')"
nbd="$(LC_ALL=C comm -12 "$T/bundle" "$T/denied" | wc -l | tr -d ' ')"
na="$(wc -l < "$T/anchors" | tr -d ' ')"
LC_ALL=C sort "$T/anchors" > "$T/anchors.sorted"
LC_ALL=C comm -23 "$T/bundle" "$T/denied" > "$T/anchors.want"
cmp -s "$T/anchors.sorted" "$T/anchors.want" \
  || fail "build-0's bundle-anchors.pem must hold each of the bundle's $nb distinct certificates once, but the $nbd it denies ($((nb - nbd))); holds $na, and these differ: $(LC_ALL=C diff "$T/anchors.want" "$T/anchors.sorted" | grep '^[<>]' | head -3 | tr '\n' ' ')"
awk -F '\t' '$1 ~ /^\.\/usr\/local\/mavergreen\/ca-certs\/var\/trust\// && $2 ~ /^100/ && $2 != "100644" { bad = 1 } END { exit bad }' "$T/list" \
  || fail "every file under var/trust must be mode 0644, as the compiler writes them"

scenario pkg_build0_inputs_tree_relative
epoch="$(sh "$SHIPYARD/source-date-epoch.sh" 2>/dev/null)" || fail "no SOURCE_DATE_EPOCH or commit time to check build-0's inputs against"
ni=0
while read -r path size mtime; do
  case "$path" in
    /*|*/usr/local/mavergreen*) fail "build-0's inputs must name each file relative to the tree, not: $path" ;;
    share/ca-certs/*) ;;
    *) fail "build-0's inputs must name files under share/ca-certs/, not: $path" ;;
  esac
  f="$tree/$path"
  [ -f "$f" ] || fail "build-0's inputs names $path, which the payload does not install"
  [ "$size" = "$(wc -c < "$f" | tr -d ' ')" ] || fail "build-0's inputs gives $path size $size, the payload's is $(wc -c < "$f" | tr -d ' ')"
  [ "$mtime" = "$epoch" ] || fail "build-0's inputs gives $path mtime $mtime, but the payload stamps every file $epoch (SOURCE_DATE_EPOCH): a freshness check would always find build-0 stale"
  ni=$((ni + 1))
done < "$b0/inputs"
nf="$(ls "$fx/certs" | grep -c '\.der$')"
[ "$ni" = "$((nd + 1 + nf + 1))" ] || fail "build-0's inputs must list the bundle, every distrust and blocked certificate and the fixture's plist and $nf certificates ($((nd + 1 + nf + 1))), lists $ni"

scenario pkg_has_trust_cases
tc="$tree/share/ca-certs/trust-cases"
[ -d "$tc" ] || fail "no share/ca-certs/trust-cases: every family product runs the shared tables from the installed copy"
diff -r "$R/trust-cases" "$tc" > "$T/tc.diff" 2>&1 \
  || fail "share/ca-certs/trust-cases must be trust-cases whole and unchanged: $(head -5 "$T/tc.diff")"

scenario pkg_has_launchdaemon
ld="Library/LaunchDaemons/dev.mavergreen.ca-certs.compile.plist"
[ -f "$T/root/$ld" ] && [ ! -h "$T/root/$ld" ] || fail "no $ld in the payload"
cmp -s "$T/root/$ld" "$R/payload/$ld" || fail "$ld must ship as committed in payload/"
[ "$(awk -F '\t' -v p="./$ld" '$1 == p { print $2 " " $3 "/" $4 }' "$T/list")" = "100644 0/0" ] \
  || fail "$ld must be root:wheel 0644, or launchd refuses to load it"
grep -q '<string>dev.mavergreen.ca-certs.compile</string>' "$T/root/$ld" || fail "$ld has the wrong Label"
grep -q '<string>/usr/local/mavergreen/ca-certs/libexec/ca-certs-compile</string>' "$T/root/$ld" \
  || fail "$ld must run libexec/ca-certs-compile by its installed path"
# spec: payload/Library/LaunchDaemons/dev.mavergreen.ca-certs.compile.plist StandardErrorPath -- the daemon's stderr (a voided domain, a watchdog expiry) goes to var/log, which the pkg ships
grep -A1 '<key>StandardErrorPath</key>' "$T/root/$ld" | grep -q '<string>/usr/local/mavergreen/ca-certs/var/log/ca-certs-compile.log</string>' \
  || fail "$ld must send stderr to var/log/ca-certs-compile.log"
[ "$(awk -F '\t' '$1 == "./usr/local/mavergreen/ca-certs/var/log" { print $2 " " $3 "/" $4 }' "$T/list")" = "40755 0/0" ] \
  || fail "the pkg must ship var/log, root:wheel 0755, for the daemon's stderr"
scenario pkg_seed_is_the_archives
V="${PKG##*/ca-certs-}"; V="${V%.pkg}"
ARCH="$(dirname "$PKG")/ca-certs-$V-macos-universal.tar.gz"
[ -f "$ARCH" ] || fail "no $ARCH beside the pkg: the pkg is derived from the archive"
mkdir "$T/arch"
tar -xzf "$ARCH" -C "$T/arch"
[ "$(readlink "$T/arch/ca-certs-$V/var/trust/system/current")" = build-0 ] || fail "the archive's system/current must read build-0"
diff -r "$T/arch/ca-certs-$V/var/trust/system/build-0" "$tree/var/trust/system/build-0" > "$T/seed.diff" 2>&1 \
  || fail "the pkg's build-0 must be the archive's, byte for byte: $(head -3 "$T/seed.diff")"
diff -r "$T/arch/ca-certs-$V/share/ca-certs" "$tree/share/ca-certs" > "$T/share.diff" 2>&1 || :
[ "$(grep -v '^Only in ' "$T/share.diff" | wc -l | tr -d ' ')" = 0 ] \
  && [ "$(cat "$T/share.diff")" = "Only in $tree/share/ca-certs: trust-cases" ] \
  || fail "the pkg's share/ca-certs must be the archive's plus trust-cases/ alone: $(head -3 "$T/share.diff")"

scenario pkg_postinstall_failure_is_loud
grep -qF '[ "$_rc" -eq 0 ]' "$post" || fail "the postinstall must end the hook with [ \"\$_rc\" -eq 0 ], so a failed apply fails the install"

scenario "pkg_postinstall_seeds_current_only_when_absent: a fresh install gets current -> build-0; an upgrade keeps its own, even when the apply fails"
# platform: shipyard's generated postinstall runs the hook in "(\n:\n<hook>\n) || { echo ...: postinstall hook failed"; take the shipped hook from it
awk '$0 == "(" { buf = ""; inb = 1; first = 1; next }
     inb && first { first = 0; if ($0 != ":") inb = 0; next }
     inb && /^\) \|\| \{ echo ".*: postinstall hook failed"/ { printf "%s", buf; found = 1; exit }
     inb { buf = buf $0 "\n" }
     END { exit !found }' "$post" > "$T/hook.sh" || fail "could not find build/postinstall-hook.sh in the postinstall"
grep -q 'ca-certs-apply' "$T/hook.sh" && grep -q '_ca_sys' "$T/hook.sh" || fail "the postinstall's hook is not build/postinstall-hook.sh: $(head -3 "$T/hook.sh")"
HOSTC="${CA_BUILD:-/nonexistent}/compile-host"
vol() {  # $1=name, $2=the installed current's build number, or "" for a fresh disk: lays the payload's tree over it
  VOL="$T/$1"; vt="$VOL/usr/local/mavergreen/ca-certs"; vs="$vt/var/trust/system"
  mkdir -p "$vs"
  if [ -n "$2" ]; then cp -R "$tree/var/trust/system/build-0" "$vs/build-$2"; ln -s "build-$2" "$vs/current"; fi
  # platform: Installer lays the payload's files over the installed ones
  cp -RP "$tree/." "$vt/"
  # the apply: records the current it finds, then compiles as the real one does on the running system, or fails
  printf '%s\n' '#!/bin/sh' 't="$(cd "$(dirname "$0")/.." && pwd)"' \
    '{ readlink "$t/var/trust/system/current" || echo "(no current)"; } > "$t/apply-saw"' \
    'case "${STUB_APPLY:-ok}" in' '  fail) exit 1 ;;' \
    '  compile) exec "$HOSTC" --entries /dev/null --bundle "$t/share/ca-certs/ca-certificates.crt" --distrust "$t/share/ca-certs/distrust" --blocked "$t/share/ca-certs/blocked" --out "$t/var/trust" --contract-tree "$t" ;;' \
    'esac' > "$vt/libexec/ca-certs-apply"
  chmod 755 "$vt/libexec/ca-certs-apply"
}
posthook() {  # $1=STUB_APPLY: runs the shipped hook on $VOL, never on this machine's own volume; launchctl is false
  case "$VOL" in "$T"/?*) ;; *) fail "refusing to run the hook outside $T" ;; esac
  env ROOT="$VOL" LAUNCHCTL=false CA_CERTS_BOOTED_ROOT="$T" STUB_APPLY="$1" HOSTC="$HOSTC" sh "$T/hook.sh" > "$T/hook.out" 2>&1
}
cur() { readlink "$vs/current" || echo "(no current)"; }
vol fresh ""
posthook ok || fail "the postinstall failed on a fresh disk: $(head -3 "$T/hook.out")"
[ "$(cur)" = build-0 ] || fail "a fresh install must point system/current at build-0, got $(cur)"
[ "$(cat "$vt/apply-saw")" = build-0 ] || fail "current must read build-0 before the apply compiles, the apply saw $(cat "$vt/apply-saw")"
vol upgrade 3
posthook ok || fail "the postinstall failed on an upgrade: $(head -3 "$T/hook.out")"
[ "$(cur)" = build-3 ] || fail "an upgrade must keep the installed current -> build-3, got $(cur)"
[ "$(cat "$vt/apply-saw")" = build-3 ] || fail "the upgrade's apply must find the installed current -> build-3, saw $(cat "$vt/apply-saw")"
vol failed 3
if posthook fail; then fail "a failed apply must fail the postinstall"; fi
[ "$(cur)" = build-3 ] || fail "a failed apply must leave the installed current -> build-3, got $(cur)"
if [ ! -x "$HOSTC" ]; then
  echo "  (no $HOSTC -- skipping the upgrade compile)"
else
  vol compiled 3
  posthook compile || fail "the upgrade's compile failed: $(head -3 "$T/hook.out")"
  now="$(cur)"
  case "$now" in
    build-[0-9]*) ;;
    *) fail "after the upgrade's compile system/current must name a build, not: $now" ;;
  esac
  [ "${now#build-}" -gt 3 ] || fail "the upgrade's compile must leave system/current newer than the installed build-3, not $now"
  [ -d "$vs/$now" ] || fail "system/current names $now, which is not there"
fi
echo "package-pkg: ok ($n roots, $nd denied certificates in build-0)"
