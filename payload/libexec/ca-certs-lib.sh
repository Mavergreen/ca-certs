# platform: macOS-only -- security, plutil, sw_vers and BSD stat read the trust store
#   usage: CA_ROOT=/Volumes/X . ca-certs-lib.sh      (CA_ROOT empty for /)
#          Paths, the receipt, and the questions ca-certs-apply and pre-uninstall ask the trust
#          store. Every answer that feeds a decision is checked, never piped through unchecked.
: "${SECURITY:=/usr/bin/security}"
: "${CA_CERTS_BOOTED_ROOT:=/}"
CA_TREE="$CA_ROOT/usr/local/mavergreen/ca-certs"
CA_VAR="$CA_ROOT/usr/local/mavergreen/var/ca-certs"
CA_RECEIPT="$CA_VAR/receipt"
CA_KC="$CA_ROOT/Library/Keychains/System.keychain"
# platform: the admin trust domain lives in this one file (spike 5 hashed it); absent means no settings
CA_ADMIN_FILE="$CA_ROOT/Library/Security/Trust Settings/Admin.plist"

ca_die() { echo "ca-certs: $*" >&2; exit 1; }

# platform: security's -d writes go through securityd to the running system, never to a file under a root
ca_is_booted_root() { [ "$(stat -f %d:%i "$CA_ROOT/")" = "$(stat -f %d:%i "$CA_CERTS_BOOTED_ROOT")" ]; }

# spec: docs/TRUST-POLICY.md #10 -- from macOS 11 an unattended admin trust change needs a password
ca_os_allows_keychain() {
  _v="${CA_CERTS_OS_VERSION:-$(sw_vers -productVersion)}"
  case "$_v" in 10.*) return 0 ;; esac
  return 1
}

# platform: this exact text is what security trust-settings-export prints on stderr when the
#           admin trust domain has no settings, e.g. right after removing the last one -- a real
#           10.9 may also leave Admin.plist behind, empty, in that state
CA_NO_ADMIN_SETTINGS_MSG='No Trust Settings were found'

ca_admin_keys() {
  _x="$(ca_admin_xml)"
  printf '%s\n' "$_x" | sed -n 's/.*<key>\([0-9A-F]\{40\}\)<\/key>.*/\1/p'
}
ca_admin_xml() {
  [ -f "$CA_ADMIN_FILE" ] || return 0
  _t="$(mktemp "${TMPDIR:-/tmp}/ca-certs-admin.XXXXXX")"
  _e="$(mktemp "${TMPDIR:-/tmp}/ca-certs-admin-err.XXXXXX")"
  if ! "$SECURITY" trust-settings-export -d "$_t" >/dev/null 2>"$_e"; then
    if grep -q "$CA_NO_ADMIN_SETTINGS_MSG" "$_e"; then rm -f "$_t" "$_e"; return 0; fi
    _m="$(cat "$_e")" || _m="(its error output is unreadable)"
    rm -f "$_t" "$_e"
    ca_die "could not read the admin trust settings: $_m"
  fi
  rm -f "$_e"
  _x="$(plutil -convert xml1 -o - "$_t")" || { rm -f "$_t"; ca_die "could not read the exported admin trust settings"; }
  rm -f "$_t"
  printf '%s\n' "$_x"
}

ca_kc_keys() {
  _l="$("$SECURITY" find-certificate -a -Z "$CA_KC")" || ca_die "could not list $CA_KC"
  printf '%s\n' "$_l" | sed -n 's/^SHA-1 hash: \([0-9A-F]\{40\}\)$/\1/p'
}

ca_in() { printf '%s\n' "$2" | grep -q "^$1\$"; }

# spec: docs/TRUST-POLICY.md #9 -- every receipt read and rewrite is checked. A receipt
#       that exists but cannot be read dies, never reads as "nothing recorded". Callers read
#       ca_receipt_list and ca_receipt_value with a plain assignment, so a failure stops them
ca_receipt_has() {
  [ -f "$CA_RECEIPT" ] || return 1
  _s=0; grep -q "^$1 $2\$" "$CA_RECEIPT" || _s=$?
  [ "$_s" -le 1 ] || ca_die "could not read $CA_RECEIPT"
  return "$_s"
}
# spec: docs/TRUST-POLICY.md #9 -- the receipt is only ever replaced, by rename, with
#       a .tmp that was written whole. Every change is written into .tmp by sed and printf, which
#       exit non-zero when a write fails; 10.9's grep exits 0 then (a full disk), so it never writes
#       one. Even an add rewrites, so a failed append cannot leave a partial line in the receipt
ca_receipt_abandon() { rm -f "$CA_RECEIPT.tmp"; ca_die "could not rewrite $CA_RECEIPT"; }
ca_receipt_without() {
  rm -f "$CA_RECEIPT.tmp"
  [ -f "$CA_RECEIPT" ] || return 0
  sed "/$1/d" "$CA_RECEIPT" > "$CA_RECEIPT.tmp" || ca_receipt_abandon
}
ca_receipt_with() { printf '%s\n' "$*" >> "$CA_RECEIPT.tmp" || ca_receipt_abandon; }
ca_receipt_replace() { mv -f "$CA_RECEIPT.tmp" "$CA_RECEIPT" || ca_receipt_abandon; }
ca_receipt_add() {
  ca_receipt_without "^$1 $2\$"
  ca_receipt_with "$1 $2"
  ca_receipt_replace
}
ca_receipt_drop() {
  [ -f "$CA_RECEIPT" ] || return 0
  ca_receipt_without "^$1 $2\$"
  ca_receipt_replace
}
ca_receipt_set() {
  _k="$1"; shift
  ca_receipt_without "^$_k "
  ca_receipt_with "$_k $*"
  ca_receipt_replace
}
# spec: docs/TRUST-POLICY.md #9 -- ca_receipt_bulk add|drop KIND FILE, or move KIND FILE NEWKIND:
#       one rewrite for many lines, one SHA-1 per line of FILE, for the hundreds of blocked
#       intermediates. The new receipt is worked out whole and written into .tmp by printf, as
#       every other change is; move rewrites each line in place and never duplicates one
ca_receipt_bulk() {
  _rin="$CA_RECEIPT"; [ -f "$_rin" ] || _rin=/dev/null
  _r="$(awk -v op="$1" -v k="$2" -v list="$3" -v to="${4:-}" '
    BEGIN {
      while ((_g = (getline l < list)) > 0) if (l != "" && !(l in want)) { want[l] = 1; order[++n] = l }
      if (_g < 0) exit 2
    }
    NF == 2 && $1 == k && ($2 in want) {
      if (op == "drop") next
      if (op == "move") { if (!((to " " $2) in seen)) { seen[to " " $2] = 1; print to " " $2 }; next }
      have[$2] = 1
    }
    op == "move" && NF == 2 { if ($0 in seen) next; seen[$0] = 1 }
    { print }
    END { if (op == "add") for (i = 1; i <= n; i++) if (!(order[i] in have)) print k " " order[i] }
  ' "$_rin")" || ca_die "could not read $CA_RECEIPT"
  rm -f "$CA_RECEIPT.tmp"
  if [ -n "$_r" ]; then ca_receipt_with "$_r"; else : > "$CA_RECEIPT.tmp" || ca_receipt_abandon; fi
  ca_receipt_replace
}
ca_receipt_list() {
  [ -f "$CA_RECEIPT" ] || return 0
  _l="$(sed -n "s/^$1 \([0-9A-F]\{40\}\)\$/\1/p" "$CA_RECEIPT")" || ca_die "could not read $CA_RECEIPT"
  [ -z "$_l" ] || printf '%s\n' "$_l"
}
ca_receipt_value() {
  [ -f "$CA_RECEIPT" ] || return 0
  _v="$(sed -n "s/^$1 //p" "$CA_RECEIPT")" || ca_die "could not read $CA_RECEIPT"
  [ -z "$_v" ] || printf '%s\n' "$_v"
}
ca_receipt_changes() {
  _c="$(ca_receipt_list trusted)" || exit 1
  _d="$(ca_receipt_list denied)" || exit 1
  _i="$(ca_receipt_list imported)" || exit 1
  _b="$(ca_receipt_list blocked)" || exit 1
  [ -n "$_c$_d$_i$_b" ]
}

# spec: docs/TRUST-POLICY.md #8 -- a trust setting that already exists (here: already gone) is never
#       touched, so an admin setting the user removed by hand is skipped, not re-removed or died on
ca_undo_setting() {
  _admin="$(ca_admin_keys)"
  ca_in "$1" "$_admin" || return 0
  "$SECURITY" remove-trusted-cert -d "$CA_VAR/certs/$1.pem" || ca_die "could not remove the admin trust setting for $1"
  _admin="$(ca_admin_keys)"
  if ca_in "$1" "$_admin"; then ca_die "security reported removing $1 but its admin setting remains"; fi
}
ca_undo_import() {
  _kc="$(ca_kc_keys)"
  ca_in "$1" "$_kc" || return 0
  "$SECURITY" delete-certificate -Z "$1" "$CA_KC" >/dev/null || ca_die "could not delete $1 from $CA_KC"
  _kc="$(ca_kc_keys)"
  if ca_in "$1" "$_kc"; then ca_die "security reported deleting $1 but it is still in $CA_KC"; fi
}

# spec: docs/TRUST-POLICY.md #9 -- the lines of FILE whose first field is (in) or is not (out) one of the lines of SET
sift() {
  awk -v mode="$1" -v set="$3" '
    BEGIN { while ((g = (getline l < set)) > 0) s[l] = 1; if (g < 0) exit 2 }
    NF { if ((($1 in s) ? "in" : "out") == mode) print }
  ' "$2" || ca_die "could not compare $2 with $3"
}
count() { awk 'END { print NR }' "$1" || ca_die "could not read $1"; }

# spec: docs/TRUST-POLICY.md #8 and #9 -- ca_retire_blocked GONE WORK: GONE is a file of the blocked
#       SHA-1s to retire, one per line; WORK is a directory to keep scratch files in. Their admin
#       settings go in one removal. Each blocked line goes once a fresh export shows its setting
#       gone (one already removed by hand is only forgotten), and so does any import .3 made; the
#       call dies after that check if a key remains, whether the import did or not, and keeps the
#       lines whose settings remain
ca_retire_blocked() {
  _rg="$1"; _rw="$2"
  [ -s "$_rg" ] || return 0
  _ra="$(ca_admin_keys)"; printf '%s\n' "$_ra" > "$_rw/admin"
  sift in "$_rg" "$_rw/admin" > "$_rw/remove"
  _rrc=0
  if [ -s "$_rw/remove" ]; then
    # spec: docs/TRUST-POLICY.md #9 -- ca_admin_batch dies on any failure; the subshell keeps this run to check what it left behind
    set +e
    (set -e; ca_admin_batch remove "$_rw/remove")
    _rrc=$?
    set -e
  fi
  _ra="$(ca_admin_keys)"; printf '%s\n' "$_ra" > "$_rw/admin"
  sift out "$_rg" "$_rw/admin" > "$_rw/removed"
  sift in "$_rg" "$_rw/admin" > "$_rw/stuck"
  [ ! -s "$_rw/removed" ] || ca_receipt_bulk drop blocked "$_rw/removed"
  ca_receipt_list imported > "$_rw/imported"
  _runimport="$(sift in "$_rw/removed" "$_rw/imported")"
  for _rs in $_runimport; do ca_undo_import "$_rs"; ca_receipt_drop imported "$_rs"; done
  [ ! -s "$_rw/stuck" ] || ca_die "could not remove $(count "$_rw/stuck") blocked intermediates' admin settings"
  [ "$_rrc" -eq 0 ] || ca_die "could not remove the blocked intermediates' admin settings"
}

# spec: docs/TRUST-POLICY.md #12 -- AquaTransport's "Modern Root Certificates" component never undoes
#       its trust settings and skips a root already in System.keychain, so when its receipt has
#       changed since our last run, it ran after us, and a root its list names that has an admin
#       setting is its, not ours: dropping our lines for it means no run and no uninstall ever
#       undoes it, and the next run records it preexisting as it does any setting it finds. A
#       setting we made with its receipt already in place is one it chose not to make, so it stays ours.
CA_AT_RECEIPT="$CA_ROOT/private/var/db/receipts/Wowfunhappy.AquaTransport.ModernRootCertificates.plist"
CA_AT_ROOTS="$CA_TREE/share/ca-certs/aquatransport-roots.txt"
ca_at_stamp() {
  [ -f "$CA_AT_RECEIPT" ] || return 0
  _st="$(cksum < "$CA_AT_RECEIPT")" || ca_die "could not read $CA_AT_RECEIPT"
  printf '%s\n' "$_st" | awk '{ print $1 "-" $2 }'
}
ca_note_aquatransport() {
  _st="$(ca_at_stamp)"
  [ -z "$_st" ] || ca_receipt_set aquatransport "$_st"
}
ca_cede_to_aquatransport() {
  [ -f "$CA_AT_RECEIPT" ] && [ -f "$CA_AT_ROOTS" ] || return 0
  [ "$(ca_at_stamp)" != "$(ca_receipt_value aquatransport)" ] || return 0
  _claimed="$(awk '($1 == "trust" || $1 == "distrust") && $2 ~ /^[0-9A-F]+$/ && length($2) == 40 { print $2 }' "$CA_AT_ROOTS")" \
    || ca_die "could not read $CA_AT_ROOTS"
  [ -n "$_claimed" ] || return 0
  _admin="$(ca_admin_keys)"
  for _at in $_claimed; do
    ca_in "$_at" "$_admin" || continue
    for _atk in trusted denied imported; do
      if ca_receipt_has "$_atk" "$_at"; then ca_receipt_drop "$_atk" "$_at"; fi
    done
  done
}

# spec: docs/TRUST-POLICY.md #12 -- AquaTransport's root component only ever adds settings, so a deny it later
#       withdrew (AAA Certificate Services: in 2026.10.21, gone in 2026.11.03) stays on every Mac that ran it.
#       ca_withdraw_for_aquatransport removes the admin setting of each certificate in
#       share/ca-certs/aquatransport-withdrawn only when that setting is exactly what that installer wrote --
#       one deny for every use, with nothing else -- and its modDate falls in the 15 minutes before
#       InstallHistory.plist records an install that included the root component, so a deny someone made
#       by hand is left alone. It records each removal, which uninstall never undoes, and restarts apsd.
: "${LAUNCHCTL:=/bin/launchctl}"
CA_AT_WITHDRAWN="$CA_TREE/share/ca-certs/aquatransport-withdrawn"
CA_INSTALL_HISTORY="$CA_ROOT/Library/Receipts/InstallHistory.plist"
CA_AT_ID=Wowfunhappy.AquaTransport.ModernRootCertificates
# spec: docs/TRUST-POLICY.md #12 -- prints "bare-deny MODDATE" or "other MODDATE" for SHA's entry in the
#       admin export's XML on stdin, or nothing when it has none
ca_admin_entry_shape() {
  awk -v k="$1" '
    !on && index($0, "<key>" k "</key>") { on = 1; d = 0; next }
    !on { next }
    /<dict>/ { d++; if (d == 2 && arr) { n++; keys = 0 } ; next }
    /<\/dict>/ { d--; if (d == 0) { print ((n == 1 && keys == 1 && res == 3) ? "bare-deny" : "other"), mod; exit } ; next }
    d == 1 && /<key>trustSettings<\/key>/ { ts = 1; next }
    d == 1 && ts && /<array>/ { arr = 1; ts = 0; next }
    d == 1 && /<\/array>/ { arr = 0; next }
    d == 1 && /<key>modDate<\/key>/ { want = "mod"; next }
    d == 1 && want == "mod" && /<date>/ { v = $0; gsub(/.*<date>|<\/date>.*/, "", v); mod = v; want = ""; next }
    d == 2 && /<key>/ { keys++; want = ($0 ~ /<key>kSecTrustSettingsResult<\/key>/) ? "res" : ""; next }
    d == 2 && want == "res" && /<integer>/ { v = $0; gsub(/[^0-9]/, "", v); res = v; want = ""; next }
  '
}
# spec: docs/TRUST-POLICY.md #12 -- the dates of InstallHistory.plist's installs that included the root component
ca_at_install_dates() {
  [ -f "$CA_INSTALL_HISTORY" ] || return 0
  _h="$(plutil -convert xml1 -o - "$CA_INSTALL_HISTORY")" || ca_die "could not read $CA_INSTALL_HISTORY"
  printf '%s\n' "$_h" | awk -v id="$CA_AT_ID" '
    /^\t<dict>/ { date = ""; hit = 0; next }
    /^\t<\/dict>/ { if (hit && date != "") print date; next }
    /<date>/ { v = $0; gsub(/.*<date>|<\/date>.*/, "", v); date = v; next }
    index($0, "<string>" id "</string>") { hit = 1 }
  '
}
ca_epoch() { date -j -u -f '%Y-%m-%dT%H:%M:%SZ' "$1" +%s 2>/dev/null; }
ca_withdraw_for_aquatransport() {
  [ -f "$CA_AT_RECEIPT" ] && [ -d "$CA_AT_WITHDRAWN" ] || return 0
  _wx="$(ca_admin_xml)"
  _wd="$(ca_at_install_dates)"
  [ -n "$_wd" ] || return 0
  _wn=0
  for _wf in "$CA_AT_WITHDRAWN"/*.pem; do
    [ -f "$_wf" ] || continue
    _ws="$(basename "$_wf" .pem)"
    _wshape="$(printf '%s\n' "$_wx" | ca_admin_entry_shape "$_ws")"
    case "$_wshape" in "bare-deny "?*) ;; *) continue ;; esac
    _wm="$(ca_epoch "${_wshape#bare-deny }")" || continue
    _wok=no
    for _wi in $_wd; do
      _we="$(ca_epoch "$_wi")" || continue
      if [ "$_wm" -le "$_we" ] && [ $((_we - _wm)) -le 900 ]; then _wok=yes; fi
    done
    [ "$_wok" = yes ] || continue
    "$SECURITY" remove-trusted-cert -d "$_wf" || ca_die "could not remove AquaTransport's withdrawn deny of $_ws"
    _wa="$(ca_admin_keys)"
    if ca_in "$_ws" "$_wa"; then ca_die "security reported removing AquaTransport's withdrawn deny of $_ws but it remains"; fi
    ca_receipt_add aquatransport-withdrawn "$_ws"
    echo "ca-certs: removed the deny of $_ws that AquaTransport's root component wrote and later withdrew" >&2
    _wn=$((_wn + 1))
  done
  # platform: apsd keeps a connection that failed under the old trust; once stopped, launchd starts it again on demand
  [ "$_wn" -eq 0 ] || "$LAUNCHCTL" stop com.apple.apsd || :
}

# spec: docs/TRUST-POLICY.md #13 -- reads trust-settings-export's XML (plutil xml1) on stdin and
#       prints each certificate whose admin settings deny it for TLS. Settings apply in order and the
#       first that decides TLS wins: one restricted to another policy or to a policy string (a
#       hostname) doesn't apply, an absent result is TrustRoot, and Unspecified (4) decides nothing.
#       No trustSettings at all means TrustRoot for every use.
ca_ssl_denied_in_xml() {
  awk '
    function decide() {
      if (done || pstr) return
      if (pol != "" && pol != "KoZIhvdjZAED") return
      r = (res == "") ? 1 : res
      if (r == 4) return
      done = 1
      if (r == 3) print sha
    }
    /<key>[0-9A-F]*<\/key>/ && !insets {
      k = $0; sub(/.*<key>/, "", k); sub(/<\/key>.*/, "", k)
      if (length(k) == 40) { sha = k; done = 0 }
      next
    }
    /<key>trustSettings<\/key>/ { insets = 1; next }
    insets && /<\/array>/ { insets = 0; next }
    insets && /<dict>/ { pol = ""; pstr = 0; res = ""; want = ""; next }
    insets && /<\/dict>/ { decide(); next }
    insets && /<key>kSecTrustSettingsPolicy<\/key>/ { want = "pol"; next }
    insets && /<key>kSecTrustSettingsPolicyString<\/key>/ { pstr = 1; want = ""; next }
    insets && /<key>kSecTrustSettingsResult<\/key>/ { want = "res"; next }
    insets && /<key>/ { want = ""; next }
    insets && want == "pol" && !/<\/?data>/ { v = $0; gsub(/[ \t]/, "", v); pol = pol v; next }
    insets && want == "pol" && /<\/data>/ { want = ""; next }
    insets && want == "res" && /<integer>/ { v = $0; gsub(/[^0-9]/, "", v); res = v; want = ""; next }
  '
}

CA_BUNDLE="$CA_TREE/etc/openssl/certs/ca-certificates.crt"
CA_BUNDLE_SHIPPED="$CA_TREE/share/ca-certs/ca-certificates.crt"
CA_BUNDLE_INDEX="$CA_TREE/share/ca-certs/ca-certificates.sha1"
# spec: docs/TRUST-POLICY.md #13 -- the bundle is rebuilt from the shipped copy on every run,
#       leaving out each root the running system's admin trust settings deny for TLS, and the
#       receipt lists what was left out. Replaced only whole, by rename, never partly written.
ca_filter_bundle() {
  [ -f "$CA_BUNDLE_SHIPPED" ] && [ -f "$CA_BUNDLE_INDEX" ] || return 0
  _xml="$(ca_admin_xml)"
  _den="$(printf '%s\n' "$_xml" | ca_ssl_denied_in_xml)" || ca_die "could not read which roots the admin trust settings deny"
  _fd="$(mktemp "${TMPDIR:-/tmp}/ca-certs-denied.XXXXXX")"
  printf '%s\n' "$_den" > "$_fd" || { rm -f "$_fd"; ca_die "could not write the list of denied roots"; }
  _fb="$CA_BUNDLE.tmp"
  rm -f "$_fb"
  _out="$(awk -v idx="$CA_BUNDLE_INDEX" -v den="$_fd" -v out="$_fb" '
    BEGIN {
      while ((getline l < idx) > 0) sha[++n] = l
      while ((getline l < den) > 0) if (l != "") deny[l] = 1
    }
    { buf = buf $0 "\n" }
    /-----END CERTIFICATE-----/ {
      i++
      if (i > n) { bad = 1; exit }
      if (sha[i] in deny) print sha[i]; else printf "%s", buf > out
      buf = ""
    }
    END { if (bad || i != n || buf != "") exit 1; close(out) }
  ' "$CA_BUNDLE_SHIPPED")" || { rm -f "$_fd" "$_fb"; ca_die "the shipped bundle and its index disagree; left the bundle as it was"; }
  rm -f "$_fd"
  [ -s "$_fb" ] || { rm -f "$_fb"; ca_die "every root in the bundle is denied; left the bundle as it was"; }
  chmod 644 "$_fb" && mv -f "$_fb" "$CA_BUNDLE" || { rm -f "$_fb"; ca_die "could not replace $CA_BUNDLE"; }
  _was="$(ca_receipt_list bundle-omitted)"
  for _bo in $_was; do ca_in "$_bo" "$_out" || ca_receipt_drop bundle-omitted "$_bo"; done
  for _bo in $_out; do ca_receipt_has bundle-omitted "$_bo" || ca_receipt_add bundle-omitted "$_bo"; done
}

# spec: docs/TRUST-POLICY.md #8 -- reads trust-settings-export's XML (plutil xml1) on stdin and prints
#       the first entry -- its key line through its whole nested <dict> -- whose one setting denies it
#       for TLS and nothing else: result 3, the ssl policy, no policy string, no other restriction.
#       That is the shape add-trusted-cert -d -r deny -p ssl writes, so copying it copies the OS's own.
ca_admin_template() {
  awk '
    function keyof(s) { sub(/.*<key>/, "", s); sub(/<\/key>.*/, "", s); return s }
    found { exit }
    d == 2 && /<key>/ {
      k = keyof($0)
      if (k ~ /^[0-9A-F]+$/ && length(k) == 40) { cur = k; body = $0 "\n"; ok = 1; nsets = 0; iss = 0; ser = 0 }
      next
    }
    cur == "" { if (/<dict>/) d++; else if (/<\/dict>/) d--; next }
    { body = body $0 "\n" }
    /<dict\/>/ { ok = 0; next }
    /<dict>/ { d++; if (d == 4) { nsets++; pol = ""; res = ""; want = "" }; next }
    /<\/dict>/ {
      if (d == 4 && (res != "3" || pol != "KoZIhvdjZAED")) ok = 0
      if (d == 3) { if (ok && nsets == 1 && iss && ser) { printf "%s", body; found = 1 }; cur = "" }
      d--; next
    }
    d == 3 && /<key>issuerName<\/key>/ { iss = 1; next }
    d == 3 && /<key>serialNumber<\/key>/ { ser = 1; next }
    d == 4 && /<key>/ {
      want = keyof($0)
      if (want != "kSecTrustSettingsPolicy" && want != "kSecTrustSettingsPolicyName" && want != "kSecTrustSettingsResult") ok = 0
      next
    }
    d == 4 && want == "kSecTrustSettingsPolicy" && !/<\/?data>/ { v = $0; gsub(/[ \t]/, "", v); pol = pol v; next }
    d == 4 && want == "kSecTrustSettingsResult" && /<integer>/ { v = $0; gsub(/[^0-9]/, "", v); res = v; next }
  '
}

# platform: what an empty admin domain imports from: a trustList with no entries, as 10.9 exports one
CA_ADMIN_EMPTY_XML='<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>trustList</key>
	<dict>
	</dict>
	<key>trustVersion</key>
	<integer>1</integer>
</dict>
</plist>'

# spec: docs/TRUST-POLICY.md #8 and #9 -- ca_admin_batch add ENTRIES_FILE    (lines: SHA1 ISSUER_B64 SERIAL_B64)
#                                       ca_admin_batch remove SHA1_FILE     (lines: SHA1)
#       changes many admin settings with one trust-settings-import, which replaces the whole admin
#       domain: every entry it isn't asked to add or remove is carried through byte for byte. An add
#       copies an existing TLS-only denial, substituting the key, issuerName and serialNumber; with
#       none to copy, it has add-trusted-cert make one for the first absent entry (no -k: no keychain
#       import) and copies that. A SHA-1 already in the domain is never added over. When nothing
#       would change, nothing is imported.
# platform: security trust-settings-import -d denies a certificate in no keychain by its issuer and
#           serial alone (the 2026-10-28 CI spike on 10.9)
ca_admin_batch() {
  _bop="$1"; _bin="$2"
  case "$_bop" in add|remove) ;; *) ca_die "ca_admin_batch: unknown operation '$_bop'" ;; esac
  # spec: docs/TRUST-POLICY.md #9 -- every line is checked before any of it reaches a path or the XML
  awk -v op="$_bop" '
    !NF { next }
    op == "add" && (NF != 3 || $2 !~ /^[A-Za-z0-9+\/]+=*$/ || $3 !~ /^[A-Za-z0-9+\/]+=*$/) { exit 1 }
    op == "remove" && NF != 1 { exit 1 }
    $1 !~ /^[0-9A-F]+$/ || length($1) != 40 { exit 1 }
  ' "$_bin" || ca_die "could not read $_bin, or a line of it is malformed; changed nothing"

  _btm=""; _bsrc=""; _bout=""; _bcnt=""
  _bclean() { rm -f "$_btm" "$_bsrc" "$_bout" "$_bcnt"; }
  _bmk() { mktemp "${TMPDIR:-/tmp}/ca-certs-$1.XXXXXX" || { _bclean; ca_die "could not make a temporary file for $2; changed nothing"; }; }
  _btm="$(_bmk template "the entry to copy")" || exit 1
  _bsrc="$(_bmk admin-src "the admin trust settings to edit")" || exit 1
  _bout="$(_bmk admin-new "the edited admin trust settings")" || exit 1
  _bcnt="$(_bmk admin-count "the edit's counts")" || exit 1

  _bx="$(ca_admin_xml)" || { _bclean; exit 1; }
  [ -n "$_bx" ] || _bx="$CA_ADMIN_EMPTY_XML"
  if [ "$_bop" = add ]; then
    printf '%s\n' "$_bx" | ca_admin_template > "$_btm" || { _bclean; ca_die "could not read the admin trust settings for a TLS denial to copy"; }
    if [ ! -s "$_btm" ]; then
      _bk="$(printf '%s\n' "$_bx" | sed -n 's/.*<key>\([0-9A-F]\{40\}\)<\/key>.*/\1/p')"
      _bf=""
      for _bs in $(awk 'NF { print $1 }' "$_bin"); do ca_in "$_bs" "$_bk" || { _bf="$_bs"; break; }; done
      [ -n "$_bf" ] || { _bclean; return 0; }
      "$SECURITY" add-trusted-cert -d -r deny -p ssl "$CA_TREE/share/ca-certs/blocked/$_bf.pem" \
        || { _bclean; ca_die "could not deny $_bf for TLS, the entry the rest are copied from"; }
      _bx="$(ca_admin_xml)" || { _bclean; exit 1; }
      printf '%s\n' "$_bx" | ca_admin_template > "$_btm" || { _bclean; ca_die "could not read the admin trust settings for a TLS denial to copy"; }
      [ -s "$_btm" ] || { _bclean; ca_die "security reported denying $_bf for TLS but the admin trust settings hold no such entry to copy"; }
    fi
  fi

  printf '%s\n' "$_bx" > "$_bsrc" || { _bclean; ca_die "could not write the admin trust settings to edit"; }
  awk -v op="$_bop" -v tmpl="$_btm" -v list="$_bin" -v cnt="$_bcnt" '
    function keyof(s) { sub(/.*<key>/, "", s); sub(/<\/key>.*/, "", s); return s }
    function issha(s) { return s ~ /^[0-9A-F]+$/ && length(s) == 40 }
    BEGIN {
      while ((getline l < list) > 0) {
        if (split(l, f, " ") == 0) continue
        if (op == "add") { n++; sha[n] = f[1]; val["issuerName", n] = f[2]; val["serialNumber", n] = f[3] }
        else drop[f[1]] = 1
      }
      if (op == "add") while ((getline l < tmpl) > 0) t[++tn] = l
    }
    # spec: docs/TRUST-POLICY.md #9 -- one copy of the template per entry not already in the domain, with its own key, issuer and serial
    function emit(   i, j, td, sw, ind, x) {
      for (i = 1; i <= n; i++) {
        if (sha[i] in present) continue
        present[sha[i]] = 1; emitted++
        x = t[1]; sub(/<key>[0-9A-F]+<\/key>/, "<key>" sha[i] "</key>", x); print x
        td = 0; sw = ""
        for (j = 2; j <= tn; j++) {
          x = t[j]
          if (sw != "" && x ~ /<data>/ && x ~ /<\/data>/) { sub(/<data>.*<\/data>/, "<data>" val[sw, i] "</data>", x); print x; sw = ""; continue }
          if (sw != "" && x ~ /<data>/) { print x; ind = x; sub(/<.*/, "", ind); continue }
          if (sw != "" && x ~ /<\/data>/) { print ind val[sw, i]; print x; sw = ""; continue }
          if (sw != "") continue
          if (x ~ /<dict>/) td++
          else if (x ~ /<\/dict>/) td--
          else if (td == 1 && (x ~ /<key>issuerName<\/key>/ || x ~ /<key>serialNumber<\/key>/)) sw = keyof(x)
          print x
        }
      }
    }
    {
      line = $0; isopen = (line ~ /<dict>/); isclose = (line ~ /<\/dict>/)
      # spec: docs/TRUST-POLICY.md #9 -- the dropped value ends back at the depth it began: after its </dict>, or at once for <dict/>
      if (skip) { if (isopen) d++; else if (isclose) d--; if (d == 2) skip = 0; next }
      if (d == 2 && tl && line ~ /<key>/ && issha(keyof(line))) {
        k = keyof(line); present[k] = 1
        if (k in drop) { skip = 1; dropped++; next }
      }
      if (d == 1 && line ~ /<key>trustList<\/key>/) wanttl = 1
      if (d == 1 && wanttl && line ~ /<dict\/>/) {
        ind = line; sub(/<.*/, "", ind); print ind "<dict>"; emit(); print ind "</dict>"; wanttl = 0; next
      }
      if (isopen && ++d == 2 && wanttl) { tl = 1; wanttl = 0 }
      if (isclose) { if (d == 2 && tl) { emit(); tl = 0 }; d-- }
      print line
    }
    END { print emitted + 0, dropped + 0 > cnt }
  ' "$_bsrc" > "$_bout" || { _bclean; ca_die "could not edit the admin trust settings; changed nothing"; }
  # spec: docs/TRUST-POLICY.md #8 -- the import replaces the whole domain, so the edit must account
  #       for every key: as many as before, plus each one added, less each one removed; every
  #       requested absent entry added, every requested present entry gone
  _bmsg="$(awk -v op="$_bop" -v src="$_bsrc" -v out="$_bout" -v list="$_bin" -v cnt="$_bcnt" '
    # platform: the oldest one-true-awk may not make an array of an untyped argument, so each file
    #           is read in a loop of its own, not one function taking an array
    BEGIN {
      while ((getline l < src) > 0) {
        if (l !~ /<key>[0-9A-F]+<\/key>/) continue
        k = l; sub(/.*<key>/, "", k); sub(/<\/key>.*/, "", k)
        if (length(k) == 40) { was[k] = 1; nin++ }
      }
      while ((getline l < out) > 0) {
        if (l !~ /<key>[0-9A-F]+<\/key>/) continue
        k = l; sub(/.*<key>/, "", k); sub(/<\/key>.*/, "", k)
        if (length(k) == 40) { now[k] = 1; nout++ }
      }
      nin += 0; nout += 0
      if ((getline c < cnt) <= 0 || split(c, e, " ") != 2) { print "the edit reported no counts"; exit 1 }
      if (nout != nin + e[1] - e[2]) { print "it holds " nout " keys, not " nin " + " e[1] " added - " e[2] " removed"; exit 1 }
      while ((getline l < list) > 0) {
        if (split(l, f, " ") == 0 || (f[1] in seen)) continue
        seen[f[1]] = 1
        if (op == "add" && !(f[1] in was)) { want++; if (!(f[1] in now)) { print f[1] " was not added"; exit 1 } }
        if (op == "remove" && (f[1] in was)) { want++; if (f[1] in now) { print f[1] " was not removed"; exit 1 } }
      }
      if (op == "add" && e[1] != want + 0) { print e[1] " added, not " want + 0; exit 1 }
      if (op == "remove" && e[2] != want + 0) { print e[2] " removed, not " want + 0; exit 1 }
    }
  ')" || { _bclean; ca_die "the key count check refused the edited admin trust settings: $_bmsg; changed nothing"; }
  if cmp -s "$_bsrc" "$_bout"; then _bclean; return 0; fi
  plutil -lint "$_bout" >/dev/null || { _bclean; ca_die "the edited admin trust settings are not a valid property list; changed nothing"; }
  "$SECURITY" trust-settings-import -d "$_bout" || { _bclean; ca_die "could not import the edited admin trust settings"; }
  _bclean
}
