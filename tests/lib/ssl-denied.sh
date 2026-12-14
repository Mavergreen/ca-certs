# platform: host-agnostic -- awk over trust-settings-export's XML
#   usage: . "$R/tests/lib/ssl-denied.sh"; ssl_denied_in_xml < EXPORT.xml
#          The on-box tests' own reading of which certificates the admin trust settings deny for TLS,
#          kept apart from the compiler so the two check each other: the rule ca-certs-apply applied
#          to the bundle before the compiler took that over.
# spec: tests/admin-denies.sh -- reads trust-settings-export's XML (plutil xml1) on stdin and prints
#       each certificate whose admin settings deny it for TLS. Settings apply in order and the first
#       that decides TLS wins: one restricted to another policy or to a policy string (a hostname)
#       doesn't apply, an absent result is TrustRoot, and Unspecified (4) decides nothing. No
#       trustSettings at all means TrustRoot for every use.
ssl_denied_in_xml() {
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
