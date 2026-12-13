/* onbox_user_dump: run as a user, prints one line per certificate with user-domain trust
 * settings, "<sha1, lowercase hex> <SSL result>", from SecTrustSettingsCopyCertificates(user)
 * and SecTrustSettingsCopyTrustSettings(user): Security.framework's own view of the user domain,
 * for compile-onbox.sh's user_matches_security to hold the compiler's plist path against.
 *
 * The result is the spec's "Resolution" step 1, evaluated here and only here, over the settings
 * as Security.framework returns them (a SecPolicyRef, not the plist's OID data): an empty array
 * is TrustRoot (1); a dict constrained to a policy other than SSL, or carrying a PolicyString, is
 * skipped; a missing Result is TrustRoot; the first TrustRoot (1), TrustAsRoot (2) or Deny (3)
 * decides; otherwise Unspecified (4), as also when the settings can't be read. A non-number
 * Result is Invalid (0). Exit 0, or 1 when the user domain can't be enumerated (no settings at
 * all prints nothing on stdout and is 0). Every run ends with one stderr line naming the enumeration's
 * OSStatus and how many certificates it returned, so an empty dump says why it is empty.
 *
 * Built by compile-onbox.sh with the host cc: cc onbox_user_dump.c -framework Security
 * -framework CoreFoundation. Uses only APIs present on 10.9. */
#include <stdio.h>
#include <CommonCrypto/CommonDigest.h>
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>

static int is_ssl(CFTypeRef policy) {
  CFDictionaryRef props; CFTypeRef oid; int ssl = 0;
  if (!policy || CFGetTypeID(policy) != SecPolicyGetTypeID()) return 0;
  if (!(props = SecPolicyCopyProperties((SecPolicyRef)policy))) return 0;
  oid = CFDictionaryGetValue(props, kSecPolicyOid);
  ssl = oid && CFEqual(oid, kSecPolicyAppleSSL);
  CFRelease(props);
  return ssl;
}

static int ssl_result(CFArrayRef settings) {
  CFIndex i, n = CFArrayGetCount(settings);
  if (n == 0) return kSecTrustSettingsResultTrustRoot;
  for (i = 0; i < n; i++) {
    CFTypeRef d = CFArrayGetValueAtIndex(settings, i), pol, r; SInt32 v;
    if (!d || CFGetTypeID(d) != CFDictionaryGetTypeID()) continue;
    pol = CFDictionaryGetValue((CFDictionaryRef)d, kSecTrustSettingsPolicy);
    if (pol && !is_ssl(pol)) continue;
    if (CFDictionaryGetValue((CFDictionaryRef)d, kSecTrustSettingsPolicyString)) continue;
    r = CFDictionaryGetValue((CFDictionaryRef)d, kSecTrustSettingsResult);
    if (!r) return kSecTrustSettingsResultTrustRoot;
    if (CFGetTypeID(r) != CFNumberGetTypeID() || !CFNumberGetValue((CFNumberRef)r, kCFNumberSInt32Type, &v))
      return kSecTrustSettingsResultInvalid;
    if (v == kSecTrustSettingsResultTrustRoot || v == kSecTrustSettingsResultTrustAsRoot
        || v == kSecTrustSettingsResultDeny) return (int)v;
  }
  return kSecTrustSettingsResultUnspecified;
}

int main(void) {
  CFArrayRef certs = NULL; OSStatus st; CFIndex i, n;
  st = SecTrustSettingsCopyCertificates(kSecTrustSettingsDomainUser, &certs);
  if (st == errSecNoTrustSettings) {
    fprintf(stderr, "onbox_user_dump: SecTrustSettingsCopyCertificates(user): OSStatus %d (errSecNoTrustSettings), 0 certificates\n", (int)st);
    return 0;
  }
  if (st != errSecSuccess || !certs) {
    fprintf(stderr, "onbox_user_dump: SecTrustSettingsCopyCertificates(user): OSStatus %d\n", (int)st);
    return 1;
  }
  n = CFArrayGetCount(certs);
  fprintf(stderr, "onbox_user_dump: SecTrustSettingsCopyCertificates(user): OSStatus %d, %ld certificates\n", (int)st, (long)n);
  for (i = 0; i < n; i++) {
    SecCertificateRef c = (SecCertificateRef)CFArrayGetValueAtIndex(certs, i);
    CFDataRef der = SecCertificateCopyData(c); CFArrayRef settings = NULL;
    unsigned char h[CC_SHA1_DIGEST_LENGTH]; int j, res;
    if (!der) continue;
    CC_SHA1(CFDataGetBytePtr(der), (CC_LONG)CFDataGetLength(der), h);
    CFRelease(der);
    if (SecTrustSettingsCopyTrustSettings(c, kSecTrustSettingsDomainUser, &settings) == errSecSuccess && settings) {
      res = ssl_result(settings);
      CFRelease(settings);
    } else {
      res = kSecTrustSettingsResultUnspecified;
    }
    for (j = 0; j < CC_SHA1_DIGEST_LENGTH; j++) printf("%02x", h[j]);
    printf(" %d\n", res);
  }
  CFRelease(certs);
  return 0;
}
