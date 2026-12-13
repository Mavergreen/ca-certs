/* The Security.framework reader for the system and admin (and user) trust domains. Darwin only:
 * the portable builds leave macos_*.c out. Uses only APIs present on 10.9. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include "macos_sec.h"

static const char *const domain_names[] = { "user", "admin", "system" };

static int debugging(void) {
  const char *v = getenv("CA_CERTS_COMPILE_DEBUG");
  return v && strcmp(v, "1") == 0;
}

static SecTrustSettingsDomain sec_domain(enum domain d) {
  switch (d) {
  case D_USER: return kSecTrustSettingsDomainUser;
  case D_ADMIN: return kSecTrustSettingsDomainAdmin;
  default: return kSecTrustSettingsDomainSystem;
  }
}

/* A settings entry's policy is SSL when its properties' OID is kSecPolicyAppleSSL. A policy
 * that isn't a SecPolicy, or whose properties can't be read, counts as some other policy. */
static int policy_is_ssl(CFTypeRef pol) {
  CFDictionaryRef props; CFTypeRef oid; int ssl = 0;
  if (!pol || CFGetTypeID(pol) != SecPolicyGetTypeID()) return 0;
  if (!(props = SecPolicyCopyProperties((SecPolicyRef)pol))) return 0;
  oid = CFDictionaryGetValue(props, kSecPolicyOid);
  ssl = oid && CFEqual(oid, kSecPolicyAppleSSL);
  CFRelease(props);
  return ssl;
}

/* One settings dict into a tsdict. Application, KeyUsage and AllowedError are ignored. */
static void read_dict(CFTypeRef v, tsdict *t) {
  CFDictionaryRef dict; CFTypeRef pol, res; int n = 0;
  if (!v || CFGetTypeID(v) != CFDictionaryGetTypeID()) return;   /* a dict with no keys: TrustRoot */
  dict = (CFDictionaryRef)v;
  if ((pol = CFDictionaryGetValue(dict, kSecTrustSettingsPolicy))) {
    t->policy_present = 1;
    t->policy_ssl = policy_is_ssl(pol);
  }
  t->has_policystring = CFDictionaryContainsKey(dict, kSecTrustSettingsPolicyString) ? 1 : 0;
  if ((res = CFDictionaryGetValue(dict, kSecTrustSettingsResult))) {
    t->result_present = 1;
    if (CFGetTypeID(res) == CFNumberGetTypeID() && CFNumberGetValue((CFNumberRef)res, kCFNumberIntType, &n)) {
      t->result_numeric = 1;
      t->result = n;
    }
  }
}

/* The certificate's settings array into e. 0, or -1 on allocation failure. */
static int read_settings(SecCertificateRef cert, SecTrustSettingsDomain sd, entry *e) {
  CFArrayRef arr = NULL; OSStatus st; CFIndex i, n;
  st = SecTrustSettingsCopyTrustSettings(cert, sd, &arr);
  if (st != errSecSuccess) {
    if (debugging()) fprintf(stderr, "ca-certs-compile: debug: %s: a certificate's trust settings unreadable (OSStatus %d); Unspecified\n",
                             domain_names[e->dom], (int)st);
    if (arr) CFRelease(arr);
    return 0;
  }
  if (!arr || (n = CFArrayGetCount(arr)) == 0) {
    e->empty_array = 1;
    if (arr) CFRelease(arr);
    return 0;
  }
  for (i = 0; i < n; i++) {
    tsdict *t = entry_add_dict(e);
    if (!t) { CFRelease(arr); return -1; }
    read_dict(CFArrayGetValueAtIndex(arr, i), t);
  }
  CFRelease(arr);
  return 0;
}

int sec_read_domain(enum domain d, entries *out) {
  SecTrustSettingsDomain sd = sec_domain(d);
  CFArrayRef certs = NULL; OSStatus st; CFIndex i, n; int rc = 0;
  st = SecTrustSettingsCopyCertificates(sd, &certs);
  if (st == errSecNoTrustSettings) { if (certs) CFRelease(certs); return 0; }
  if (st != errSecSuccess) {
    if (debugging()) fprintf(stderr, "ca-certs-compile: debug: %s domain unreadable (OSStatus %d); skipped\n", domain_names[d], (int)st);
    out->domain_fails[d] = 1;
    if (certs) CFRelease(certs);
    return 0;
  }
  if (!certs) return 0;
  n = CFArrayGetCount(certs);
  for (i = 0; i < n && rc == 0; i++) {
    SecCertificateRef cert = (SecCertificateRef)CFArrayGetValueAtIndex(certs, i);
    CFDataRef data; entry *e;
    if (!cert || CFGetTypeID(cert) != SecCertificateGetTypeID()) continue;
    if (!(data = SecCertificateCopyData(cert))) {
      if (debugging()) fprintf(stderr, "ca-certs-compile: debug: %s: a certificate without data; skipped\n", domain_names[d]);
      continue;
    }
    e = entries_add_der(out, d, CFDataGetBytePtr(data), (size_t)CFDataGetLength(data));
    CFRelease(data);
    if (!e) { rc = -1; break; }
    if (d != D_SYSTEM) rc = read_settings(cert, sd, e);
  }
  CFRelease(certs);
  return rc;
}
