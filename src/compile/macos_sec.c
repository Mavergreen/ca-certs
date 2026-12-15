/* The Security.framework reader: the system domain's certificates, the admin, system and user
 * domains' external representations, and the candidate certificates of the admin domain and of a
 * keychain file. Darwin only: the portable builds
 * leave macos_*.c out. Uses only APIs present on 10.9. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include "macos_sec.h"

static const char system_keychain[] = "/Library/Keychains/System.keychain";

static int debugging(void) {
  const char *v = getenv("CA_CERTS_COMPILE_DEBUG");
  return v && strcmp(v, "1") == 0;
}

/* Each SecCertificate of certs (a CFArray, or NULL) to cb, as its DER. 0, or -1 when cb fails; with
 * strict, 1 at a certificate whose data can't be had (otherwise it is skipped). */
static int each_cert_strict(CFTypeRef certs, const char *what, int strict, int (*cb)(span der, void *ctx), void *ctx) {
  CFIndex i, n;
  if (!certs || CFGetTypeID(certs) != CFArrayGetTypeID()) return 0;
  n = CFArrayGetCount((CFArrayRef)certs);
  for (i = 0; i < n; i++) {
    CFTypeRef cert = CFArrayGetValueAtIndex((CFArrayRef)certs, i);
    CFDataRef data; span der; int rc;
    if (!cert || CFGetTypeID(cert) != SecCertificateGetTypeID()) continue;
    if (!(data = SecCertificateCopyData((SecCertificateRef)cert))) {
      if (strict) return 1;
      if (debugging()) fprintf(stderr, "ca-certs-compile: debug: %s: a certificate without data; skipped\n", what);
      continue;
    }
    der.p = CFDataGetBytePtr(data); der.n = (size_t)CFDataGetLength(data);
    rc = cb(der, ctx);
    CFRelease(data);
    if (rc) return -1;
  }
  return 0;
}

static int each_cert(CFTypeRef certs, const char *what, int (*cb)(span der, void *ctx), void *ctx) {
  return each_cert_strict(certs, what, 0, cb, ctx);
}

/* SecTrustSettingsCopyCertificates(d), or NULL (no settings, or a failure: *st says which). */
static CFArrayRef copy_certs(SecTrustSettingsDomain d, OSStatus *st) {
  CFArrayRef certs = NULL;
  *st = SecTrustSettingsCopyCertificates(d, &certs);
  if (*st != errSecSuccess) { if (certs) CFRelease(certs); return NULL; }
  return certs;
}

static int add_system(span der, void *ctx) {
  return entries_add_der((entries *)ctx, D_SYSTEM, der.p, der.n) ? 0 : 1;
}

int sec_read_system(entries *out) {
  OSStatus st; CFArrayRef certs = copy_certs(kSecTrustSettingsDomainSystem, &st); int rc;
  if (st == errSecNoTrustSettings) return 0;
  if (st != errSecSuccess) {
    if (debugging()) fprintf(stderr, "ca-certs-compile: debug: system domain unreadable (OSStatus %d); skipped\n", (int)st);
    out->domain_fails[D_SYSTEM] = 1;
    return 0;
  }
  rc = each_cert(certs, "system", add_system, out);
  if (certs) CFRelease(certs);
  return rc;
}

int sec_export(enum sec_domain d, uint8_t **xml, size_t *n, char *err, size_t errlen) {
  CFDataRef data = NULL; OSStatus st; size_t len;
  *xml = NULL; *n = 0;
  st = SecTrustSettingsCreateExternalRepresentation(d == SEC_SYSTEM ? kSecTrustSettingsDomainSystem
                                                    : d == SEC_USER ? kSecTrustSettingsDomainUser
                                                    : kSecTrustSettingsDomainAdmin, &data);
  if (st == errSecNoTrustSettings) { if (data) CFRelease(data); return 0; }
  if (st != errSecSuccess || !data) {
    snprintf(err, errlen, "SecTrustSettingsCreateExternalRepresentation failed (OSStatus %d)", (int)st);
    if (data) CFRelease(data);
    return -1;
  }
  len = (size_t)CFDataGetLength(data);
  if (!(*xml = malloc(len ? len : 1))) { CFRelease(data); return -2; }
  memcpy(*xml, CFDataGetBytePtr(data), len);
  *n = len;
  CFRelease(data);
  return 1;
}

int sec_keychain_certs(const char *path, int (*cb)(span der, void *ctx), void *ctx) {
  SecKeychainRef kc = NULL; CFArrayRef list = NULL; CFMutableDictionaryRef q = NULL;
  CFTypeRef found = NULL; OSStatus st; int rc = 0;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
  st = SecKeychainOpen(path, &kc);
#pragma clang diagnostic pop
  if (st != errSecSuccess || !kc) {
    if (debugging()) fprintf(stderr, "ca-certs-compile: debug: %s unopenable (OSStatus %d); no candidates from it\n", path, (int)st);
    if (kc) CFRelease(kc);   /* a failure may still have set it */
    return 0;
  }
  list = CFArrayCreate(NULL, (const void **)&kc, 1, &kCFTypeArrayCallBacks);
  q = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
  if (!list || !q) { rc = -1; goto out; }
  CFDictionarySetValue(q, kSecClass, kSecClassCertificate);
  CFDictionarySetValue(q, kSecMatchLimit, kSecMatchLimitAll);
  CFDictionarySetValue(q, kSecReturnRef, kCFBooleanTrue);
  CFDictionarySetValue(q, kSecMatchSearchList, list);
  st = SecItemCopyMatching(q, &found);
  if (st == errSecSuccess) rc = each_cert(found, path, cb, ctx);
  else if (st != errSecItemNotFound && debugging())
    fprintf(stderr, "ca-certs-compile: debug: %s unsearchable (OSStatus %d); no candidates from it\n", path, (int)st);
out:
  if (found) CFRelease(found);
  if (q) CFRelease(q);
  if (list) CFRelease(list);
  CFRelease(kc);
  return rc;
}

int sec_admin_certs(int (*cb)(span der, void *ctx), void *ctx, char *err, size_t errlen) {
  OSStatus st; CFArrayRef certs = copy_certs(kSecTrustSettingsDomainAdmin, &st); int rc;
  if (st != errSecSuccess && st != errSecNoTrustSettings) {
    snprintf(err, errlen, "SecTrustSettingsCopyCertificates failed (OSStatus %d)", (int)st);
    return 1;
  }
  rc = each_cert_strict(certs, "admin", 1, cb, ctx);
  if (certs) CFRelease(certs);
  if (rc == 1) snprintf(err, errlen, "an admin certificate whose data can't be read");
  return rc;
}

int sec_admin_candidates(int (*cb)(span der, void *ctx), void *ctx) {
  OSStatus st; CFArrayRef certs = copy_certs(kSecTrustSettingsDomainAdmin, &st); int rc;
  if (st != errSecSuccess && st != errSecNoTrustSettings && debugging())
    fprintf(stderr, "ca-certs-compile: debug: admin certificates unreadable (OSStatus %d); no candidates from them\n", (int)st);
  rc = each_cert(certs, "admin", cb, ctx);
  if (certs) CFRelease(certs);
  if (rc) return -1;
  return sec_keychain_certs(system_keychain, cb, ctx);
}
