/* The trust-settings plist path, for the admin and user domains: a trust-settings plist,
 * validated as Apple validates one when it loads a domain, plus candidate certificates, into
 * entries. */
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "tsplist.h"
#include "plist_xml.h"
#include "der.h"
#include "sha.h"

/* The DER contents of OID 1.2.840.113635.100.1.3, kSecPolicyAppleSSL: in the export, the value of
 * kSecTrustSettingsPolicy (base64 KoZIhvdjZAED). */
static const uint8_t ssl_oid[] = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x01, 0x03 };

typedef struct { uint8_t sha1[20]; span issuer, serial; int ok; } cand;

/* Uppercase only: Apple looks a certificate up by the exact string SecTrustSettingsCertHashStrFromData
 * makes (SecTrustSettings.cpp:588-640, hexChars '0'-'9' 'A'-'F'), with CFDictionaryGetValue. */
static int hexval(int c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

/* The key of the domain's default-root record (kSecTrustRecordDefaultRootCert, TrustSettingsSchema.h;
 * the same string is in 10.9's Security.framework). */
static const char default_key[] = "kSecTrustRecordDefaultRootCert";

/* 40 uppercase hex digits into h. */
static int key_sha1(const char *k, size_t kl, uint8_t h[20]) {
  int i;
  if (kl != 40) return -1;
  for (i = 0; i < 20; i++) {
    int a = hexval((unsigned char)k[2 * i]), b = hexval((unsigned char)k[2 * i + 1]);
    if (a < 0 || b < 0) return -1;
    h[i] = (uint8_t)(a * 16 + b);
  }
  return 0;
}

static int same_bytes(const pl_node *d, span s) {
  return d && d->len == s.n && s.n > 0 && memcmp(d->bytes, s.p, s.n) == 0;
}

/* tsIsGoodCfNum (TrustSettings.cpp:318): a number that CFNumberGetValue reads as SInt32 without
 * loss: an integer within SInt32, or a real holding such a whole number. NaN and the infinities
 * fail the range test before the cast. */
static int good_num(const pl_node *v, int *out) {
  if (v->type == PL_INTEGER && v->ival >= INT32_MIN && v->ival <= INT32_MAX) {
    if (out) *out = (int)v->ival;
    return 1;
  }
  if (v->type == PL_REAL && v->rval >= INT32_MIN && v->rval <= INT32_MAX
      && v->rval == (double)(int32_t)v->rval) {
    if (out) *out = (int)v->rval;
    return 1;
  }
  return 0;
}

/* Present and of type t. */
static int has(const pl_node *d, const char *k, enum pl_type t) {
  const pl_node *v = plist_dict_get(d, k);
  return v && v->type == t;
}
/* Absent, or of type t. */
static int opt(const pl_node *d, const char *k, enum pl_type t) {
  const pl_node *v = plist_dict_get(d, k);
  return !v || v->type == t;
}
/* Absent, or a good number. */
static int opt_num(const pl_node *d, const char *k) {
  const pl_node *v = plist_dict_get(d, k);
  return !v || good_num(v, NULL);
}

/* Apple's validation when it loads a domain (the spec's "Amendment (2026-12-13, shipyard ruling
 * A)": validatePropList, TrustSettings.cpp:1404, and validateTrustSettingsArray, :1354), in its
 * order. NULL when root passes, else the first failing check; rec and el name where. */
static const char *invalid(const pl_node *root, size_t *rec, size_t *el, int *where) {
  const pl_node *tv, *tl; size_t k, j; int ver;
  *where = 0;
  if (root->type != PL_DICT) return "the plist root is not a dict";
  if (!(tv = plist_dict_get(root, "trustVersion"))) return "no trustVersion";
  if (!good_num(tv, &ver)) return "trustVersion is not a number that reads as SInt32";
  if (ver == 0 || ver > 1) return "trustVersion is 0 or more than 1";
  if (!(tl = plist_dict_get(root, "trustList")) || tl->type != PL_DICT) return "no trustList dict";
  for (k = 0; k < tl->n; k++) {
    const pl_node *v = tl->kids[k], *ts;
    *rec = k; *where = 1;
    if (v->type != PL_DICT) return "not a dict";
    if (!has(v, "issuerName", PL_DATA)) return "no issuerName data";
    if (!has(v, "serialNumber", PL_DATA)) return "no serialNumber data";
    if (!has(v, "modDate", PL_DATE)) return "no modDate date";
    if (!(ts = plist_dict_get(v, "trustSettings"))) continue;
    if (ts->type != PL_ARRAY) return "trustSettings is not an array";
    for (j = 0; j < ts->n; j++) {
      const pl_node *d = ts->kids[j];
      *el = j; *where = 2;
      if (d->type != PL_DICT) return "not a dict";
      if (!opt(d, "kSecTrustSettingsPolicy", PL_DATA)) return "kSecTrustSettingsPolicy is not data";
      if (!opt(d, "kSecTrustSettingsApplication", PL_DATA)) return "kSecTrustSettingsApplication is not data";
      if (!opt(d, "kSecTrustSettingsPolicyString", PL_STRING)) return "kSecTrustSettingsPolicyString is not a string";
      if (!opt_num(d, "kSecTrustSettingsAllowedError")) return "kSecTrustSettingsAllowedError is not a number that reads as SInt32";
      if (!opt_num(d, "kSecTrustSettingsResult")) return "kSecTrustSettingsResult is not a number that reads as SInt32";
      if (!opt_num(d, "kSecTrustSettingsKeyUsage")) return "kSecTrustSettingsKeyUsage is not a number that reads as SInt32";
    }
    *where = 1;
  }
  *where = 0;
  return NULL;
}

/* One validated trustSettings element into t. Application, KeyUsage and AllowedError are
 * ignored. */
static void read_dict(const pl_node *v, tsdict *t) {
  const pl_node *pol, *res;
  if ((pol = plist_dict_get(v, "kSecTrustSettingsPolicy"))) {
    t->policy_present = 1;
    t->policy_ssl = pol->len == sizeof ssl_oid && memcmp(pol->bytes, ssl_oid, sizeof ssl_oid) == 0;
  }
  if ((pol = plist_dict_get(v, "kSecTrustSettingsPolicyString")))
    tsdict_policystring(t, pol->bytes, pol->len);
  if ((res = plist_dict_get(v, "kSecTrustSettingsResult"))) {
    t->result_present = 1;
    t->result_numeric = good_num(res, &t->result);
  }
}

int tsplist_entries(span xml, enum domain dom, span *candidates, int ncand, entries *out,
                    char *err, size_t errlen) {
  pl_node *root = NULL; const pl_node *tl; const char *why; cand *c = NULL;
  int base = out->n, i, rc = -1, where, pr; size_t k, rec = 0, el = 0;
  if (err && errlen) err[0] = '\0';
  if ((pr = plist_parse(xml, &root, err, errlen)) != 0) return pr == -2 ? -1 : 1;
  if ((why = invalid(root, &rec, &el, &where))) {
    if (err && errlen) {
      if (where == 2) snprintf(err, errlen, "trustList record %lu, trustSettings element %lu: %s",
                               (unsigned long)rec, (unsigned long)el, why);
      else if (where == 1) snprintf(err, errlen, "trustList record %lu: %s", (unsigned long)rec, why);
      else snprintf(err, errlen, "%s", why);
    }
    plist_free(root);
    return 1;
  }
#define OOM do { if (err && errlen) snprintf(err, errlen, "out of memory"); goto done; } while (0)
  tl = plist_dict_get(root, "trustList");
  if (ncand > 0) {
    if (!(c = calloc((size_t)ncand, sizeof *c))) OOM;
    for (i = 0; i < ncand; i++) {
      span subj;
      sha1(candidates[i].p, candidates[i].n, c[i].sha1);
      c[i].ok = der_cert_fields(candidates[i], &c[i].issuer, &subj, &c[i].serial) == 0;
    }
  }
  for (k = 0; k < tl->n; k++) {
    const pl_node *v = tl->kids[k], *is, *sn, *ts; uint8_t h[20]; entry *e; const span *der = NULL;
    int dflt = tl->keylens[k] == sizeof default_key - 1 && memcmp(tl->keys[k], default_key, sizeof default_key - 1) == 0;
    if (!dflt && key_sha1(tl->keys[k], tl->keylens[k], h) != 0) continue;   /* never matches a certificate */
    is = plist_dict_get(v, "issuerName");
    sn = plist_dict_get(v, "serialNumber");
    ts = plist_dict_get(v, "trustSettings");
    for (i = 0; i < ncand && !der && !dflt; i++)
      if (c[i].ok && memcmp(c[i].sha1, h, 20) == 0 && same_bytes(is, c[i].issuer) && same_bytes(sn, c[i].serial))
        der = &candidates[i];
    if (!(e = entries_add_der(out, dom, der ? der->p : NULL, der ? der->n : 0))) OOM;
    if (dflt) e->default_root = 1;
    else { memcpy(e->sha1, h, 20); e->have_sha1 = 1; }
    if (!ts || ts->n == 0) e->empty_array = 1;
    else {
      size_t j;
      for (j = 0; j < ts->n; j++) {
        tsdict *t = entry_add_dict(e);
        if (!t) OOM;
        read_dict(ts->kids[j], t);
      }
    }
  }
  rc = 0;
#undef OOM
done:
  if (rc != 0) {
    /* out as it was: drop what this call appended */
    for (i = base; i < out->n; i++) { free((void *)out->e[i].der.p); free(out->e[i].dicts); }
    out->n = base;
  }
  free(c);
  plist_free(root);
  return rc;
}
