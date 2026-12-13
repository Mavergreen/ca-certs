/* The trust-settings plist path: a parsed trust-settings plist plus candidate certificates into
 * entries, by the same per-dict rules as the Security.framework reader (macos_sec.c). */
#include <limits.h>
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

static int hexval(int c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

/* 40 hex digits, either case, into h. */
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

/* One trustSettings element into t. Not a dict: Invalid (fails closed, never TrustRoot). */
static void read_dict(const pl_node *v, tsdict *t) {
  const pl_node *pol, *res;
  if (v->type != PL_DICT) { t->result_present = 1; t->result_numeric = 0; return; }
  if ((pol = plist_dict_get(v, "kSecTrustSettingsPolicy"))) {
    t->policy_present = 1;
    t->policy_ssl = pol->type == PL_DATA && pol->len == sizeof ssl_oid && memcmp(pol->bytes, ssl_oid, sizeof ssl_oid) == 0;
  }
  t->has_policystring = plist_dict_get(v, "kSecTrustSettingsPolicyString") != NULL;
  if ((res = plist_dict_get(v, "kSecTrustSettingsResult"))) {
    t->result_present = 1;
    if (res->type == PL_INTEGER && res->ival >= INT_MIN && res->ival <= INT_MAX) {
      t->result_numeric = 1;
      t->result = (int)res->ival;
    } else if (res->type == PL_REAL && res->rval >= INT_MIN && res->rval <= INT_MAX
               && res->rval == (double)(int)res->rval) {
      /* as CFNumberGetValue(kCFNumberIntType) on a real: numeric only when lossless. NaN and
       * the infinities fail the range test before the cast. */
      t->result_numeric = 1;
      t->result = (int)res->rval;
    }
  }
}

int tsplist_entries(span xml, enum domain dom, span *candidates, int ncand, entries *out,
                    char *err, size_t errlen) {
  pl_node *root = NULL; const pl_node *tl, *tv; cand *c = NULL; int base = out->n, i, rc = -1;
  size_t k;
  if (err && errlen) err[0] = '\0';
  if (plist_parse(xml, &root, err, errlen) != 0) return -1;
#define SHAPE(msg) do { if (err && errlen) snprintf(err, errlen, "%s", msg); goto done; } while (0)
  if (root->type != PL_DICT) SHAPE("the plist root is not a dict");
  if (!(tl = plist_dict_get(root, "trustList")) || tl->type != PL_DICT) SHAPE("no trustList dict");
  if ((tv = plist_dict_get(root, "trustVersion")) && tv->type != PL_INTEGER) SHAPE("trustVersion is not an integer");
  if (ncand > 0) {
    if (!(c = calloc((size_t)ncand, sizeof *c))) SHAPE("out of memory");
    for (i = 0; i < ncand; i++) {
      span subj;
      sha1(candidates[i].p, candidates[i].n, c[i].sha1);
      c[i].ok = der_cert_fields(candidates[i], &c[i].issuer, &subj, &c[i].serial) == 0;
    }
  }
  for (k = 0; k < tl->n; k++) {
    const pl_node *v = tl->kids[k], *is, *sn, *ts; uint8_t h[20]; entry *e; const span *der = NULL;
    if (key_sha1(tl->keys[k], tl->keylens[k], h) != 0) {
      if (err && errlen) snprintf(err, errlen, "trustList key %lu is not 40 hex digits", (unsigned long)k);
      goto done;
    }
    if (v->type != PL_DICT) SHAPE("a trustList value is not a dict");
    if ((is = plist_dict_get(v, "issuerName")) && is->type != PL_DATA) SHAPE("an issuerName is not data");
    if ((sn = plist_dict_get(v, "serialNumber")) && sn->type != PL_DATA) SHAPE("a serialNumber is not data");
    if ((ts = plist_dict_get(v, "trustSettings")) && ts->type != PL_ARRAY) SHAPE("a trustSettings is not an array");
    for (i = 0; i < ncand && !der; i++)
      if (c[i].ok && memcmp(c[i].sha1, h, 20) == 0 && same_bytes(is, c[i].issuer) && same_bytes(sn, c[i].serial))
        der = &candidates[i];
    if (!(e = entries_add_der(out, dom, der ? der->p : NULL, der ? der->n : 0))) SHAPE("out of memory");
    memcpy(e->sha1, h, 20);
    e->have_sha1 = 1;
    if (!ts || ts->n == 0) e->empty_array = 1;
    else {
      size_t j;
      for (j = 0; j < ts->n; j++) {
        tsdict *t = entry_add_dict(e);
        if (!t) SHAPE("out of memory");
        read_dict(ts->kids[j], t);
      }
    }
  }
  rc = 0;
#undef SHAPE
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
