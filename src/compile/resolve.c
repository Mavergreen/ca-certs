/* Resolution, as the spec's "Resolution" section states it. A certificate is identified by the
 * SHA-256 of its DER; a missing:<sha1> entry, having no bytes, matches by SHA-1. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "resolve.h"
#include "der.h"
#include "pem.h"
#include "sha.h"

typedef struct { char **v; int n, cap; } lines;

typedef struct {
  uint8_t s256[32], s1[20];
  int has_der;  /* else only s1, from a missing:<sha1> entry */
  int active;   /* its domain enumerated, and not a user entry in the system output */
} ident;

static void hexify(char *o, const char *alg, const uint8_t *d, size_t dn) {
  size_t i, al = strlen(alg);
  memcpy(o, alg, al); o[al] = ' ';
  for (i = 0; i < dn; i++) sprintf(o + al + 1 + 2 * i, "%02x", d[i]);
}

static int push_line(lines *l, const char *alg, const uint8_t *d, size_t dn) {
  char *s;
  if (l->n == l->cap) {
    int nc = l->cap ? l->cap * 2 : 16;
    char **nv = realloc(l->v, (size_t)nc * sizeof *nv);
    if (!nv) return -1;
    l->v = nv; l->cap = nc;
  }
  s = malloc(strlen(alg) + 1 + 2 * dn + 1);
  if (!s) return -1;
  hexify(s, alg, d, dn);
  l->v[l->n++] = s;
  return 0;
}

static int deny_both(lines *l, const uint8_t s256[32], const uint8_t s1[20]) {
  return push_line(l, "sha256", s256, 32) || push_line(l, "sha1", s1, 20) ? -1 : 0;
}

static int cmp_line(const void *a, const void *b) {
  return strcmp(*(char *const *)a, *(char *const *)b);
}

static void sort_unique(lines *l) {
  int i, k = 0;
  if (l->n) qsort(l->v, (size_t)l->n, sizeof *l->v, cmp_line);
  for (i = 0; i < l->n; i++) {
    if (k && strcmp(l->v[k - 1], l->v[i]) == 0) { free(l->v[i]); continue; }
    l->v[k++] = l->v[i];
  }
  l->n = k;
}

static int has_line(const lines *l, const char *alg, const uint8_t *d, size_t dn) {
  char buf[80], *key = buf;
  hexify(buf, alg, d, dn);
  return l->n && bsearch(&key, l->v, (size_t)l->n, sizeof *l->v, cmp_line) != NULL;
}

/* Is a certificate with these hashes denied, by either? deny must be sorted. */
static int denied(const lines *deny, const uint8_t s256[32], const uint8_t s1[20]) {
  return has_line(deny, "sha256", s256, 32) || has_line(deny, "sha1", s1, 20);
}

static int same_cert(const ident *a, const ident *b) {
  if (a->has_der && b->has_der) return memcmp(a->s256, b->s256, 32) == 0;
  return memcmp(a->s1, b->s1, 20) == 0;
}

static int definitive(enum result r) {
  return r == R_TRUST_ROOT || r == R_TRUST_AS_ROOT || r == R_DENY;
}

/* The domain's result for the certificate of entry i: the first definitive result among its
 * active entries there, else Unspecified (as openssl-35's kcu_definitive scan). */
static enum result domain_result(const entries *in, const ident *id, int i, enum domain dom) {
  int k;
  for (k = 0; k < in->n; k++)
    if (id[k].active && in->e[k].dom == dom && same_cert(&id[k], &id[i])) {
      enum result r = tsdicts_ssl_result(&in->e[k]);
      if (definitive(r)) return r;
    }
  return R_UNSPECIFIED;
}

/* Step 3: does this result anchor this entry's certificate? */
static int anchors(const entry *e, enum result r) {
  int ss;
  if (!e->der.n || !e->der_parseable) return 0;
  ss = der_self_signed(e->der);
  return (r == R_TRUST_ROOT && ss == 1) || (r == R_TRUST_AS_ROOT && ss == 0);
}

struct bctx { const lines *deny; span *v; int n, cap, oom; };

static int bundle_cb(span der, void *ctx) {
  struct bctx *b = ctx; uint8_t s256[32], s1[20], *copy;
  sha256(der.p, der.n, s256); sha1(der.p, der.n, s1);
  if (denied(b->deny, s256, s1)) return 0;
  if (b->n == b->cap) {
    int nc = b->cap ? b->cap * 2 : 64;
    span *nv = realloc(b->v, (size_t)nc * sizeof *nv);
    if (!nv) { b->oom = 1; return 1; }
    b->v = nv; b->cap = nc;
  }
  copy = malloc(der.n);
  if (!copy) { b->oom = 1; return 1; }
  memcpy(copy, der.p, der.n);
  b->v[b->n].p = copy; b->v[b->n].n = der.n; b->n++;
  return 0;
}

int resolve(const entries *in, span bundle_text, int bundle_ok, span *ca_deny_certs, int nca,
            int include_user, resolved *out) {
  ident *id = NULL; int *cand = NULL, ncand = 0, i, k;
  lines deny = { NULL, 0, 0 };
  struct bctx b;

  memset(out, 0, sizeof *out);
  memset(&b, 0, sizeof b);
  if (in->n) {
    id = calloc((size_t)in->n, sizeof *id);
    cand = calloc((size_t)in->n, sizeof *cand);
    out->keychain = calloc((size_t)in->n, sizeof *out->keychain);
    if (!id || !cand || !out->keychain) goto oom;
  }
  for (i = 0; i < in->n; i++) {
    const entry *e = &in->e[i];
    id[i].active = !in->domain_fails[e->dom] && (include_user || e->dom != D_USER);
    if (e->der.n) {
      id[i].has_der = 1;
      sha256(e->der.p, e->der.n, id[i].s256); sha1(e->der.p, e->der.n, id[i].s1);
    } else if (e->have_sha1) {
      memcpy(id[i].s1, e->sha1, 20);
    } else {
      id[i].active = 0;   /* neither bytes nor a fingerprint: nothing to resolve */
    }
  }

  /* Step 2: a system entry is TrustRoot; user-and-admin is the user's result when definitive,
   * else the admin's. A Deny enters deny; anything else may anchor (step 3). */
  for (i = 0; i < in->n; i++) {
    const entry *e = &in->e[i];
    enum result r, ur;
    if (!id[i].active) continue;
    if (e->dom == D_SYSTEM) r = R_TRUST_ROOT;
    else {
      ur = domain_result(in, id, i, D_USER);
      r = definitive(ur) ? ur : domain_result(in, id, i, D_ADMIN);
    }
    if (r == R_DENY) {
      /* Both hashes when any active entry for this certificate has its bytes; sha1 alone only
       * when none does. */
      int w = i;
      for (k = 0; k < in->n && !id[w].has_der; k++)
        if (id[k].active && id[k].has_der && same_cert(&id[k], &id[i])) w = k;
      if (id[w].has_der ? deny_both(&deny, id[w].s256, id[w].s1)
                        : push_line(&deny, "sha1", id[w].s1, 20)) goto oom;
    } else if (anchors(e, r)) {
      cand[ncand++] = i;
    }
  }
  for (i = 0; i < nca; i++) {
    uint8_t s256[32], s1[20];
    sha256(ca_deny_certs[i].p, ca_deny_certs[i].n, s256);
    sha1(ca_deny_certs[i].p, ca_deny_certs[i].n, s1);
    if (deny_both(&deny, s256, s1)) goto oom;
  }
  sort_unique(&deny);

  /* Step 5: keychain anchors minus deny, each certificate once. */
  for (i = 0; i < ncand; i++) {
    int c = cand[i], dup = 0;
    if (denied(&deny, id[c].s256, id[c].s1)) continue;
    for (k = 0; k < i && !dup; k++) dup = memcmp(id[cand[k]].s256, id[c].s256, 32) == 0;
    if (!dup) out->keychain[out->nk++] = in->e[c].der;
  }

  /* Step 4: the bundle minus deny; a bad bundle anchors nothing. */
  if (bundle_ok) {
    b.deny = &deny;
    if (pem_each_cert(bundle_text, bundle_cb, &b) < 0) {
      if (b.oom) goto oom;
      for (i = 0; i < b.n; i++) free((void *)b.v[i].p);
      b.n = 0;
    }
  }
  out->bundle = b.v; out->nb = b.n;
  out->deny = deny.v; out->nd = deny.n;
  free(id); free(cand);
  return 0;

oom:
  for (i = 0; i < b.n; i++) free((void *)b.v[i].p);
  free(b.v);
  for (i = 0; i < deny.n; i++) free(deny.v[i]);
  free(deny.v);
  free(id); free(cand);
  resolved_free(out);
  return -1;
}

void resolved_free(resolved *r) {
  int i;
  for (i = 0; i < r->nb; i++) free((void *)r->bundle[i].p);
  for (i = 0; i < r->nd; i++) free(r->deny[i]);
  free(r->keychain); free(r->bundle); free(r->deny);
  memset(r, 0, sizeof *r);
}
