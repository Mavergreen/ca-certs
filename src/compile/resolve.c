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
  int ss;       /* Apple's isRootCert (der_is_root_cert): 1, 0, or -1 when there are no parseable bytes */
  int scoped_with_der; /* a SHA-1-only record already evaluated with known root status */
  int active;   /* its domain enumerated, and not a user entry in the system output */
} ident;
static void hexify(char *o, const char *alg, const uint8_t *d, size_t dn) {
  size_t i, al = strlen(alg);
  memcpy(o, alg, al); o[al] = ' ';
  for (i = 0; i < dn; i++) sprintf(o + al + 1 + 2 * i, "%02x", d[i]);
}

static int push_line(lines *l, const char *host, const char *alg, const uint8_t *d, size_t dn) {
  char *s;
  size_t prefix = host ? strlen(host) + 6 : 0;
  if (l->n == l->cap) {
    int nc = l->cap ? l->cap * 2 : 16;
    char **nv = realloc(l->v, (size_t)nc * sizeof *nv);
    if (!nv) return -1;
    l->v = nv; l->cap = nc;
  }
  s = malloc(prefix + strlen(alg) + 1 + 2 * dn + 1);
  if (!s) return -1;
  if (host) sprintf(s, "host %s ", host);
  hexify(s + prefix, alg, d, dn);
  l->v[l->n++] = s;
  return 0;
}

/* Format 2: a denied certificate's SHA-256, SHA-1 and, when its bytes hold one, the SHA-256 of
 * its tbsCertificate, so a consumer also refuses a re-encoded copy (CONSUMER.md rule 5). */
static int deny_cert(lines *l, const char *host, span der) {
  uint8_t s256[32], s1[20], t256[32];
  span tbs;
  sha256(der.p, der.n, s256); sha1(der.p, der.n, s1);
  if (push_line(l, host, "sha256", s256, 32) || push_line(l, host, "sha1", s1, 20)) return -1;
  if (der_tbs(der, &tbs) != 0) return 0;
  sha256(tbs.p, tbs.n, t256);
  return push_line(l, host, "tbs-sha256", t256, 32);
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

/* Host lines sort before all global hashes. Keep the global tail intact
 * during lookup, then close the gap left by redundant scoped vetoes. */
static void prune_scoped(lines *l) {
  int i, first = 0, keep = 0;
  while (first < l->n && !strncmp(l->v[first], "host ", 5)) first++;
  if (!first || first == l->n) return;
  for (i = 0; i < first; i++) {
    char *hash = strchr(l->v[i] + 5, ' ') + 1;
    if (bsearch(&hash, l->v + first, (size_t)(l->n - first), sizeof *l->v, cmp_line))
      free(l->v[i]);
    else l->v[keep++] = l->v[i];
  }
  memmove(l->v + keep, l->v + first, (size_t)(l->n - first) * sizeof *l->v);
  l->n -= first - keep;
}

static int has_line(const lines *l, const char *alg, const uint8_t *d, size_t dn) {
  char buf[80], *key = buf;
  hexify(buf, alg, d, dn);
  return l->n && bsearch(&key, l->v, (size_t)l->n, sizeof *l->v, cmp_line) != NULL;
}

/* Is a certificate with these bytes denied, by any of its hashes? deny must be sorted. */
static int denied(const lines *deny, span der) {
  uint8_t s256[32], s1[20], t256[32];
  span tbs;
  if (!deny->n) return 0;
  sha256(der.p, der.n, s256); sha1(der.p, der.n, s1);
  if (has_line(deny, "sha256", s256, 32) || has_line(deny, "sha1", s1, 20)) return 1;
  if (der_tbs(der, &tbs) != 0) return 0;
  sha256(tbs.p, tbs.n, t256);
  return has_line(deny, "tbs-sha256", t256, 32);
}

static int same_cert(const ident *a, const ident *b) {
  if (a->has_der && b->has_der) return memcmp(a->s256, b->s256, 32) == 0;
  return memcmp(a->s1, b->s1, 20) == 0;
}

/* The entries, indexed so each lookup is a binary search, not a scan: by_s1 holds every entry with
 * a SHA-1 (same_cert implies equal SHA-1s), ordered by SHA-1 and then by position, so a run of equal
 * SHA-1s is visited in the entries' own order; dflt holds the default-root records, in order. */
typedef struct { ident *id; int *by_s1, n1; int *dflt, nd; } index_t;

static const ident *sort_ids;
static const int *sort_cands;
/* Positions in cand, by their entries' SHA-256 and then position. */
static int cmp_cand_s256(const void *a, const void *b) {
  int x = *(const int *)a, y = *(const int *)b;
  int c = memcmp(sort_ids[sort_cands[x]].s256, sort_ids[sort_cands[y]].s256, 32);
  return c ? c : (x > y) - (x < y);
}

static int cmp_s1_pos(const void *a, const void *b) {
  int x = *(const int *)a, y = *(const int *)b, c = memcmp(sort_ids[x].s1, sort_ids[y].s1, 20);
  return c ? c : (x > y) - (x < y);
}

/* The first position in by_s1 whose SHA-1 is s1, or n1 when there is none. */
static int first_s1(const index_t *ix, const uint8_t s1[20]) {
  int lo = 0, hi = ix->n1;
  while (lo < hi) {
    int mid = lo + (hi - lo) / 2;
    if (memcmp(ix->id[ix->by_s1[mid]].s1, s1, 20) < 0) lo = mid + 1; else hi = mid;
  }
  return lo < ix->n1 && memcmp(ix->id[ix->by_s1[lo]].s1, s1, 20) == 0 ? lo : ix->n1;
}

/* Iterates k over the entries with s's SHA-1, in order: for (j = first_s1(..); NEXT_S1(ix, j, s, k); j++) */
#define NEXT_S1(ix, j, s, k) \
  ((j) < (ix)->n1 && memcmp((ix)->id[(k) = (ix)->by_s1[j]].s1, (s)->s1, 20) == 0)

/* Decides, within a record and across domains (SecTrustSettingsEvaluateCert,
 * SecTrustSettings.cpp:513): any result but Invalid (0) and Unspecified (4), in range or not. An
 * applicable Invalid can still end the search (cert_result). */
static int decides(enum result r) {
  return r != R_INVALID && r != R_UNSPECIFIED;
}

/* cert_result's outcome that denies: a Deny (TPCertInfo.cpp:1569-1572). */
static int fails(enum result r) {
  return r == R_DENY;
}

/* A record (not a candidate, not a default-root record). */
static int is_record(const entry *e) {
  return !e->default_root && e->dom != D_CAND;
}

/* The records in dom of one kind (default-root or not) for s, as one settings array, the way
 * TrustSettings::evaluateCert (TrustSettings.cpp:653-763) scans one: the first deciding result,
 * else the last applicable Invalid or Unspecified. 1 with *r when some setting applied; 0 when
 * none did. *own is set when such a record exists at all. */
static int records_match(const entries *in, const index_t *ix, const ident *s, enum domain dom, int dflt_kind,
                         int *own, const char *host, enum result *r) {
  const ident *id = ix->id; int j, k, n, found = 0; enum result rr;
  *own = 0;
  n = dflt_kind ? ix->nd : ix->n1;
  for (j = dflt_kind ? 0 : first_s1(ix, s->s1); j < n; j++) {
    if (dflt_kind) k = ix->dflt[j];
    else if (!NEXT_S1(ix, j, s, k)) break;
    if (!id[k].active || in->e[k].dom != dom) continue;
    if (!dflt_kind && !(is_record(&in->e[k]) && same_cert(&id[k], s))) continue;
    *own = 1;
    if (!tsdicts_host_match(&in->e[k], host, &rr)) continue;
    found = 1; *r = rr;
    if (decides(rr)) return 1;
  }
  return found;
}

/* Domain dom's result for the certificate s, as TrustSettings::evaluateCert finds it
 * (TrustSettings.cpp:624-628): its own records there (Apple looks them up by SHA-1 alone); with
 * none, and s a root as Apple's isRootCert has it, the domain's default-root record, and then *dflt
 * is 1. 1 with *r when a setting applied (Apple's found), else 0. */
static int domain_result(const entries *in, const index_t *ix, const ident *s, enum domain dom, const char *host, int *dflt,
                         enum result *r) {
  int own;
  *dflt = 0;
  if (records_match(in, ix, s, dom, 0, &own, host, r)) return 1;
  if (own || s->ss != 1) return 0;
  if (records_match(in, ix, s, dom, 1, &own, host, r)) { *dflt = 1; return 1; }
  return 0;
}

/* Step 2: the certificate's result. The user domain (in a uid output), then admin, then the
 * system records, in Apple's order (SecTrustSettingsEvaluateCert, SecTrustSettings.cpp:489-523):
 * the first that decides. A domain whose setting applies but leaves the Result Invalid writes no
 * result (TrustSettings.cpp:759), so the search ends there unless an earlier domain left it
 * Unspecified: then R_INVALID, which 10.9's TP trusts (see anchors). When none decides, a
 * certificate of the system root store is TrustRoot, and *store is 1. *dflt is 1 when a
 * default-root record decided. */
static enum result cert_result(const entries *in, const index_t *ix, const ident *s, int include_user, const char *host, int *dflt,
                               int *store) {
  static const enum domain order[] = { D_USER, D_ADMIN, D_SYSREC };
  const ident *id = ix->id; int d, j, k; enum result r, carried = R_INVALID;
  *store = 0;
  for (d = include_user ? 0 : 1; d < 3; d++) {
    if (!domain_result(in, ix, s, order[d], host, dflt, &r)) continue;
    if (decides(r)) return r;
    if (r == R_UNSPECIFIED) carried = R_UNSPECIFIED;
    else if (carried == R_INVALID) return R_INVALID;
  }
  *dflt = 0;
  for (j = first_s1(ix, s->s1); NEXT_S1(ix, j, s, k); j++)
    if (id[k].active && in->e[k].dom == D_SYSTEM && same_cert(&id[k], s)) { *store = 1; return R_TRUST_ROOT; }
  return R_UNSPECIFIED;
}

/* Is s a certificate some active record holding its bytes names? (Such a record is resolved
 * with those bytes. One that names s by SHA-1 alone has no bytes to show s self-signed, so a
 * default-root record can reach s only through a candidate's or the bundle's copy.) */
static int has_record_der(const entries *in, const index_t *ix, const ident *s) {
  const ident *id = ix->id; int j, k;
  for (j = first_s1(ix, s->s1); NEXT_S1(ix, j, s, k); j++)
    if (id[k].active && id[k].has_der && is_record(&in->e[k]) && same_cert(&id[k], s)) return 1;
  return 0;
}

static void ident_of(span der, ident *o) {
  memset(o, 0, sizeof *o);
  o->has_der = 1; o->active = 1;
  sha256(der.p, der.n, o->s256); sha1(der.p, der.n, o->s1);
  o->ss = der_is_root_cert(der);
}

/* Step 3: does this result anchor this entry's certificate? A trust setting that ended the search
 * with anything but Deny or Unspecified ends 10.9's chain there, trusted, self-signed or not:
 * TrustRoot and TrustAsRoot by name, Invalid and any other value through CSSMERR_TP_INTERNAL_ERROR
 * with the chain marked verified by trust settings (TPCertInfo.cpp:1555-1588), which
 * CertGroupVerify reports as success (tpCertGroup.cpp:696-707). The root store's own TrustRoot is
 * no trust setting: it anchors a certificate only when the spec's self-signed test holds (issuer
 * bytes equal subject bytes). Unparseable bytes anchor nothing. */
static int anchors(const entry *e, enum result r, int store) {
  if (!e->der.n || !e->der_parseable) return 0;
  if (store) return r == R_TRUST_ROOT && der_self_signed(e->der) == 1;
  return r != R_DENY && r != R_UNSPECIFIED;
}

struct bctx { const lines *deny; span *v; int n, cap, oom; };

static int bundle_cb(span der, void *ctx) {
  struct bctx *b = ctx; uint8_t *copy;
  if (denied(b->deny, der)) return 0;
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

/* A scoped setting never adds an anchor or removes a global veto. For each
 * TLS host, rerun the ordered search. Even Unspecified can expose a Deny.
 * The settings come from the certificate itself or a default-root record. */
static int scoped_denies(const entries *in, const index_t *ix, const ident *s, int include_user,
                         const entry *settings, span der, lines *deny) {
  int i, dflt, store;
  for (i = 0; i < settings->ndicts; i++) {
    const tsdict *d = &settings->dicts[i];
    if (!d->has_policystring || !d->host[0] || (d->policy_present && !d->policy_ssl)) continue;
    if (!fails(cert_result(in, ix, s, include_user, d->host, &dflt, &store))) continue;
    if (der.n ? deny_cert(deny, d->host, der) : push_line(deny, d->host, "sha1", s->s1, 20))
      return -1;
  }
  return 0;
}

static int scoped_for_cert(const entries *in, const index_t *ix, const ident *s, int include_user,
                           span der, lines *deny) {
  int j, k;
  /* A missing record can still name this certificate. Its host-specific
   * result may expose a default that needs the certificate's root status. */
  for (j = first_s1(ix, s->s1); NEXT_S1(ix, j, s, k); j++) {
    ident *record = &ix->id[k];
    if (!record->active || !same_cert(record, s) || !is_record(&in->e[k])) continue;
    record->scoped_with_der = 1;
    if (scoped_denies(in, ix, s, include_user, &in->e[k], der, deny)) return -1;
  }
  if (s->ss != 1) return 0;
  for (j = 0; j < ix->nd; j++) {
    k = ix->dflt[j];
    if (ix->id[k].active && scoped_denies(in, ix, s, include_user, &in->e[k], der, deny)) return -1;
  }
  return 0;
}

/* A bundle certificate that no record holding its bytes names, nor any candidate: only a
 * default-root record can reach it. A Deny from one denies it; anything else leaves it where it
 * is, a bundle anchor. */
struct dctx { const entries *in; const index_t *ix; int include_user; lines *deny; int oom; };

static int bundle_default_cb(span der, void *ctx) {
  struct dctx *c = ctx; ident s; int j, k, dflt, store;
  ident_of(der, &s);
  if (has_record_der(c->in, c->ix, &s)) return 0;
  for (j = first_s1(c->ix, s.s1); NEXT_S1(c->ix, j, &s, k); j++)
    if (c->ix->id[k].active && c->in->e[k].dom == D_CAND && same_cert(&c->ix->id[k], &s)) return 0;
  if (fails(cert_result(c->in, c->ix, &s, c->include_user, NULL, &dflt, &store))) {
    if (!dflt || !deny_cert(c->deny, NULL, der)) return 0;
  } else if (!scoped_for_cert(c->in, c->ix, &s, c->include_user, der, c->deny)) {
    return 0;
  }
  c->oom = 1; return 1;
}

int resolve(const entries *in, span bundle_text, int bundle_ok, span *ca_deny_certs, int nca,
            int include_user, resolved *out) {
  ident *id = NULL; int *cand = NULL, *byhash = NULL, ncand = 0, i, j, k, any_default = 0;
  lines deny = { NULL, 0, 0 };
  struct bctx b;
  index_t ix;

  memset(out, 0, sizeof *out);
  memset(&b, 0, sizeof b);
  memset(&ix, 0, sizeof ix);
  if (in->n) {
    id = calloc((size_t)in->n, sizeof *id);
    cand = calloc((size_t)in->n, sizeof *cand);
    byhash = calloc((size_t)in->n, sizeof *byhash);
    ix.by_s1 = calloc((size_t)in->n, sizeof *ix.by_s1);
    ix.dflt = calloc((size_t)in->n, sizeof *ix.dflt);
    out->keychain = calloc((size_t)in->n, sizeof *out->keychain);
    if (!id || !cand || !byhash || !ix.by_s1 || !ix.dflt || !out->keychain) goto oom;
  }
  ix.id = id;
  for (i = 0; i < in->n; i++) {
    const entry *e = &in->e[i];
    id[i].active = !in->domain_fails[e->dom] && (include_user || e->dom != D_USER);
    if (e->default_root) {
      any_default |= id[i].active;
    } else if (e->der.n) {
      id[i].has_der = 1;
      sha256(e->der.p, e->der.n, id[i].s256); sha1(e->der.p, e->der.n, id[i].s1);
      id[i].ss = der_is_root_cert(e->der);   /* BER too, as Apple's CL reads it */
    } else if (e->have_sha1) {
      memcpy(id[i].s1, e->sha1, 20);
      id[i].ss = -1;
    } else {
      id[i].active = 0;   /* neither bytes nor a fingerprint: nothing to resolve */
    }
    if (e->default_root) ix.dflt[ix.nd++] = i;
    else if (e->der.n || e->have_sha1) ix.by_s1[ix.n1++] = i;
  }
  sort_ids = id;
  if (ix.n1) qsort(ix.by_s1, (size_t)ix.n1, sizeof *ix.by_s1, cmp_s1_pos);

  /* Step 2, for every certificate: each record's, each root-store certificate's and, when a
   * default-root record is in play, each candidate's that no record holding its bytes names,
   * counted only when a default-root record decides it. A Deny enters deny; anything else may
   * anchor (step 3). */
  for (i = 0; i < in->n; i++) {
    const entry *e = &in->e[i];
    enum result r; int dflt, store;
    if (!id[i].active || e->default_root) continue;
    if (e->dom == D_CAND && (!any_default || has_record_der(in, &ix, &id[i]))) continue;
    r = cert_result(in, &ix, &id[i], include_user, NULL, &dflt, &store);
    if (id[i].has_der && !fails(r) && scoped_for_cert(in, &ix, &id[i], include_user, e->der, &deny)) goto oom;
    if (e->dom == D_CAND && !dflt) continue;
    if (fails(r)) {
      /* Only a record or root-store entry supplies bytes for a missing SHA-1. */
      int w = i;
      for (j = first_s1(&ix, id[i].s1); !id[w].has_der && NEXT_S1(&ix, j, &id[i], k); j++)
        if (id[k].active && id[k].has_der && in->e[k].dom != D_CAND && same_cert(&id[k], &id[i])) w = k;
      if (id[w].has_der ? deny_cert(&deny, NULL, in->e[w].der)
                        : push_line(&deny, NULL, "sha1", id[w].s1, 20)) goto oom;
    }
    if (anchors(e, r, store)) cand[ncand++] = i;
  }
  if (any_default && bundle_ok) {
    struct dctx dc;
    dc.in = in; dc.ix = &ix; dc.include_user = include_user; dc.deny = &deny; dc.oom = 0;
    if (pem_each_cert(bundle_text, bundle_default_cb, &dc) < 0 && dc.oom) goto oom;
  }
  for (i = 0; i < in->n; i++) {
    const entry *e = &in->e[i];
    if (id[i].active && e->have_sha1 && !id[i].has_der && !id[i].scoped_with_der
        && scoped_denies(in, &ix, &id[i], include_user, e, e->der, &deny)) goto oom;
  }
  for (i = 0; i < nca; i++) {
    if (deny_cert(&deny, NULL, ca_deny_certs[i])) goto oom;
  }
  sort_unique(&deny);
  prune_scoped(&deny);

  /* Step 5: keychain anchors minus deny, each certificate once (its first entry), in the
   * entries' order: sorted by SHA-256 and then position, a later equal one is a duplicate. */
  for (i = 0; i < ncand; i++) byhash[i] = i;
  sort_cands = cand; sort_ids = id;
  if (ncand) qsort(byhash, (size_t)ncand, sizeof *byhash, cmp_cand_s256);
  for (i = 1, k = ncand ? cand[byhash[0]] : 0; i < ncand; i++) {
    int c = cand[byhash[i]];
    if (memcmp(id[c].s256, id[k].s256, 32) == 0) cand[byhash[i]] = -1;
    else k = c;
  }
  for (i = 0; i < ncand; i++) {
    int c = cand[i];
    if (c < 0 || denied(&deny, in->e[c].der)) continue;
    out->keychain[out->nk++] = in->e[c].der;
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
  free(id); free(cand); free(byhash); free(ix.by_s1); free(ix.dflt);
  return 0;

oom:
  for (i = 0; i < b.n; i++) free((void *)b.v[i].p);
  free(b.v);
  for (i = 0; i < deny.n; i++) free(deny.v[i]);
  free(deny.v);
  free(id); free(cand); free(byhash); free(ix.by_s1); free(ix.dflt);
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
