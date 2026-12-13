#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
/* Unit tests for the portable core of ca-certs-compile. Usage: unit FIXTURE_DIR */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../../src/compile/sha.h"
#include "../../src/compile/der.h"
#include "../../src/compile/pem.h"
#include "../../src/compile/entries.h"
#include "../../src/compile/resolve.h"
#include "../../src/compile/write.h"
#include <unistd.h>
#include <sys/stat.h>

static const char *fixdir;
static int failures;

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); return 0; } } while (0)

static uint8_t *slurp(const char *name, size_t *n) {
  char path[1024]; FILE *f; uint8_t *b; size_t cap = 0, len = 0, r;
  snprintf(path, sizeof path, "%s/%s", fixdir, name);
  f = fopen(path, "rb");
  if (!f) { fprintf(stderr, "cannot open %s\n", path); return NULL; }
  b = NULL;
  do {
    if (len + 4096 > cap) { cap = cap ? cap * 2 : 8192; b = realloc(b, cap); }
    r = fread(b + len, 1, 4096, f); len += r;
  } while (r);
  fclose(f); *n = len; return b;
}

static void hex(const uint8_t *p, size_t n, char *o) {
  size_t i; for (i = 0; i < n; i++) sprintf(o + 2 * i, "%02x", p[i]);
}

static int t_sha_vectors(void) {
  uint8_t d[32]; char h[65];
  sha1((const uint8_t *)"abc", 3, d); hex(d, 20, h);
  CHECK(strcmp(h, "a9993e364706816aba3e25717850c26c9cd0d89d") == 0);
  sha256((const uint8_t *)"abc", 3, d); hex(d, 32, h);
  CHECK(strcmp(h, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);
  return 1;
}

static int t_der_fields_selfsigned(void) {
  size_t n; uint8_t *b = slurp("root.der", &n); span c, i, s, ser;
  CHECK(b);
  c.p = b; c.n = n;
  CHECK(der_cert_fields(c, &i, &s, &ser) == 0);
  CHECK(i.n > 0 && i.n == s.n && memcmp(i.p, s.p, i.n) == 0);
  CHECK(i.p[0] == 0x30 && ser.n > 0);
  CHECK(der_self_signed(c) == 1);
  free(b); return 1;
}

static int t_der_fields_intermediate(void) {
  size_t n, rn; uint8_t *b = slurp("inter.der", &n), *r = slurp("root.der", &rn);
  span c, rc, i, s, ser, ri, rs, rser;
  CHECK(b && r);
  c.p = b; c.n = n; rc.p = r; rc.n = rn;
  CHECK(der_cert_fields(c, &i, &s, &ser) == 0);
  CHECK(der_self_signed(c) == 0);
  CHECK(ser.n == 1 && ser.p[0] == 2);
  CHECK(der_cert_fields(rc, &ri, &rs, &rser) == 0);
  CHECK(i.n == rs.n && memcmp(i.p, rs.p, i.n) == 0); /* issuer is the root's subject */
  free(b); free(r); return 1;
}

static int t_der_garbage(void) {
  static const uint8_t g[10] = { 0x17, 0x99, 0x03, 0xff, 0x00, 0x42, 0x42, 0x13, 0x37, 0x01 };
  span c, i, s, ser; c.p = g; c.n = sizeof g;
  CHECK(der_cert_fields(c, &i, &s, &ser) == -1);
  CHECK(der_self_signed(c) == -1);
  c.n = 0;
  CHECK(der_self_signed(c) == -1);
  return 1;
}

static size_t b64(const uint8_t *p, size_t n, char *o, const char *eol) {
  static const char A[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  size_t i, k = 0, col = 0, el = strlen(eol);
  for (i = 0; i < n; i += 3) {
    uint32_t v = (uint32_t)p[i] << 16 | (i + 1 < n ? (uint32_t)p[i + 1] << 8 : 0) | (i + 2 < n ? p[i + 2] : 0);
    o[k++] = A[v >> 18 & 63]; o[k++] = A[v >> 12 & 63];
    o[k++] = i + 1 < n ? A[v >> 6 & 63] : '=';
    o[k++] = i + 2 < n ? A[v & 63] : '=';
    col += 4;
    if (col == 64) { memcpy(o + k, eol, el); k += el; col = 0; }
  }
  if (col) { memcpy(o + k, eol, el); k += el; }
  return k;
}

static size_t block(char *o, const uint8_t *p, size_t n, const char *eol) {
  size_t k = 0, el = strlen(eol);
  k += sprintf(o + k, "-----BEGIN CERTIFICATE-----"); memcpy(o + k, eol, el); k += el;
  k += b64(p, n, o + k, eol);
  k += sprintf(o + k, "-----END CERTIFICATE-----"); memcpy(o + k, eol, el); k += el;
  return k;
}

struct cnt { int n; size_t first; };
static int count_cb(span der, void *ctx) {
  struct cnt *c = ctx;
  if (c->n == 0) c->first = der.n;
  c->n++; return 0;
}

static int t_pem_crlf_and_trailer(void) {
  size_t an, bn, k = 0; uint8_t *a = slurp("root.der", &an), *b = slurp("inter.der", &bn);
  char *t; span s; struct cnt c;
  CHECK(a && b);
  t = malloc((an + bn) * 2 + 1024);
  k += sprintf(t + k, "# header\r\nsome text\r\n");
  k += block(t + k, a, an, "\r\n");
  k += block(t + k, b, bn, "\r\n");
  s.p = (uint8_t *)t; s.n = k;
  c.n = 0; c.first = 0;
  CHECK(pem_each_cert(s, count_cb, &c) == 2);
  CHECK(c.n == 2 && c.first == an);
  /* text after the last END, outside any block, is ignored (no final newline either) */
  k += sprintf(t + k, "trailing words not in a block");
  s.n = k; c.n = 0;
  CHECK(pem_each_cert(s, count_cb, &c) == 2);
  /* LF endings work too */
  k = block(t, a, an, "\n"); s.n = k; c.n = 0;
  CHECK(pem_each_cert(s, count_cb, &c) == 1);
  /* a truncated block (no END) is -1 */
  k = block(t, a, an, "\r\n"); k -= 28; s.n = k;
  CHECK(pem_each_cert(s, count_cb, &c) == -1);
  /* bad base64 is -1 */
  k = sprintf(t, "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n"); s.n = k;
  CHECK(pem_each_cert(s, count_cb, &c) == -1);
  /* non-whitespace trailing a block's data on the END line's predecessor: junk after the padding */
  k = sprintf(t, "-----BEGIN CERTIFICATE-----\nAAAA=AAAA\n-----END CERTIFICATE-----\n"); s.n = k;
  CHECK(pem_each_cert(s, count_cb, &c) == -1);
  free(t); free(a); free(b); return 1;
}


/* --- entries --- */
static char casedir[1024];

static int put(const char *rel, const void *b, size_t n) {
  char path[1100]; FILE *f;
  snprintf(path, sizeof path, "%s/%s", casedir, rel);
  f = fopen(path, "wb"); if (!f) return 0;
  fwrite(b, 1, n, f); return fclose(f) == 0;
}

static int setup_case(void) {
  const char *t = getenv("TMPDIR"); size_t n; uint8_t *b; char sub[1100];
  snprintf(casedir, sizeof casedir, "%s/ent.XXXXXX", t && *t ? t : "/tmp");
  if (!mkdtemp(casedir)) return 0;
  snprintf(sub, sizeof sub, "%s/certs", casedir);
  if (mkdir(sub, 0755) != 0) return 0;
  b = slurp("root.der", &n); if (!b || !put("certs/root.der", b, n)) return 0; free(b);
  b = slurp("inter.der", &n); if (!b || !put("certs/inter.der", b, n)) return 0; free(b);
  return put("junk.bin", "not a certificate", 17);
}

static void teardown_case(void) {
  char cmd[1200];
  if (!casedir[0]) return;
  snprintf(cmd, sizeof cmd, "rm -rf '%s'", casedir);
  if (system(cmd)) {}
}

/* writes text as entries.txt in casedir and parses it */
static int parse_text(const char *text, entries *e, char *err, size_t el) {
  char path[1100];
  if (!put("entries.txt", text, strlen(text))) return -2;
  snprintf(path, sizeof path, "%s/entries.txt", casedir);
  return entries_parse_file(path, casedir, e, err, el);
}

static int t_parse_minimal(void) {
  entries e; char err[200]; size_t n; uint8_t *b = slurp("root.der", &n);
  CHECK(b);
  CHECK(parse_text("# comment\n\nentry=admin certs/root.der policy:ssl,result:Deny\n", &e, err, sizeof err) == 0);
  CHECK(e.n == 1 && e.e[0].dom == D_ADMIN && e.e[0].ndicts == 1 && !e.e[0].empty_array);
  CHECK(e.e[0].der.n == n && memcmp(e.e[0].der.p, b, n) == 0 && e.e[0].der_parseable == 1);
  CHECK(!e.e[0].have_sha1);
  CHECK(e.e[0].dicts[0].policy_present && e.e[0].dicts[0].policy_ssl);
  CHECK(e.e[0].dicts[0].result_present && e.e[0].dicts[0].result_numeric && e.e[0].dicts[0].result == R_DENY);
  CHECK(tsdicts_ssl_result(&e.e[0]) == R_DENY);
  entries_free(&e); free(b); return 1;
}

static int t_parse_empty_array(void) {
  entries e; char err[200];
  CHECK(parse_text("entry=user certs/inter.der []\nentry=system certs/root.der result:TrustRoot;policy:other\n", &e, err, sizeof err) == 0);
  CHECK(e.n == 2 && e.e[0].dom == D_USER && e.e[0].empty_array && e.e[0].ndicts == 0);
  CHECK(e.e[1].dom == D_SYSTEM && !e.e[1].empty_array && e.e[1].ndicts == 2);
  CHECK(e.e[1].dicts[1].policy_present && !e.e[1].dicts[1].policy_ssl);
  entries_free(&e); return 1;
}

static int t_parse_missing_and_unparseable(void) {
  entries e; char err[200];
  CHECK(parse_text("entry=user missing:A9993E364706816ABA3E25717850C26C9CD0D89D result:Deny\n"
                   "entry=admin unparseable:junk.bin result:Deny\n", &e, err, sizeof err) == 0);
  CHECK(e.n == 2);
  CHECK(e.e[0].der.n == 0 && e.e[0].have_sha1 && e.e[0].der_parseable == 0);
  CHECK(e.e[0].sha1[0] == 0xa9 && e.e[0].sha1[1] == 0x99 && e.e[0].sha1[19] == 0x9d);
  CHECK(e.e[1].der.n == 17 && !e.e[1].have_sha1 && e.e[1].der_parseable == 0);
  entries_free(&e);
  /* the hex must be exactly 40 digits */
  CHECK(parse_text("entry=user missing:a9993e36 result:Deny\n", &e, err, sizeof err) == -1);
  entries_free(&e);
  CHECK(parse_text("entry=user missing:g9993e364706816aba3e25717850c26c9cd0d89d result:Deny\n", &e, err, sizeof err) == -1);
  entries_free(&e);
  return 1;
}

static int t_parse_domain_fails(void) {
  entries e; char err[200];
  CHECK(parse_text("domain-fails=user\ndomain-fails=system\n", &e, err, sizeof err) == 0);
  CHECK(e.n == 0 && e.domain_fails[D_USER] == 1 && e.domain_fails[D_ADMIN] == 0 && e.domain_fails[D_SYSTEM] == 1);
  entries_free(&e);
  CHECK(parse_text("domain-fails=nobody\n", &e, err, sizeof err) == -1);
  entries_free(&e); return 1;
}

static int t_parse_rejects_unknown_key(void) {
  entries e; char err[200];
  CHECK(parse_text("# c\nentry=user certs/root.der []\nfrobnicate=1\n", &e, err, sizeof err) == -1);
  CHECK(strstr(err, "line 3") != NULL);
  entries_free(&e);
  CHECK(parse_text("entry=user certs/root.der colour:red\n", &e, err, sizeof err) == -1);
  CHECK(strstr(err, "line 1") != NULL);
  entries_free(&e); return 1;
}

static enum result ssl_of(const char *settings) {
  entries e; char err[200], text[400]; enum result r;
  snprintf(text, sizeof text, "entry=admin certs/root.der %s\n", settings);
  if (parse_text(text, &e, err, sizeof err) != 0) { entries_free(&e); return (enum result)-1; }
  r = tsdicts_ssl_result(&e.e[0]);
  entries_free(&e); return r;
}

static int t_ssl_result_rules(void) {
  CHECK(ssl_of("[]") == R_TRUST_ROOT);
  CHECK(ssl_of("policy:other,result:Deny;result:TrustRoot") == R_TRUST_ROOT);
  CHECK(ssl_of("policystring:x,result:Deny") == R_UNSPECIFIED);
  CHECK(ssl_of("application:x,result:Deny") == R_DENY);
  CHECK(ssl_of("policy:ssl") == R_TRUST_ROOT);
  CHECK(ssl_of("result:bogus") == R_INVALID);
  CHECK(ssl_of("result:Unspecified;result:Deny") == R_DENY);
  CHECK(ssl_of("keyusage:1,result:TrustAsRoot") == R_TRUST_AS_ROOT);
  CHECK(ssl_of("allowederror:1,result:Deny") == R_DENY);
  return 1;
}

/* --- resolution --- */
static span F_root, F_inter, F_root2, F_junk;

static int load_fixtures(void) {
  size_t n; uint8_t *b;
  if (!(b = slurp("root.der", &n))) return 0;
  F_root.p = b; F_root.n = n;
  if (!(b = slurp("inter.der", &n))) return 0;
  F_inter.p = b; F_inter.n = n;
  if (!(b = slurp("root2.der", &n))) return 0;
  F_root2.p = b; F_root2.n = n;
  F_junk.p = (const uint8_t *)"not a certificate"; F_junk.n = 17;
  return 1;
}

/* An entries built in code: up to 8 entries, each with at most one settings dict. */
typedef struct { entries es; entry e[8]; tsdict d[8]; } rcase;

static void rc_init(rcase *c) { memset(c, 0, sizeof *c); c->es.e = c->e; }

/* result < 0: an empty settings array; otherwise one dict with that numeric Result. */
static void rc_add(rcase *c, enum domain dom, span der, int result) {
  entry *e = &c->e[c->es.n]; tsdict *d = &c->d[c->es.n];
  span i, s, ser;
  e->dom = dom; e->der = der;
  e->der_parseable = der_cert_fields(der, &i, &s, &ser) == 0;
  if (result < 0) e->empty_array = 1;
  else {
    d->result_present = 1; d->result_numeric = 1; d->result = result;
    e->dicts = d; e->ndicts = 1;
  }
  c->es.n++;
}

/* A missing:<sha1> entry. */
static void rc_add_missing(rcase *c, enum domain dom, span of, int result) {
  entry *e = &c->e[c->es.n];
  span none; none.p = NULL; none.n = 0;
  rc_add(c, dom, none, result);
  e->der_parseable = 0;
  sha1(of.p, of.n, e->sha1); e->have_sha1 = 1;
}

static int has_deny(const resolved *r, const char *alg, span der) {
  uint8_t d[32]; char line[80]; int i, is256 = strcmp(alg, "sha256") == 0;
  if (is256) sha256(der.p, der.n, d); else sha1(der.p, der.n, d);
  strcpy(line, alg); strcat(line, " ");
  hex(d, is256 ? 32 : 20, line + strlen(line));
  for (i = 0; i < r->nd; i++) if (strcmp(r->deny[i], line) == 0) return 1;
  return 0;
}

static int denies_both(const resolved *r, span der) {
  return has_deny(r, "sha256", der) && has_deny(r, "sha1", der);
}

static int in_list(const span *l, int n, span der) {
  int i;
  for (i = 0; i < n; i++) if (l[i].n == der.n && memcmp(l[i].p, der.p, der.n) == 0) return 1;
  return 0;
}

/* A PEM bundle of up to four certificates, in a static buffer. */
static span bundle_of(span a, span b, span c) {
  static char t[16384]; size_t k = 0; span s;
  k += sprintf(t, "# a bundle\n");
  if (a.n) k += block(t + k, a.p, a.n, "\n");
  if (b.n) k += block(t + k, b.p, b.n, "\n");
  if (c.n) k += block(t + k, c.p, c.n, "\n");
  s.p = (const uint8_t *)t; s.n = k; return s;
}

static span NONE = { NULL, 0 };

static int sorted_unique(const resolved *r) {
  int i;
  for (i = 1; i < r->nd; i++) if (strcmp(r->deny[i - 1], r->deny[i]) >= 0) return 0;
  return 1;
}

static int t_user_definitive_beats_admin(void) {
  rcase c; resolved r;
  rc_init(&c);
  rc_add(&c, D_USER, F_root, R_TRUST_ROOT);
  rc_add(&c, D_ADMIN, F_root, R_DENY);
  CHECK(resolve(&c.es, bundle_of(F_root, NONE, NONE), 1, NULL, 0, 1, &r) == 0);
  CHECK(r.nd == 0);
  CHECK(r.nk == 1 && in_list(r.keychain, r.nk, F_root));
  CHECK(r.nb == 1 && in_list(r.bundle, r.nb, F_root));
  resolved_free(&r); return 1;
}

static int t_user_unspecified_falls_through(void) {
  rcase c; resolved r;
  rc_init(&c);
  rc_add(&c, D_USER, F_root, R_UNSPECIFIED);
  rc_add(&c, D_ADMIN, F_root, R_DENY);
  CHECK(resolve(&c.es, bundle_of(F_root, NONE, NONE), 1, NULL, 0, 1, &r) == 0);
  CHECK(r.nd == 2 && denies_both(&r, F_root));
  CHECK(r.nk == 0 && r.nb == 0);
  resolved_free(&r);
  /* an Invalid user result is not definitive either */
  rc_init(&c);
  rc_add(&c, D_USER, F_root, R_INVALID);
  rc_add(&c, D_ADMIN, F_root, R_DENY);
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 1, &r) == 0);
  CHECK(r.nd == 2 && denies_both(&r, F_root) && r.nk == 0);
  resolved_free(&r); return 1;
}

static int t_system_is_trustroot(void) {
  rcase c; resolved r;
  rc_init(&c);
  rc_add(&c, D_SYSTEM, F_root, -1);
  rc_add(&c, D_SYSTEM, F_inter, -1);      /* TrustRoot, but not self-signed */
  rc_add(&c, D_ADMIN, F_root, R_TRUST_ROOT); /* the same root again: anchored once */
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 1, &r) == 0);
  CHECK(r.nk == 1 && in_list(r.keychain, r.nk, F_root));
  CHECK(r.nd == 0 && r.nb == 0);
  resolved_free(&r); return 1;
}

static int t_trustroot_needs_selfsigned(void) {
  rcase c; resolved r;
  rc_init(&c);
  rc_add(&c, D_ADMIN, F_inter, R_TRUST_ROOT);
  rc_add(&c, D_USER, F_root, R_TRUST_ROOT);
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 1, &r) == 0);
  CHECK(r.nk == 1 && in_list(r.keychain, r.nk, F_root) && r.nd == 0);
  resolved_free(&r); return 1;
}

static int t_trustasroot_needs_not_selfsigned(void) {
  rcase c; resolved r;
  rc_init(&c);
  rc_add(&c, D_ADMIN, F_root, R_TRUST_AS_ROOT);
  rc_add(&c, D_USER, F_inter, R_TRUST_AS_ROOT);
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 1, &r) == 0);
  CHECK(r.nk == 1 && in_list(r.keychain, r.nk, F_inter));
  CHECK(r.nd == 0);
  resolved_free(&r); return 1;
}

static int t_deny_unparseable_by_sha256(void) {
  rcase c; resolved r;
  rc_init(&c);
  rc_add(&c, D_ADMIN, F_junk, R_DENY);
  CHECK(!c.e[0].der_parseable);
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 1, &r) == 0);
  CHECK(r.nd == 2 && has_deny(&r, "sha256", F_junk) && has_deny(&r, "sha1", F_junk));
  CHECK(r.nk == 0);
  resolved_free(&r);
  /* unparseable bytes never anchor */
  rc_init(&c);
  rc_add(&c, D_SYSTEM, F_junk, -1);
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 1, &r) == 0);
  CHECK(r.nk == 0 && r.nd == 0);
  resolved_free(&r); return 1;
}

static int t_deny_missing_by_sha1(void) {
  rcase c; resolved r;
  rc_init(&c);
  /* no entry has root's bytes: sha1 alone, which still removes root from the bundle */
  rc_add_missing(&c, D_USER, F_root, R_DENY);
  rc_add(&c, D_SYSTEM, F_root2, -1);
  CHECK(resolve(&c.es, bundle_of(F_root, F_root2, NONE), 1, NULL, 0, 1, &r) == 0);
  CHECK(r.nd == 1 && has_deny(&r, "sha1", F_root));
  CHECK(r.nk == 1 && in_list(r.keychain, r.nk, F_root2));
  CHECK(r.nb == 1 && in_list(r.bundle, r.nb, F_root2));
  resolved_free(&r); return 1;
}

static int t_deny_removes_from_both(void) {
  rcase c; resolved r;
  rc_init(&c);
  rc_add(&c, D_SYSTEM, F_root, -1);
  rc_add(&c, D_ADMIN, F_root, R_DENY);
  CHECK(resolve(&c.es, bundle_of(F_root, F_inter, NONE), 1, NULL, 0, 1, &r) == 0);
  CHECK(r.nd == 2 && denies_both(&r, F_root));
  CHECK(r.nk == 0);
  CHECK(r.nb == 1 && in_list(r.bundle, r.nb, F_inter));
  resolved_free(&r); return 1;
}

static int t_ca_deny_adds(void) {
  rcase c; resolved r; span ca[1];
  rc_init(&c);
  rc_add(&c, D_ADMIN, F_inter, R_TRUST_AS_ROOT);
  ca[0] = F_inter;
  CHECK(resolve(&c.es, bundle_of(F_root, F_inter, NONE), 1, ca, 1, 1, &r) == 0);
  CHECK(r.nd == 2 && denies_both(&r, F_inter));
  CHECK(r.nk == 0);
  CHECK(r.nb == 1 && in_list(r.bundle, r.nb, F_root));
  resolved_free(&r); return 1;
}

static int t_same_subject_only_denied_dropped(void) {
  rcase c; resolved r;
  rc_init(&c);
  rc_add(&c, D_SYSTEM, F_root, -1);
  rc_add(&c, D_SYSTEM, F_root2, -1);
  rc_add(&c, D_ADMIN, F_root2, R_DENY);
  CHECK(resolve(&c.es, bundle_of(F_root, F_root2, NONE), 1, NULL, 0, 1, &r) == 0);
  CHECK(r.nd == 2 && denies_both(&r, F_root2));
  CHECK(r.nk == 1 && in_list(r.keychain, r.nk, F_root));
  CHECK(r.nb == 1 && in_list(r.bundle, r.nb, F_root));
  resolved_free(&r); return 1;
}

static int t_domain_fails_keeps_others(void) {
  rcase c; resolved r;
  rc_init(&c);
  rc_add(&c, D_SYSTEM, F_root, -1);
  rc_add(&c, D_ADMIN, F_root, R_DENY);
  rc_add(&c, D_USER, F_inter, R_TRUST_AS_ROOT);
  c.es.domain_fails[D_ADMIN] = 1;
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 1, &r) == 0);
  CHECK(r.nd == 0);
  CHECK(r.nk == 2 && in_list(r.keychain, r.nk, F_root) && in_list(r.keychain, r.nk, F_inter));
  resolved_free(&r);
  c.es.domain_fails[D_ADMIN] = 0; c.es.domain_fails[D_SYSTEM] = 1;
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 1, &r) == 0);
  CHECK(r.nd == 2 && denies_both(&r, F_root));
  CHECK(r.nk == 1 && in_list(r.keychain, r.nk, F_inter));
  resolved_free(&r); return 1;
}

static int t_system_output_ignores_user(void) {
  rcase c; resolved r;
  rc_init(&c);
  rc_add(&c, D_SYSTEM, F_root, -1);
  rc_add(&c, D_USER, F_root, R_DENY);
  rc_add(&c, D_USER, F_inter, R_TRUST_AS_ROOT);
  CHECK(resolve(&c.es, bundle_of(F_root, NONE, NONE), 1, NULL, 0, 0, &r) == 0);
  CHECK(r.nd == 0);
  CHECK(r.nk == 1 && in_list(r.keychain, r.nk, F_root));
  CHECK(r.nb == 1);
  resolved_free(&r);
  CHECK(resolve(&c.es, bundle_of(F_root, NONE, NONE), 1, NULL, 0, 1, &r) == 0);
  CHECK(r.nd == 2 && denies_both(&r, F_root));
  CHECK(r.nk == 1 && in_list(r.keychain, r.nk, F_inter));
  CHECK(r.nb == 0);
  resolved_free(&r); return 1;
}

static int t_deny_has_both_hashes(void) {
  rcase c; resolved r; span ca[2]; int i;
  rc_init(&c);
  rc_add(&c, D_ADMIN, F_root, R_DENY);
  rc_add(&c, D_USER, F_inter, R_DENY);
  rc_add(&c, D_ADMIN, F_junk, R_DENY);
  ca[0] = F_root; ca[1] = F_root2;          /* root twice over: no duplicate lines */
  CHECK(resolve(&c.es, NONE, 1, ca, 2, 1, &r) == 0);
  CHECK(r.nd == 8);
  CHECK(denies_both(&r, F_root) && denies_both(&r, F_inter));
  CHECK(denies_both(&r, F_root2) && denies_both(&r, F_junk));
  CHECK(sorted_unique(&r));
  for (i = 0; i < r.nd; i++) {
    size_t L = strlen(r.deny[i]), j, h0 = strncmp(r.deny[i], "sha256 ", 7) == 0 ? 7 : 5;
    CHECK(h0 == 7 ? L == 7 + 64 : (strncmp(r.deny[i], "sha1 ", 5) == 0 && L == 5 + 40));
    for (j = h0; j < L; j++) CHECK(strchr("0123456789abcdef", r.deny[i][j]));
  }
  resolved_free(&r); return 1;
}

static int t_bad_bundle_empty(void) {
  rcase c; resolved r;
  rc_init(&c);
  rc_add(&c, D_ADMIN, F_inter, R_DENY);
  CHECK(resolve(&c.es, bundle_of(F_root, NONE, NONE), 0, NULL, 0, 1, &r) == 0);
  CHECK(r.nb == 0 && r.nd == 2);
  resolved_free(&r); return 1;
}

/* Within one domain the first definitive result decides (openssl-35's kcu_definitive scan). */
static int t_dup_entries_first_definitive(void) {
  rcase c; resolved r;
  rc_init(&c);
  rc_add(&c, D_USER, F_root, R_UNSPECIFIED);
  rc_add(&c, D_USER, F_root, R_DENY);
  rc_add(&c, D_ADMIN, F_root, R_TRUST_ROOT);
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 1, &r) == 0);
  CHECK(r.nd == 2 && denies_both(&r, F_root) && r.nk == 0);
  resolved_free(&r);
  /* the same within admin, under a non-definitive user */
  rc_init(&c);
  rc_add(&c, D_USER, F_root, R_INVALID);
  rc_add(&c, D_ADMIN, F_root, R_UNSPECIFIED);
  rc_add(&c, D_ADMIN, F_root, R_TRUST_ROOT);
  rc_add(&c, D_ADMIN, F_root, R_DENY);
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 1, &r) == 0);
  CHECK(r.nd == 0 && r.nk == 1 && in_list(r.keychain, r.nk, F_root));
  resolved_free(&r); return 1;
}

/* A missing: user entry joins the admin entry by SHA-1. The user's TrustRoot wins: no deny, and
 * the root anchors from the admin entry's bytes (the missing: entry has none of its own). */
static int t_missing_user_trustroot_over_admin_deny(void) {
  rcase c; resolved r;
  rc_init(&c);
  rc_add_missing(&c, D_USER, F_root, R_TRUST_ROOT);
  rc_add(&c, D_ADMIN, F_root, R_DENY);
  CHECK(resolve(&c.es, bundle_of(F_root, NONE, NONE), 1, NULL, 0, 1, &r) == 0);
  CHECK(r.nd == 0);
  CHECK(r.nk == 1 && in_list(r.keychain, r.nk, F_root));
  CHECK(r.nb == 1);
  resolved_free(&r); return 1;
}

/* The mirror: the user's Deny wins and nothing anchors. A denied certificate that any entry has
 * bytes for gets both lines, so the admin entry's bytes give sha256 as well as sha1. */
static int t_missing_user_deny_over_admin_trustroot(void) {
  rcase c; resolved r;
  rc_init(&c);
  rc_add_missing(&c, D_USER, F_root, R_DENY);
  rc_add(&c, D_ADMIN, F_root, R_TRUST_ROOT);
  CHECK(resolve(&c.es, bundle_of(F_root, NONE, NONE), 1, NULL, 0, 1, &r) == 0);
  CHECK(r.nd == 2 && denies_both(&r, F_root));
  CHECK(r.nk == 0 && r.nb == 0);
  resolved_free(&r);
  /* the bytes may come from a system entry, which never denies by itself */
  rc_init(&c);
  rc_add_missing(&c, D_USER, F_root, R_DENY);
  rc_add(&c, D_SYSTEM, F_root, -1);
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 1, &r) == 0);
  CHECK(r.nd == 2 && denies_both(&r, F_root));
  CHECK(r.nk == 0);
  resolved_free(&r); return 1;
}

/* "A system-domain entry is TrustRoot": its dicts are not consulted. */
static int t_system_deny_dict_still_trustroot(void) {
  rcase c; resolved r;
  rc_init(&c);
  rc_add(&c, D_SYSTEM, F_root, R_DENY);
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 1, &r) == 0);
  CHECK(r.nd == 0 && r.nk == 1 && in_list(r.keychain, r.nk, F_root));
  resolved_free(&r); return 1;
}

/* --- entries built in memory (the Security.framework reader's path) --- */
static int t_entries_add_in_memory(void) {
  entries es; entry *e; tsdict *d; uint8_t buf[2048];
  memset(&es, 0, sizeof es);
  CHECK(F_root.n <= sizeof buf);
  memcpy(buf, F_root.p, F_root.n);
  CHECK((e = entries_add_der(&es, D_ADMIN, buf, F_root.n)) != NULL);
  memset(buf, 0, sizeof buf);            /* the entry owns a copy */
  CHECK(es.n == 1 && e == &es.e[0] && e->dom == D_ADMIN);
  CHECK(e->der.n == F_root.n && memcmp(e->der.p, F_root.p, F_root.n) == 0);
  CHECK(e->der_parseable == 1 && !e->have_sha1 && e->ndicts == 0 && !e->empty_array);
  CHECK((d = entry_add_dict(e)) != NULL && e->ndicts == 1 && d == &e->dicts[0]);
  CHECK(!d->policy_present && !d->has_policystring && !d->result_present);
  d->result_present = 1; d->result_numeric = 1; d->result = R_DENY;
  CHECK((d = entry_add_dict(e)) != NULL && e->ndicts == 2 && !d->result_present);
  CHECK(tsdicts_ssl_result(&es.e[0]) == R_DENY);
  CHECK((e = entries_add_der(&es, D_SYSTEM, F_junk.p, F_junk.n)) != NULL);
  CHECK(es.n == 2 && e->dom == D_SYSTEM && e->der_parseable == 0 && e->der.n == F_junk.n);
  CHECK(es.e[0].ndicts == 2 && es.e[0].dicts[0].result == R_DENY);   /* survives the realloc */
  entries_free(&es);
  CHECK(es.n == 0 && es.e == NULL);
  return 1;
}

/* A certificate whose settings fail to read: no dicts, not an empty array. */
static int t_unread_settings_unspecified(void) {
  entries es; entry *e;
  memset(&es, 0, sizeof es);
  CHECK((e = entries_add_der(&es, D_ADMIN, F_root.p, F_root.n)) != NULL);
  CHECK(tsdicts_ssl_result(e) == R_UNSPECIFIED);
  e->empty_array = 1;
  CHECK(tsdicts_ssl_result(e) == R_TRUST_ROOT);
  entries_free(&es);
  return 1;
}

/* --- write --- */
static int t_remove_uid_removes_dir(void) {
  const char *t = getenv("TMPDIR"); char root[1024], p[1200], cmd[1300]; resolved r; int ok;
  struct stat st;
  memset(&r, 0, sizeof r);
  snprintf(root, sizeof root, "%s/wr.XXXXXX", t && *t ? t : "/tmp");
  CHECK(mkdtemp(root) != NULL);
  ok = write_build(root, "uid/501", &r, "") == 0 && write_build(root, "uid/501", &r, "") == 0
    && write_build(root, "uid/502", &r, "") == 0;
  snprintf(p, sizeof p, "%s/uid/501/current", root);
  ok = ok && lstat(p, &st) == 0;
  ok = ok && remove_uid(root, 501) == 0;
  snprintf(p, sizeof p, "%s/uid/501", root);
  ok = ok && lstat(p, &st) != 0;
  snprintf(p, sizeof p, "%s/uid/502/current/format", root);
  ok = ok && stat(p, &st) == 0;
  ok = ok && remove_uid(root, 503) == 0;   /* no such dir: nothing to do */
  snprintf(cmd, sizeof cmd, "rm -rf '%s'", root);
  if (system(cmd)) {}
  return ok;
}

#define RUN(name) do { if (t_##name()) printf("ok %s\n", #name); else { printf("not ok %s\n", #name); failures++; } } while (0)

int main(int argc, char **argv) {
  if (argc != 2) { fprintf(stderr, "usage: unit FIXTURE_DIR\n"); return 2; }
  fixdir = argv[1];
  RUN(sha_vectors);
  RUN(der_fields_selfsigned);
  RUN(der_fields_intermediate);
  RUN(der_garbage);
  RUN(pem_crlf_and_trailer);
  if (!setup_case()) { fprintf(stderr, "cannot set up case dir\n"); teardown_case(); return 2; }
  RUN(parse_minimal);
  RUN(parse_empty_array);
  RUN(parse_missing_and_unparseable);
  RUN(parse_domain_fails);
  RUN(parse_rejects_unknown_key);
  RUN(ssl_result_rules);
  teardown_case();
  if (!load_fixtures()) { fprintf(stderr, "cannot load fixtures\n"); return 2; }
  RUN(user_definitive_beats_admin);
  RUN(user_unspecified_falls_through);
  RUN(system_is_trustroot);
  RUN(trustroot_needs_selfsigned);
  RUN(trustasroot_needs_not_selfsigned);
  RUN(deny_unparseable_by_sha256);
  RUN(deny_missing_by_sha1);
  RUN(deny_removes_from_both);
  RUN(ca_deny_adds);
  RUN(same_subject_only_denied_dropped);
  RUN(domain_fails_keeps_others);
  RUN(system_output_ignores_user);
  RUN(deny_has_both_hashes);
  RUN(bad_bundle_empty);
  RUN(dup_entries_first_definitive);
  RUN(missing_user_trustroot_over_admin_deny);
  RUN(missing_user_deny_over_admin_trustroot);
  RUN(system_deny_dict_still_trustroot);
  RUN(entries_add_in_memory);
  RUN(unread_settings_unspecified);
  RUN(remove_uid_removes_dir);
  return failures ? 1 : 0;
}
