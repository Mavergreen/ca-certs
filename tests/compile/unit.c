#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
/* Unit tests for the portable core of ca-certs-compile. Usage: unit FIXTURE_DIR */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "../../src/compile/sha.h"
#include "../../src/compile/der.h"
#include "../../src/compile/pem.h"
#include "../../src/compile/entries.h"
#include "../../src/compile/resolve.h"
#include "../../src/compile/write.h"
#include "../../src/compile/plist_xml.h"
#include "../../src/compile/tsplist.h"
#include "../../src/compile/userplist.h"
#include "../../src/compile/standalone.h"
#include <fcntl.h>
#include <signal.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>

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

/* The DER walker refuses every malformed shape: each proper prefix of a valid certificate, a
 * length longer than the input, the indefinite form, and trailing bytes. */
static int t_der_rejects_malformed(void) {
  size_t n, k; uint8_t *b = slurp("root.der", &n), *t; span c, i, s, ser;
  static const uint8_t huge[] = { 0x30, 0x84, 0xff, 0xff, 0xff, 0xff };
  static const uint8_t indef[] = { 0x30, 0x80, 0x00, 0x00 };
  CHECK(b);
  for (k = 0; k < n; k++) {
    c.p = b; c.n = k;
    if (der_cert_fields(c, &i, &s, &ser) != -1) { fprintf(stderr, "prefix %lu accepted\n", (unsigned long)k); free(b); return 0; }
  }
  c.p = b; c.n = n;
  CHECK(der_cert_fields(c, &i, &s, &ser) == 0);
  c.p = huge; c.n = sizeof huge;
  CHECK(der_cert_fields(c, &i, &s, &ser) == -1);
  c.p = indef; c.n = sizeof indef;
  CHECK(der_cert_fields(c, &i, &s, &ser) == -1);
  CHECK((t = malloc(n + 1)) != NULL);
  memcpy(t, b, n); t[n] = 0;
  c.p = t; c.n = n + 1;
  CHECK(der_cert_fields(c, &i, &s, &ser) == -1);
  free(t); free(b);
  return 1;
}

/* DER (X.690 10.1) has one length encoding: the short form below 128, and otherwise the long
 * form in as few bytes as hold it. root.der starts 30 82 03 45 30 82 02 2d a0 03 02 01 02. */
static int t_der_rejects_nonminimal_length(void) {
  size_t n; uint8_t *b = slurp("root.der", &n), *t; span c, i, s, ser;
  CHECK(b && n == 0x345 + 4 && b[0] == 0x30 && b[1] == 0x82 && b[4] == 0x30 && b[8] == 0xa0 && b[9] == 0x03);
  CHECK((t = malloc(n + 1)) != NULL);
  /* the outer length with a leading zero byte: 30 83 00 03 45 */
  t[0] = 0x30; t[1] = 0x83; t[2] = 0x00; memcpy(t + 3, b + 2, n - 2);
  c.p = t; c.n = n + 1;
  CHECK(der_cert_fields(c, &i, &s, &ser) == -1);
  /* the version's length, 3, in the long form: a0 81 03, its enclosing lengths one more */
  memcpy(t, b, 8); t[8] = 0xa0; t[9] = 0x81; memcpy(t + 10, b + 9, n - 9);
  t[3] = 0x46; t[7] = 0x2e;
  c.p = t; c.n = n + 1;
  CHECK(der_cert_fields(c, &i, &s, &ser) == -1);
  /* the same bytes with the version minimal again parse: only the encoding was at fault */
  c.p = b; c.n = n;
  CHECK(der_cert_fields(c, &i, &s, &ser) == 0);
  free(t); free(b);
  return 1;
}

/* A Name of one RDN holding one commonName of the given string tag, into o; its length. */
static size_t cn_name(uint8_t *o, uint8_t tag, const char *v, size_t vn) {
  o[0] = 0x30; o[1] = (uint8_t)(vn + 11);
  o[2] = 0x31; o[3] = (uint8_t)(vn + 9);
  o[4] = 0x30; o[5] = (uint8_t)(vn + 7);
  o[6] = 0x06; o[7] = 0x03; o[8] = 0x55; o[9] = 0x04; o[10] = 0x03;
  o[11] = tag; o[12] = (uint8_t)vn; memcpy(o + 13, v, vn);
  return vn + 13;
}
static int names_eq(uint8_t ta, const char *a, size_t an, uint8_t tb, const char *b, size_t bn) {
  uint8_t x[128], y[128]; span sa, sb;
  sa.p = x; sa.n = cn_name(x, ta, a, an); sb.p = y; sb.n = cn_name(y, tb, b, bn);
  return der_names_equal_normalized(sa, sb);
}
#define NEQ(ta, a, tb, b) names_eq(ta, a, sizeof a - 1, tb, b, sizeof b - 1)

/* Apple's isRootCert (TPCertInfo.cpp's names match, on the CL's normalized names: clNameUtils.cpp
 * CL_normalizeX509NameNSS): a PrintableString value is compared upper-cased, its leading and
 * trailing whitespace (and trailing NULs) gone and each run of whitespace cut to its first
 * character; any other string type, and everything else, byte for byte. */
static int t_is_root_cert_normalizes(void) {
  size_t n; uint8_t *b = slurp("root.der", &n); span c;
  CHECK(NEQ(0x13, "  Fixture   Root ", 0x13, "FIXTURE ROOT") == 1);
  CHECK(NEQ(0x13, "A\t\t B", 0x13, "a\tb") == 1);
  CHECK(NEQ(0x13, "A\tB", 0x13, "A B") == 0);
  CHECK(NEQ(0x13, "ABC\0\0", 0x13, "abc") == 1);
  CHECK(NEQ(0x0c, "Fixture Root", 0x0c, "FIXTURE ROOT") == 0);
  CHECK(NEQ(0x0c, "Fixture Root", 0x0c, "Fixture Root") == 1);
  CHECK(NEQ(0x13, "Fixture Root", 0x0c, "Fixture Root") == 0);
  CHECK(NEQ(0x13, "Fixture Root", 0x13, "Fixture Roots") == 0);
  /* root.der's names are UTF8Strings, the tags of their values at 61 (O) and 87 (CN) in the
   * issuer, 146 and 172 in the subject: with the subject's CN upper-cased, they no longer
   * match ... */
  CHECK(b && n == 841 && b[61] == 0x0c && b[87] == 0x0c && b[146] == 0x0c && b[172] == 0x0c
        && memcmp(b + 174, "Fixture Root", 12) == 0);
  c.p = b; c.n = n;
  CHECK(der_is_root_cert(c) == 1 && der_self_signed(c) == 1);
  memcpy(b + 174, "FIXTURE ROOT", 12);
  CHECK(der_is_root_cert(c) == 0 && der_self_signed(c) == 0);
  /* ... unless they are PrintableStrings, which Apple compares case aside; the raw bytes still
   * differ, so the spec's self-signed test (issuer bytes equal subject bytes) still says no */
  b[61] = b[87] = b[146] = b[172] = 0x13;
  CHECK(der_is_root_cert(c) == 1 && der_self_signed(c) == 0);
  c.n = 10;
  CHECK(der_is_root_cert(c) == -1);
  free(b);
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
  /* a truncated block (no END) is -1: the END line and its CRLF cut off */
  k = block(t, a, an, "\r\n"); k -= strlen("-----END CERTIFICATE-----\r\n"); s.n = k;
  CHECK(pem_each_cert(s, count_cb, &c) == -1);
  /* bad base64 is -1 */
  k = sprintf(t, "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n"); s.n = k;
  CHECK(pem_each_cert(s, count_cb, &c) == -1);
  /* non-whitespace trailing a block's data on the END line's predecessor: junk after the padding */
  k = sprintf(t, "-----BEGIN CERTIFICATE-----\nAAAA=AAAA\n-----END CERTIFICATE-----\n"); s.n = k;
  CHECK(pem_each_cert(s, count_cb, &c) == -1);
  free(t); free(a); free(b); return 1;
}

static int stop_cb(span der, void *ctx) { (void)der; ++*(int *)ctx; return 1; }

/* A callback's nonzero return stops the walk at that block and gives -1; a block with nothing
 * between BEGIN and END is -1 too, as pem.h says. */
static int t_pem_callback_stop_and_empty_block(void) {
  size_t an, k = 0; uint8_t *a = slurp("root.der", &an); char *t; span s; int calls = 0; struct cnt c;
  CHECK(a);
  CHECK((t = malloc(an * 4 + 256)) != NULL);
  k += block(t + k, a, an, "\n");
  k += block(t + k, a, an, "\n");
  s.p = (uint8_t *)t; s.n = k;
  CHECK(pem_each_cert(s, stop_cb, &calls) == -1);
  CHECK(calls == 1);
  k = sprintf(t, "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n"); s.n = k;
  c.n = 0;
  CHECK(pem_each_cert(s, count_cb, &c) == -1 && c.n == 0);
  k = sprintf(t, "-----BEGIN CERTIFICATE-----\n  \r\n-----END CERTIFICATE-----\n"); s.n = k;
  CHECK(pem_each_cert(s, count_cb, &c) == -1 && c.n == 0);
  free(t); free(a); return 1;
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

/* the shared runner (trust-cases/run-compiler-table.sh) names every certificate by its
 * absolute path, unparseable: ones too; a relative path other than certs/... is still refused */
static int t_parse_absolute_cert_paths(void) {
  entries e; char err[200], text[3000]; size_t n; uint8_t *b = slurp("root.der", &n);
  CHECK(b);
  snprintf(text, sizeof text, "entry=admin %s/certs/root.der []\nentry=user unparseable:%s/junk.bin result:Deny\n",
           casedir, casedir);
  CHECK(parse_text(text, &e, err, sizeof err) == 0);
  CHECK(e.n == 2);
  CHECK(e.e[0].der.n == n && memcmp(e.e[0].der.p, b, n) == 0 && e.e[0].der_parseable == 1);
  CHECK(e.e[1].der.n == 17 && e.e[1].der_parseable == 0);
  entries_free(&e);
  CHECK(parse_text("entry=admin root.der []\n", &e, err, sizeof err) == -1);
  entries_free(&e);
  free(b); return 1;
}

/* AllowedError is an SInt32 and is negative in practice (CSSMERR_TP_CERT_EXPIRED is
 * -2147409654); keyusage:/allowederror: take a sign, and are still ignored (trust-cases 013) */
static int t_parse_signed_allowederror(void) {
  entries e; char err[200];
  CHECK(parse_text("entry=admin certs/root.der policy:ssl,keyusage:4,allowederror:-2147409654,result:TrustRoot\n",
                   &e, err, sizeof err) == 0);
  CHECK(e.n == 1 && tsdicts_ssl_result(&e.e[0]) == R_TRUST_ROOT);
  entries_free(&e);
  CHECK(parse_text("entry=admin certs/root.der allowederror:-,result:TrustRoot\n", &e, err, sizeof err) == -1);
  entries_free(&e);
  CHECK(parse_text("entry=admin certs/root.der keyusage:4x,result:TrustRoot\n", &e, err, sizeof err) == -1);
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

/* entries_parse_file on raw bytes (NULs included), as entries.txt in casedir */
static int parse_bytes(const char *b, size_t n, entries *e, char *err, size_t el) {
  char path[1100];
  if (!put("entries.txt", b, n)) return -2;
  snprintf(path, sizeof path, "%s/entries.txt", casedir);
  return entries_parse_file(path, casedir, e, err, el);
}

/* Tabs separate fields as spaces do, and CRLF ends a line as LF does. */
static int t_parse_tabs_and_crlf(void) {
  entries e; char err[200];
  CHECK(parse_text("entry=admin\tcerts/root.der\tpolicy:ssl,result:Deny\r\n\t entry=user certs/inter.der []\r\n# c\r\n\r\n",
                   &e, err, sizeof err) == 0);
  CHECK(e.n == 2 && e.e[0].dom == D_ADMIN && e.e[0].ndicts == 1 && e.e[0].dicts[0].result == R_DENY);
  CHECK(e.e[1].dom == D_USER && e.e[1].empty_array);
  entries_free(&e); return 1;
}

/* A bad entry after good ones, its own first dict parsed: -1 naming its line, the good entries
 * kept and freeable, the bad one's dicts not leaked into them. */
static int t_parse_failure_after_dicts(void) {
  entries e; char err[200];
  CHECK(parse_text("entry=admin certs/root.der policy:ssl,result:Deny;result:TrustRoot\n"
                   "entry=user certs/inter.der result:Deny;colour:red\n", &e, err, sizeof err) == -1);
  CHECK(strstr(err, "line 2") != NULL);
  CHECK(e.n == 1 && e.e[0].ndicts == 2);
  entries_free(&e); return 1;
}

/* A line holds at most 8191 bytes, its newline aside, last line or not; a NUL byte anywhere
 * makes the file bad rather than ending the line early. */
static int t_parse_line_limits(void) {
  entries e; char err[200], *b; const char *head = "entry=admin certs/root.der policystring:", *tail = ",result:Deny";
  size_t hl = strlen(head), tl = strlen(tail), pad = 8191 - hl - tl;
  CHECK((b = malloc(8192 + 64)) != NULL);
  memcpy(b, head, hl); memset(b + hl, 'x', pad); memcpy(b + hl + pad, tail, tl);
  CHECK(parse_bytes(b, 8191, &e, err, sizeof err) == 0);
  CHECK(e.n == 1);
  entries_free(&e);
  b[8191] = '\n';
  CHECK(parse_bytes(b, 8192, &e, err, sizeof err) == 0);
  CHECK(e.n == 1);
  entries_free(&e);
  memmove(b + 1, b, 8192); b[0] = ' ';
  CHECK(parse_bytes(b, 8193, &e, err, sizeof err) == -1);
  CHECK(strstr(err, "line 1") != NULL && strstr(err, "too long") != NULL);
  entries_free(&e);
  CHECK(parse_bytes(b, 8192, &e, err, sizeof err) == -1);
  entries_free(&e);
  free(b);
  CHECK(parse_bytes("entry=admin certs/root.der result:Deny\0junk\n", 44, &e, err, sizeof err) == -1);
  CHECK(strstr(err, "line 1") != NULL && strstr(err, "NUL") != NULL);
  entries_free(&e);
  CHECK(parse_bytes("# a comment\0\nentry=admin certs/root.der []\n", 43, &e, err, sizeof err) == -1);
  entries_free(&e);
  return 1;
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
  /* the seam's bogus is a Result 0 within the record: a later applicable setting replaces it,
   * as TrustSettings.cpp:726-742 has it */
  CHECK(ssl_of("result:bogus;result:Deny") == R_DENY);
  CHECK(ssl_of("result:bogus;policy:other,result:Deny") == R_INVALID);
  CHECK(ssl_of("result:Unspecified;result:bogus") == R_INVALID);
  CHECK(ssl_of("result:bogus;result:Unspecified") == R_UNSPECIFIED);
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
  uint8_t d[32]; char line[80]; int i, is256 = strcmp(alg, "sha256") == 0, istbs = strcmp(alg, "tbs-sha256") == 0;
  span tbs;
  if (istbs) { if (der_tbs(der, &tbs) != 0) return 0; sha256(tbs.p, tbs.n, d); is256 = 1; }
  else if (is256) sha256(der.p, der.n, d); else sha1(der.p, der.n, d);
  strcpy(line, alg); strcat(line, " ");
  hex(d, is256 ? 32 : 20, line + strlen(line));
  for (i = 0; i < r->nd; i++) if (strcmp(r->deny[i], line) == 0) return 1;
  return 0;
}

/* Format 2: a certificate is denied by its SHA-256 and SHA-1 lines, and by its tbs-SHA-256 line
 * when its bytes hold a tbsCertificate (junk holds none). */
static int denies_both(const resolved *r, span der) {
  span tbs;
  return has_deny(r, "sha256", der) && has_deny(r, "sha1", der)
         && (der_tbs(der, &tbs) != 0 || has_deny(r, "tbs-sha256", der));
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
  CHECK(r.nd == 3 && denies_both(&r, F_root));
  CHECK(r.nk == 0 && r.nb == 0);
  resolved_free(&r);
  /* an applicable Invalid user result ends the search, and 10.9 trusts the certificate: the admin
   * Deny is never reached (see t_invalid_record_anchors) */
  rc_init(&c);
  rc_add(&c, D_USER, F_root, R_INVALID);
  rc_add(&c, D_ADMIN, F_root, R_DENY);
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 1, &r) == 0);
  CHECK(r.nd == 0 && r.nk == 1 && in_list(r.keychain, r.nk, F_root));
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

/* A TrustRoot setting anchors any certificate, self-signed or not (TPCertInfo.cpp:1562-1565). */
static int t_trustroot_anchors_any(void) {
  rcase c; resolved r;
  rc_init(&c);
  rc_add(&c, D_ADMIN, F_inter, R_TRUST_ROOT);
  rc_add(&c, D_USER, F_root, R_TRUST_ROOT);
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 1, &r) == 0);
  CHECK(r.nk == 2 && in_list(r.keychain, r.nk, F_root) && in_list(r.keychain, r.nk, F_inter) && r.nd == 0);
  resolved_free(&r); return 1;
}

/* 10.9's TP ends the chain at a certificate its trust settings trust, TrustRoot or TrustAsRoot
 * alike, and never asks whether it is self-signed (TPCertInfo.cpp:1555-1588): both anchor. */
static int t_trustasroot_anchors_either(void) {
  rcase c; resolved r;
  rc_init(&c);
  rc_add(&c, D_ADMIN, F_root, R_TRUST_AS_ROOT);
  rc_add(&c, D_USER, F_inter, R_TRUST_AS_ROOT);
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 1, &r) == 0);
  CHECK(r.nk == 2 && in_list(r.keychain, r.nk, F_inter) && in_list(r.keychain, r.nk, F_root));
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
  CHECK(r.nd == 3 && denies_both(&r, F_root));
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
  CHECK(r.nd == 3 && denies_both(&r, F_inter));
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
  CHECK(r.nd == 3 && denies_both(&r, F_root2));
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
  CHECK(r.nd == 3 && denies_both(&r, F_root));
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
  CHECK(r.nd == 3 && denies_both(&r, F_root));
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
  CHECK(r.nd == 11);   /* three lines for each parseable certificate, two for the junk */
  CHECK(denies_both(&r, F_root) && denies_both(&r, F_inter));
  CHECK(denies_both(&r, F_root2) && denies_both(&r, F_junk));
  CHECK(sorted_unique(&r));
  for (i = 0; i < r.nd; i++) {
    size_t L = strlen(r.deny[i]), j,
           h0 = strncmp(r.deny[i], "tbs-sha256 ", 11) == 0 ? 11 : strncmp(r.deny[i], "sha256 ", 7) == 0 ? 7 : 5;
    CHECK(h0 == 5 ? (strncmp(r.deny[i], "sha1 ", 5) == 0 && L == 5 + 40) : L == h0 + 64);
    for (j = h0; j < L; j++) CHECK(strchr("0123456789abcdef", r.deny[i][j]));
  }
  resolved_free(&r); return 1;
}

static int t_bad_bundle_empty(void) {
  rcase c; resolved r;
  rc_init(&c);
  rc_add(&c, D_ADMIN, F_inter, R_DENY);
  CHECK(resolve(&c.es, bundle_of(F_root, NONE, NONE), 0, NULL, 0, 1, &r) == 0);
  CHECK(r.nb == 0 && r.nd == 3);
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
  CHECK(r.nd == 3 && denies_both(&r, F_root) && r.nk == 0);
  resolved_free(&r);
  /* the same within admin, under a non-definitive user */
  rc_init(&c);
  rc_add(&c, D_USER, F_root, R_UNSPECIFIED);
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
  CHECK(r.nd == 3 && denies_both(&r, F_root));
  CHECK(r.nk == 0 && r.nb == 0);
  resolved_free(&r);
  /* the bytes may come from a system entry, which never denies by itself */
  rc_init(&c);
  rc_add_missing(&c, D_USER, F_root, R_DENY);
  rc_add(&c, D_SYSTEM, F_root, -1);
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 1, &r) == 0);
  CHECK(r.nd == 3 && denies_both(&r, F_root));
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

/* --- resolution rules: system records, the default-root record, Result range --- */

/* A default-root record (kSecTrustRecordDefaultRootCert) in dom: no bytes, no fingerprint. */
static void rc_add_default(rcase *c, enum domain dom, int result) {
  entry *e = &c->e[c->es.n];
  rc_add(c, dom, NONE, result);
  e->der_parseable = 0;
  e->default_root = 1;
}

/* A candidate with no record anywhere (a keychain cert). */
static void rc_add_cand(rcase *c, span der) {
  entry *e = &c->e[c->es.n];
  rc_add(c, D_CAND, der, 0);
  e->dicts = NULL; e->ndicts = 0;
}

/* System records (I1): a third domain below admin, above the root store's TrustRoot. */
static int t_system_record_rules(void) {
  rcase c; resolved r;
  /* a system Deny on a root-store root denies it */
  rc_init(&c);
  rc_add(&c, D_SYSTEM, F_root, -1);
  rc_add(&c, D_SYSREC, F_root, R_DENY);
  CHECK(resolve(&c.es, bundle_of(F_root, F_root2, NONE), 1, NULL, 0, 0, &r) == 0);
  CHECK(r.nd == 3 && denies_both(&r, F_root));
  CHECK(r.nk == 0 && r.nb == 1 && in_list(r.bundle, r.nb, F_root2));
  resolved_free(&r);
  /* an admin TrustRoot decides first */
  rc_add(&c, D_ADMIN, F_root, R_TRUST_ROOT);
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 0, &r) == 0);
  CHECK(r.nd == 0 && r.nk == 1 && in_list(r.keychain, r.nk, F_root));
  resolved_free(&r);
  /* an admin Unspecified passes to the system record */
  c.d[2].result = R_UNSPECIFIED;
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 0, &r) == 0);
  CHECK(r.nd == 3 && denies_both(&r, F_root) && r.nk == 0);
  resolved_free(&r);
  /* a user TrustRoot decides first, in a uid output only */
  rc_init(&c);
  rc_add(&c, D_SYSTEM, F_root, -1);
  rc_add(&c, D_SYSREC, F_root, R_DENY);
  rc_add(&c, D_USER, F_root, R_TRUST_ROOT);
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 0, &r) == 0);
  CHECK(r.nd == 3 && r.nk == 0);
  resolved_free(&r);
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 1, &r) == 0);
  CHECK(r.nd == 0 && r.nk == 1);
  resolved_free(&r);
  /* a system Deny with no bytes: sha1 alone, which drops the bundle copy */
  rc_init(&c);
  rc_add_missing(&c, D_SYSREC, F_root2, R_DENY);
  CHECK(resolve(&c.es, bundle_of(F_root2, NONE, NONE), 1, NULL, 0, 0, &r) == 0);
  CHECK(r.nd == 1 && has_deny(&r, "sha1", F_root2) && r.nb == 0);
  resolved_free(&r);
  /* a system Unspecified leaves the root store's TrustRoot */
  rc_init(&c);
  rc_add(&c, D_SYSTEM, F_root, -1);
  rc_add(&c, D_SYSREC, F_root, R_UNSPECIFIED);
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 0, &r) == 0);
  CHECK(r.nd == 0 && r.nk == 1);
  resolved_free(&r);
  /* a system TrustRoot record anchors a self-signed cert outside the root store */
  rc_init(&c);
  rc_add(&c, D_SYSREC, F_root, R_TRUST_ROOT);
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 0, &r) == 0);
  CHECK(r.nd == 0 && r.nk == 1 && in_list(r.keychain, r.nk, F_root));
  resolved_free(&r);
  /* a failed system domain leaves the root store */
  rc_init(&c);
  rc_add(&c, D_SYSTEM, F_root, -1);
  rc_add(&c, D_SYSREC, F_root, R_DENY);
  c.es.domain_fails[D_SYSREC] = 1;
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 0, &r) == 0);
  CHECK(r.nd == 0 && r.nk == 1);
  resolved_free(&r);
  return 1;
}

/* The default-root record (I2, TrustSettings.cpp:624-628): in its domain, every self-signed
 * certificate with no record of its own there takes it. */
static int t_default_root_record(void) {
  rcase c; resolved r;
  /* an admin default Deny: the root-store root and the bundle root, not the intermediate */
  rc_init(&c);
  rc_add(&c, D_SYSTEM, F_root, -1);
  rc_add_cand(&c, F_inter);
  rc_add_default(&c, D_ADMIN, R_DENY);
  CHECK(resolve(&c.es, bundle_of(F_root2, F_inter, NONE), 1, NULL, 0, 0, &r) == 0);
  CHECK(r.nd == 6 && denies_both(&r, F_root) && denies_both(&r, F_root2));
  CHECK(r.nk == 0 && r.nb == 1 && in_list(r.bundle, r.nb, F_inter));
  CHECK(sorted_unique(&r));
  resolved_free(&r);
  /* an admin record of its own keeps the default off, even one no dict of which applies */
  rc_init(&c);
  rc_add(&c, D_SYSTEM, F_root, -1);
  rc_add_default(&c, D_ADMIN, R_DENY);
  rc_add(&c, D_ADMIN, F_root, R_DENY);
  c.d[2].policy_present = 1; c.d[2].policy_ssl = 0;
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 0, &r) == 0);
  CHECK(r.nd == 0 && r.nk == 1 && in_list(r.keychain, r.nk, F_root));
  resolved_free(&r);
  /* a user TrustRoot of its own decides before an admin default Deny */
  rc_init(&c);
  rc_add(&c, D_USER, F_root, R_TRUST_ROOT);
  rc_add_default(&c, D_ADMIN, R_DENY);
  CHECK(resolve(&c.es, bundle_of(F_root2, NONE, NONE), 1, NULL, 0, 1, &r) == 0);
  CHECK(r.nk == 1 && in_list(r.keychain, r.nk, F_root));
  CHECK(r.nd == 3 && denies_both(&r, F_root2) && r.nb == 0);
  resolved_free(&r);
  /* a user default TrustRoot: a self-signed keychain cert anchors; the intermediate doesn't; a
   * bundle-only root stays a bundle anchor; the system output ignores it */
  rc_init(&c);
  rc_add_cand(&c, F_root);
  rc_add_cand(&c, F_inter);
  rc_add_default(&c, D_USER, R_TRUST_ROOT);
  CHECK(resolve(&c.es, bundle_of(F_root2, NONE, NONE), 1, NULL, 0, 1, &r) == 0);
  CHECK(r.nd == 0 && r.nk == 1 && in_list(r.keychain, r.nk, F_root));
  CHECK(r.nb == 1 && in_list(r.bundle, r.nb, F_root2));
  resolved_free(&r);
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 0, &r) == 0);
  CHECK(r.nd == 0 && r.nk == 0);
  resolved_free(&r);
  /* without a default, a candidate is nothing */
  rc_init(&c);
  rc_add_cand(&c, F_root);
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 1, &r) == 0);
  CHECK(r.nd == 0 && r.nk == 0);
  resolved_free(&r);
  /* a default Unspecified passes on; the next domain's default decides */
  rc_init(&c);
  rc_add(&c, D_SYSTEM, F_root, -1);
  rc_add_default(&c, D_USER, R_UNSPECIFIED);
  rc_add_default(&c, D_SYSREC, R_DENY);
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 1, &r) == 0);
  CHECK(r.nd == 3 && denies_both(&r, F_root) && r.nk == 0);
  resolved_free(&r);
  /* a failed domain's default counts for nothing */
  c.es.domain_fails[D_SYSREC] = 1;
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 1, &r) == 0);
  CHECK(r.nd == 0 && r.nk == 1);
  resolved_free(&r);
  /* a record with no bytes can't be shown self-signed: the default doesn't reach it */
  rc_init(&c);
  rc_add_missing(&c, D_USER, F_root, R_UNSPECIFIED);
  rc_add_default(&c, D_ADMIN, R_DENY);
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 1, &r) == 0);
  CHECK(r.nd == 0);
  resolved_free(&r);
  return 1;
}

/* A record that names a certificate by SHA-1 alone (its issuer or serial disagreed with every
 * candidate) is still that certificate's own record in its domain, as Apple's lookup by hash has
 * it; when it decides nothing, the next domain's default-root record reaches the certificate's
 * bytes, a keychain candidate's or the bundle's, which show it self-signed. What the record
 * itself decides still never takes those bytes. */
static int t_default_root_after_key_only_record(void) {
  rcase c; resolved r;
  /* an admin record by SHA-1 alone, for SSL nothing; a system default Deny: the candidate's
   * bytes are denied by both hashes */
  rc_init(&c);
  rc_add_missing(&c, D_ADMIN, F_root, R_DENY);
  c.d[0].policy_present = 1; c.d[0].policy_ssl = 0;
  rc_add_cand(&c, F_root);
  rc_add_default(&c, D_SYSREC, R_DENY);
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 0, &r) == 0);
  CHECK(r.nd == 3 && denies_both(&r, F_root) && r.nk == 0);
  resolved_free(&r);
  /* the same with the certificate in the bundle alone: denied there too */
  rc_init(&c);
  rc_add_missing(&c, D_ADMIN, F_root, R_DENY);
  c.d[0].policy_present = 1; c.d[0].policy_ssl = 0;
  rc_add_default(&c, D_SYSREC, R_DENY);
  CHECK(resolve(&c.es, bundle_of(F_root, F_root2, NONE), 1, NULL, 0, 0, &r) == 0);
  CHECK(denies_both(&r, F_root) && denies_both(&r, F_root2) && r.nd == 6 && r.nb == 0);
  resolved_free(&r);
  /* a system default TrustRoot anchors the candidate */
  rc_init(&c);
  rc_add_missing(&c, D_ADMIN, F_root, R_DENY);
  c.d[0].policy_present = 1; c.d[0].policy_ssl = 0;
  rc_add_cand(&c, F_root);
  rc_add_default(&c, D_SYSREC, R_TRUST_ROOT);
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 0, &r) == 0);
  CHECK(r.nd == 0 && r.nk == 1 && in_list(r.keychain, r.nk, F_root));
  resolved_free(&r);
  /* the record's own Deny stays sha1 alone, a candidate and a default notwithstanding */
  rc_init(&c);
  rc_add_missing(&c, D_ADMIN, F_root, R_DENY);
  rc_add_cand(&c, F_root);
  rc_add_default(&c, D_SYSREC, R_TRUST_ROOT);
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 0, &r) == 0);
  CHECK(r.nd == 1 && has_deny(&r, "sha1", F_root) && r.nk == 0);
  resolved_free(&r);
  /* the record's own TrustRoot anchors nothing: no bytes matched it */
  rc_init(&c);
  rc_add_missing(&c, D_ADMIN, F_root, R_TRUST_ROOT);
  rc_add_cand(&c, F_root);
  rc_add_default(&c, D_SYSREC, R_DENY);
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 0, &r) == 0);
  CHECK(r.nd == 0 && r.nk == 0);
  resolved_free(&r);
  return 1;
}

/* A root whose DER uses a longer length than it needs (BER, which Apple's CL decodes) is no
 * certificate to der_cert_fields, but still a root to isRootCert: a default-root Deny reaches its
 * bundle copy, failing closed. */
static int t_default_root_reaches_ber_root(void) {
  rcase c; resolved r; uint8_t *b; span p;
  CHECK(F_root.n > 4 && F_root.p[0] == 0x30 && F_root.p[1] == 0x82);
  CHECK((b = malloc(F_root.n + 1)) != NULL);
  b[0] = 0x30; b[1] = 0x83; b[2] = 0x00;                  /* 30 82 hh ll -> 30 83 00 hh ll */
  memcpy(b + 3, F_root.p + 2, F_root.n - 2);
  p.p = b; p.n = F_root.n + 1;
  CHECK(der_cert_fields(p, &(span){0}, &(span){0}, &(span){0}) == -1);
  CHECK(der_is_root_cert(p) == 1);
  rc_init(&c);
  rc_add_default(&c, D_ADMIN, R_DENY);
  CHECK(resolve(&c.es, bundle_of(p, F_root2, NONE), 1, NULL, 0, 0, &r) == 0);
  CHECK(r.nd == 6 && denies_both(&r, p) && denies_both(&r, F_root2) && r.nb == 0);
  resolved_free(&r);
  free(b);
  return 1;
}

/* A default-root record reaches every certificate Apple calls a root (isRootCert: its issuer and
 * subject names match once normalized), not only one whose name bytes are equal; what it trusts
 * anchors, as any trusting result does. */
static int t_default_root_uses_is_root_cert(void) {
  rcase c; resolved r; uint8_t *b; span p;
  CHECK((b = malloc(F_root.n)) != NULL);
  memcpy(b, F_root.p, F_root.n);
  memcpy(b + 174, "FIXTURE ROOT", 12);
  b[61] = b[87] = b[146] = b[172] = 0x13;
  p.p = b; p.n = F_root.n;
  CHECK(der_is_root_cert(p) == 1 && der_self_signed(p) == 0);
  rc_init(&c);
  rc_add_cand(&c, p);
  rc_add_default(&c, D_ADMIN, R_DENY);
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 0, &r) == 0);
  CHECK(r.nd == 3 && denies_both(&r, p));
  resolved_free(&r);
  c.d[1].result = R_TRUST_ROOT;
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 0, &r) == 0);
  CHECK(r.nd == 0 && r.nk == 1 && in_list(r.keychain, r.nk, p));
  resolved_free(&r);
  free(b);
  return 1;
}

/* A Result other than 0 (Invalid) and 4 (Unspecified) stops the search, within the record and
 * across domains (TrustSettings.cpp:735-751, SecTrustSettings.cpp:513). Any but 3 (Deny) anchors. */
static int t_result_out_of_range_decides(void) {
  rcase c; resolved r; entries es; entry *e; tsdict *d; int i;
  static const int first[] = { 5, -1, 99, 2147483647 };
  memset(&es, 0, sizeof es);
  CHECK((e = entries_add_der(&es, D_ADMIN, F_root.p, F_root.n)) != NULL);
  CHECK((d = entry_add_dict(e)) != NULL);
  d->result_present = 1; d->result_numeric = 1;
  CHECK((d = entry_add_dict(e)) != NULL);
  d->result_present = 1; d->result_numeric = 1; d->result = R_DENY;
  for (i = 0; i < 4; i++) {
    es.e[0].dicts[0].result = first[i];
    CHECK((int)tsdicts_ssl_result(&es.e[0]) == first[i]);
  }
  es.e[0].dicts[0].result = R_INVALID;
  CHECK(tsdicts_ssl_result(&es.e[0]) == R_DENY);
  es.e[0].dicts[0].result = R_UNSPECIFIED;
  CHECK(tsdicts_ssl_result(&es.e[0]) == R_DENY);
  entries_free(&es);
  /* a user 5 stops the search, so the admin Deny never counts, and 10.9's TP, meeting a result it
   * has no case for, still ends the chain there trusted (TPCertInfo.cpp:1581-1588,
   * tpCertGroup.cpp:705-707): anchored */
  rc_init(&c);
  rc_add(&c, D_SYSTEM, F_root, -1);
  rc_add(&c, D_USER, F_root, 5);
  rc_add(&c, D_ADMIN, F_root, R_DENY);
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 1, &r) == 0);
  CHECK(r.nd == 0 && r.nk == 1 && in_list(r.keychain, r.nk, F_root));
  resolved_free(&r);
  /* a user 0 ends it too, the same way (see t_invalid_record_anchors) */
  c.d[1].result = R_INVALID;
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 1, &r) == 0);
  CHECK(r.nd == 0 && r.nk == 1);
  resolved_free(&r);
  /* nor does an admin 4 over a system 3 */
  rc_init(&c);
  rc_add(&c, D_ADMIN, F_root, R_UNSPECIFIED);
  rc_add(&c, D_SYSREC, F_root, R_DENY);
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 0, &r) == 0);
  CHECK(r.nd == 3);
  resolved_free(&r);
  return 1;
}

/* A record found for the certificate whose applicable settings all leave the Result Invalid (0)
 * ends Apple's search there, unless an earlier domain left it Unspecified: TrustSettings.cpp:759
 * writes no result, and SecTrustSettingsEvaluateCert (SecTrustSettings.cpp:513) stops on a found
 * entry whose result isn't Unspecified. 10.9's TP then takes Invalid as CSSMERR_TP_INTERNAL_ERROR
 * but marks the chain verified by trust settings (TPCertInfo.cpp:1555-1560, 1586-1587), and
 * CertGroupVerify, finding that error in none of the cases it keeps, reports success
 * (tpCertGroup.cpp:696-707). So the certificate is trusted where it sits: anchored, never denied,
 * and no lower domain, root-store TrustRoot or default-root record counts. */
static int t_invalid_record_anchors(void) {
  rcase c; resolved r; entries es; entry *e; tsdict *d; int i;
  /* a user 0 over an admin Deny */
  rc_init(&c);
  rc_add(&c, D_USER, F_root, R_INVALID);
  rc_add(&c, D_ADMIN, F_root, R_DENY);
  CHECK(resolve(&c.es, bundle_of(F_root, NONE, NONE), 1, NULL, 0, 1, &r) == 0);
  CHECK(r.nd == 0 && r.nk == 1 && in_list(r.keychain, r.nk, F_root) && r.nb == 1);
  resolved_free(&r);
  /* the system output passes the user over: the admin Deny decides */
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 0, &r) == 0);
  CHECK(r.nd == 3 && denies_both(&r, F_root) && r.nk == 0);
  resolved_free(&r);
  /* an admin 0 on an intermediate, which the root store's TrustRoot would never anchor */
  rc_init(&c);
  rc_add(&c, D_SYSTEM, F_inter, -1);
  rc_add(&c, D_ADMIN, F_inter, R_INVALID);
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 0, &r) == 0);
  CHECK(r.nd == 0 && r.nk == 1 && in_list(r.keychain, r.nk, F_inter));
  resolved_free(&r);
  /* an admin 0 over a system record's Deny */
  rc_init(&c);
  rc_add(&c, D_ADMIN, F_root, R_INVALID);
  rc_add(&c, D_SYSREC, F_root, R_DENY);
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 0, &r) == 0);
  CHECK(r.nd == 0 && r.nk == 1);
  resolved_free(&r);
  /* after a user 4 the search goes on past an admin 0, to a system record's Deny */
  rc_init(&c);
  rc_add(&c, D_USER, F_root, R_UNSPECIFIED);
  rc_add(&c, D_ADMIN, F_root, R_INVALID);
  rc_add(&c, D_SYSREC, F_root, R_DENY);
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 1, &r) == 0);
  CHECK(r.nd == 3 && denies_both(&r, F_root) && r.nk == 0);
  resolved_free(&r);
  /* ... and, with no record there, on to the root store: the intermediate isn't self-signed, so
   * nothing anchors */
  rc_init(&c);
  rc_add(&c, D_SYSTEM, F_inter, -1);
  rc_add(&c, D_USER, F_inter, R_UNSPECIFIED);
  rc_add(&c, D_ADMIN, F_inter, R_INVALID);
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 1, &r) == 0);
  CHECK(r.nd == 0 && r.nk == 0);
  resolved_free(&r);
  /* a missing:<sha1> record 0: no bytes to anchor, nothing denied */
  rc_init(&c);
  rc_add_missing(&c, D_ADMIN, F_inter, R_INVALID);
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 0, &r) == 0);
  CHECK(r.nd == 0 && r.nk == 0);
  resolved_free(&r);
  /* a default-root record 0 anchors a root with no record of its own; the bundle keeps its own */
  rc_init(&c);
  rc_add_cand(&c, F_root);
  rc_add_default(&c, D_ADMIN, R_INVALID);
  CHECK(resolve(&c.es, bundle_of(F_root2, NONE, NONE), 1, NULL, 0, 0, &r) == 0);
  CHECK(r.nd == 0 && r.nk == 1 && in_list(r.keychain, r.nk, F_root) && r.nb == 1);
  resolved_free(&r);
  /* within a record a later 0 or 4 replaces an earlier one: on an intermediate in the root store,
   * 0 then 4 is Unspecified, which falls through to nothing; 4 then 0 is Invalid, which anchors;
   * a setting for another policy alone is no match, and falls through too */
  for (i = 0; i < 3; i++) {
    memset(&es, 0, sizeof es);
    CHECK(entries_add_der(&es, D_SYSTEM, F_inter.p, F_inter.n) != NULL);
    CHECK((e = entries_add_der(&es, D_ADMIN, F_inter.p, F_inter.n)) != NULL);
    CHECK((d = entry_add_dict(e)) != NULL);
    d->result_present = 1; d->result_numeric = 1; d->result = i == 1 ? R_UNSPECIFIED : R_INVALID;
    if (i == 2) { d->policy_present = 1; d->policy_ssl = 0; }
    else {
      CHECK((d = entry_add_dict(e)) != NULL);
      d->result_present = 1; d->result_numeric = 1; d->result = i == 1 ? R_INVALID : R_UNSPECIFIED;
    }
    CHECK(resolve(&es, NONE, 1, NULL, 0, 0, &r) == 0);
    CHECK(r.nd == 0 && r.nk == (i == 1));
    resolved_free(&r);
    entries_free(&es);
  }
  return 1;
}

/* Whatever trusts a certificate in its trust settings anchors it, self-signed or not; only the
 * root store's own TrustRoot, which is no trust setting at all, keeps the spec's self-signed test,
 * and unparseable bytes anchor nothing. */
static int t_trusted_result_anchors_any(void) {
  rcase c; resolved r;
  rc_init(&c);
  rc_add(&c, D_ADMIN, F_inter, R_TRUST_ROOT);
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 0, &r) == 0);
  CHECK(r.nd == 0 && r.nk == 1 && in_list(r.keychain, r.nk, F_inter));
  resolved_free(&r);
  rc_init(&c);
  rc_add(&c, D_SYSTEM, F_inter, -1);
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 0, &r) == 0);
  CHECK(r.nd == 0 && r.nk == 0);
  resolved_free(&r);
  rc_add(&c, D_SYSREC, F_inter, -1);
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 0, &r) == 0);
  CHECK(r.nd == 0 && r.nk == 1);
  resolved_free(&r);
  rc_init(&c);
  rc_add(&c, D_ADMIN, F_junk, R_TRUST_ROOT);
  CHECK(resolve(&c.es, NONE, 1, NULL, 0, 0, &r) == 0);
  CHECK(r.nd == 0 && r.nk == 0);
  resolved_free(&r);
  return 1;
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

/* --- the trust-settings plist path --- */
static const char PL_HEAD[] =
  "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
  "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
  "<plist version=\"1.0\">\n<dict>\n\t<key>trustList</key>\n\t<dict>\n";
static const char PL_TAIL[] = "\t</dict>\n\t<key>trustVersion</key>\n\t<integer>1</integer>\n</dict>\n</plist>\n";
static const char SSL_POL[] = "<key>kSecTrustSettingsPolicy</key><data>KoZIhvdjZAED</data>";

/* HEAD + body + TAIL, in a static buffer. */
static span pl_doc(const char *body) {
  static char t[65536]; span s;
  snprintf(t, sizeof t, "%s%s%s", PL_HEAD, body, PL_TAIL);
  s.p = (const uint8_t *)t; s.n = strlen(t); return s;
}

/* Appends to o one trustList entry for cert: keyed by its SHA-1 (lower or upper hex), with its
 * issuerName and serialNumber, then tail verbatim. bad_issuer 1 flips the issuer's last byte, 2
 * drops it; bad_serial 1 flips the serial's last byte, 2 adds a leading 00. */
static void ts_entry(char *o, span cert, int lower, int bad_issuer, int bad_serial, const char *tail) {
  uint8_t h[20], buf[1024]; span is, sub, ser; char *p = o + strlen(o); size_t i, n;
  sha1(cert.p, cert.n, h);
  der_cert_fields(cert, &is, &sub, &ser);
  p += sprintf(p, "<key>");
  for (i = 0; i < 20; i++) p += sprintf(p, lower ? "%02x" : "%02X", h[i]);
  p += sprintf(p, "</key>\n<dict>\n<key>issuerName</key>\n<data>\n");
  memcpy(buf, is.p, is.n); n = is.n;
  if (bad_issuer == 1) buf[n - 1] ^= 1;
  if (bad_issuer == 2) n--;
  p += b64(buf, n, p, "\n\t\t");
  p += sprintf(p, "</data>\n<key>modDate</key>\n<date>2026-10-12T16:54:28Z</date>\n<key>serialNumber</key>\n<data>");
  n = ser.n;
  if (bad_serial == 2) { buf[0] = 0; memcpy(buf + 1, ser.p, ser.n); n++; }
  else { memcpy(buf, ser.p, ser.n); if (bad_serial) buf[n - 1] ^= 1; }
  p += b64(buf, n, p, "");
  sprintf(p, "</data>\n%s</dict>\n", tail);
}

/* One entry under a made-up key, with tail as its trustSettings part. 0 and es set, or -1. */
static int ts_one(const char *tail, entries *es) {
  char body[8192], err[256];
  snprintf(body, sizeof body,
           "<key>00112233445566778899AABBCCDDEEFF00112233</key>\n<dict>\n<key>issuerName</key><data>MAA=</data>"
           "<key>serialNumber</key><data>AQ==</data><key>modDate</key><date>2026-10-12T16:54:28Z</date>%s</dict>\n", tail);
  memset(es, 0, sizeof *es);
  if (tsplist_entries(pl_doc(body), D_ADMIN, NULL, 0, es, err, sizeof err) != 0 || es->n != 1) {
    fprintf(stderr, "ts_one: %s\n", err); entries_free(es); return -1;
  }
  return 0;
}

/* body voids the domain: tsplist_entries gives 1, with err set and out as it was. */
static int voids_body(const char *body) {
  entries es; char err[256]; int rc, ok;
  memset(&es, 0, sizeof es);
  if (!entries_add_der(&es, D_SYSTEM, F_root.p, F_root.n)) return 0;
  err[0] = '\0';
  rc = tsplist_entries(pl_doc(body), D_ADMIN, NULL, 0, &es, err, sizeof err);
  ok = rc == 1 && err[0] && es.n == 1 && es.e[0].dom == D_SYSTEM;
  if (!ok) fprintf(stderr, "not void (rc %d, n %d): %s\n", rc, es.n, body);
  entries_free(&es);
  return ok;
}

/* ts_one's entry with tail voids the domain. */
static int ts_voids(const char *tail) {
  char body[8192];
  snprintf(body, sizeof body,
           "<key>00112233445566778899AABBCCDDEEFF00112233</key>\n<dict>\n<key>issuerName</key><data>MAA=</data>"
           "<key>serialNumber</key><data>AQ==</data><key>modDate</key><date>2026-10-12T16:54:28Z</date>%s</dict>\n", tail);
  return voids_body(body);
}

/* The settings' SSL result, or -1 when they don't parse. */
static int ts_result(const char *tail) {
  entries es; enum result r;
  if (ts_one(tail, &es) != 0) return -1;
  r = tsdicts_ssl_result(&es.e[0]);
  entries_free(&es); return (int)r;
}

static int t_plist_xml_subset(void) {
  static const char doc[] =
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!-- a comment -->\n"
    "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
    "<plist version=\"1.0\">\n<!-- another -->\n<dict>\n"
    "  <key>a&amp;b&lt;c&gt;d&quot;e&apos;f</key> <string>x &amp; y</string>\n"
    "  <key>empty</key><string/>\n"
    "  <key>data</key><data>\n  YWJj\n\tZA==\n  </data>\n"
    "  <key>n</key><integer>-42</integer>\n"
    "  <key>r</key><real>2.5</real>\n"
    "  <key>d</key><date>2026-10-12T16:54:28Z</date>\n"
    "  <key>t</key><true/><key>f</key><false/>\n"
    "  <key>arr</key><array><dict/><array/><string></string></array>\n"
    "</dict>\n</plist>\n<!-- trailing -->\n";
  pl_node *root; char err[256]; const pl_node *v; span s;
  s.p = (const uint8_t *)doc; s.n = sizeof doc - 1;
  CHECK(plist_parse(s, &root, err, sizeof err) == 0);
  CHECK(root->type == PL_DICT && root->n == 9);
  CHECK((v = plist_dict_get(root, "a&b<c>d\"e'f")) && v->type == PL_STRING && v->len == 5
        && memcmp(v->bytes, "x & y", 5) == 0);
  CHECK((v = plist_dict_get(root, "empty")) && v->type == PL_STRING && v->len == 0 && v->bytes == NULL);
  CHECK((v = plist_dict_get(root, "data")) && v->type == PL_DATA && v->len == 4 && memcmp(v->bytes, "abcd", 4) == 0);
  CHECK((v = plist_dict_get(root, "n")) && v->type == PL_INTEGER && v->ival == -42);
  CHECK((v = plist_dict_get(root, "r")) && v->type == PL_REAL);
  CHECK((v = plist_dict_get(root, "d")) && v->type == PL_DATE);
  CHECK((v = plist_dict_get(root, "t")) && v->type == PL_TRUE);
  CHECK((v = plist_dict_get(root, "f")) && v->type == PL_FALSE);
  CHECK((v = plist_dict_get(root, "arr")) && v->type == PL_ARRAY && v->n == 3);
  CHECK(v->kids[0]->type == PL_DICT && v->kids[0]->n == 0 && v->kids[1]->type == PL_ARRAY && v->kids[1]->n == 0);
  CHECK(v->kids[2]->type == PL_STRING && v->kids[2]->len == 0
        && (v->kids[2]->bytes == NULL || v->kids[2]->bytes[0] == 0));
  CHECK(plist_dict_get(root, "nope") == NULL && plist_dict_get(v, "x") == NULL);
  plist_free(root);
  /* no prolog at all is fine too */
  s.p = (const uint8_t *)"<plist><array/></plist>"; s.n = strlen((const char *)s.p);
  CHECK(plist_parse(s, &root, err, sizeof err) == 0 && root->type == PL_ARRAY);
  plist_free(root);
  return 1;
}

/* Exported on 10.9 by `security trust-settings-export -d`. Its trustList has 145 keys: by
 * `grep -c '^		<key>[0-9A-F]\{40\}</key>$' admin-trust-settings-10.9.xml` (two tabs: the
 * direct children of trustList), and counted again here from the parsed tree. */
static int t_plist_parse_export_fixture(void) {
  char path[1100], err[256]; size_t n, i, keys = 0; uint8_t *b; span s; pl_node *root;
  const pl_node *tl; entries es; int deny = -1, bare = -1, k;
  snprintf(path, sizeof path, "../admin-trust-settings-10.9.xml");
  CHECK((b = slurp(path, &n)) != NULL);
  s.p = b; s.n = n;
  CHECK(plist_parse(s, &root, err, sizeof err) == 0);
  CHECK((tl = plist_dict_get(root, "trustList")) && tl->type == PL_DICT);
  for (i = 0; i < tl->n; i++) {
    size_t j, L = strlen(tl->keys[i]); int hexy = L == 40;
    for (j = 0; j < L && hexy; j++) hexy = strchr("0123456789ABCDEF", tl->keys[i][j]) != NULL;
    keys += hexy;
  }
  CHECK(keys == 145);
  plist_free(root);
  memset(&es, 0, sizeof es);
  CHECK(tsplist_entries(s, D_ADMIN, NULL, 0, &es, err, sizeof err) == 0);
  CHECK(es.n == 145);
  for (k = 0; k < es.n; k++) {
    CHECK(es.e[k].dom == D_ADMIN && es.e[k].have_sha1 && es.e[k].der.n == 0 && !es.e[k].der_parseable);
    if (es.e[k].sha1[0] == 0x03 && es.e[k].sha1[1] == 0x9e && es.e[k].sha1[19] == 0xfd) deny = k;
    if (es.e[k].sha1[0] == 0x01 && es.e[k].sha1[1] == 0x0c && es.e[k].sha1[19] == 0xa6) bare = k;
  }
  /* 039EEDB8...2AFD: one dict, the SSL policy (as data KoZIhvdjZAED) and Result 3 */
  CHECK(deny >= 0 && es.e[deny].ndicts == 1 && es.e[deny].dicts[0].policy_present && es.e[deny].dicts[0].policy_ssl);
  CHECK(tsdicts_ssl_result(&es.e[deny]) == R_DENY);
  /* 010C0695...12A6: no trustSettings key at all */
  CHECK(bare >= 0 && es.e[bare].empty_array && es.e[bare].ndicts == 0);
  entries_free(&es); free(b);
  return 1;
}

static int t_plist_policy_oid_ssl(void) {
  char t[512]; entries es;
  snprintf(t, sizeof t, "<key>trustSettings</key><array><dict>%s<key>kSecTrustSettingsResult</key><integer>3</integer></dict></array>", SSL_POL);
  CHECK(ts_one(t, &es) == 0);
  CHECK(es.e[0].ndicts == 1 && es.e[0].dicts[0].policy_present && es.e[0].dicts[0].policy_ssl);
  CHECK(es.e[0].dicts[0].result_present && es.e[0].dicts[0].result_numeric && es.e[0].dicts[0].result == R_DENY);
  CHECK(tsdicts_ssl_result(&es.e[0]) == R_DENY);
  entries_free(&es);
  /* 1.2.840.113635.100.1.2 (kSecPolicyAppleX509Basic): another policy, skipped */
  CHECK(ts_result("<key>trustSettings</key><array><dict><key>kSecTrustSettingsPolicy</key><data>KoZIhvdjZAEC</data>"
                  "<key>kSecTrustSettingsResult</key><integer>3</integer></dict></array>") == R_UNSPECIFIED);
  /* a policy that is not data voids the domain (ruling A) */
  CHECK(ts_voids("<key>trustSettings</key><array><dict><key>kSecTrustSettingsPolicy</key><string>KoZIhvdjZAED</string>"
                 "<key>kSecTrustSettingsResult</key><integer>3</integer></dict></array>"));
  /* the SSL OID with a trailing byte is not SSL */
  CHECK(ts_result("<key>trustSettings</key><array><dict><key>kSecTrustSettingsPolicy</key><data>KoZIhvdjZAEDAA==</data>"
                  "<key>kSecTrustSettingsResult</key><integer>3</integer></dict></array>") == R_UNSPECIFIED);
  /* Application, KeyUsage and AllowedError are ignored */
  snprintf(t, sizeof t, "<key>trustSettings</key><array><dict>%s<key>kSecTrustSettingsApplication</key><data>AA==</data>"
           "<key>kSecTrustSettingsKeyUsage</key><integer>1</integer><key>kSecTrustSettingsAllowedError</key>"
           "<integer>-2147409654</integer><key>kSecTrustSettingsResult</key><integer>2</integer></dict></array>", SSL_POL);
  CHECK(ts_result(t) == R_TRUST_AS_ROOT);
  return 1;
}

static int t_policystring_host(void) {
  tsdict d;
  char s[255];
  const char *bad[] = { "", ".", "example.test..", "a b", "a\nb", "*.example.test", "a:b" };
  size_t i;
  memset(&d, 0, sizeof d);
  tsdict_policystring(&d, (const uint8_t *)"EXample.test.", 13);
  CHECK(d.has_policystring && !strcmp(d.host, "example.test"));
  for (i = 0; i < sizeof bad / sizeof bad[0]; i++) {
    tsdict_policystring(&d, (const uint8_t *)bad[i], strlen(bad[i]));
    CHECK(d.has_policystring && !d.host[0]);
  }
  tsdict_policystring(&d, (const uint8_t *)"a\0b", 3);
  CHECK(!d.host[0]);
  memset(s, 'a', sizeof s);
  tsdict_policystring(&d, (const uint8_t *)s, 254);
  CHECK(!d.host[0]);
  s[253] = '.';
  tsdict_policystring(&d, (const uint8_t *)s, 254);
  CHECK(strlen(d.host) == 253);
  return 1;
}

static int t_plist_policystring_skips(void) {
  char t[512];
  snprintf(t, sizeof t, "<key>trustSettings</key><array><dict>%s<key>kSecTrustSettingsPolicyString</key><string>example.com</string>"
           "<key>kSecTrustSettingsResult</key><integer>3</integer></dict><dict><key>kSecTrustSettingsResult</key>"
           "<integer>1</integer></dict></array>", SSL_POL);
  CHECK(ts_result(t) == R_TRUST_ROOT);
  CHECK(ts_result("<key>trustSettings</key><array><dict><key>kSecTrustSettingsPolicyString</key><string/>"
                  "<key>kSecTrustSettingsResult</key><integer>3</integer></dict></array>") == R_UNSPECIFIED);
  return 1;
}

/* A Result that is not a number voids the domain (ruling A; it was Invalid before). So do
 * PolicyString, Application, AllowedError and KeyUsage of the wrong type. */
static int t_plist_result_nonnumber_voids(void) {
  CHECK(ts_voids("<key>trustSettings</key><array><dict><key>kSecTrustSettingsResult</key><string>3</string></dict></array>"));
  CHECK(ts_voids("<key>trustSettings</key><array><dict><key>kSecTrustSettingsResult</key><true/></dict></array>"));
  /* an integer too big for an SInt32 */
  CHECK(ts_voids("<key>trustSettings</key><array><dict><key>kSecTrustSettingsResult</key><integer>4294967299</integer></dict></array>"));
  CHECK(ts_voids("<key>trustSettings</key><array><dict><key>kSecTrustSettingsPolicyString</key><data>AA==</data></dict></array>"));
  CHECK(ts_voids("<key>trustSettings</key><array><dict><key>kSecTrustSettingsApplication</key><string>x</string></dict></array>"));
  CHECK(ts_voids("<key>trustSettings</key><array><dict><key>kSecTrustSettingsAllowedError</key><string>1</string></dict></array>"));
  CHECK(ts_voids("<key>trustSettings</key><array><dict><key>kSecTrustSettingsKeyUsage</key><real>1.5</real></dict></array>"));
  /* ...while the edges of SInt32 are fine */
  CHECK(ts_result("<key>trustSettings</key><array><dict><key>kSecTrustSettingsAllowedError</key><integer>-2147483648</integer>"
                  "<key>kSecTrustSettingsKeyUsage</key><integer>2147483647</integer>"
                  "<key>kSecTrustSettingsResult</key><integer>3</integer></dict></array>") == R_DENY);
  return 1;
}

#define RES(v) "<key>trustSettings</key><array><dict><key>kSecTrustSettingsResult</key>" v "</dict></array>"
/* A real Result is numeric exactly when CFNumberGetValue to an int would be lossless (the CF path
 * and kcu accept any CFNumber): a whole number within int range. */
static int t_plist_result_real_whole_is_numeric(void) {
  entries es;
  CHECK(ts_one(RES("<real>3</real>"), &es) == 0);
  CHECK(es.e[0].dicts[0].result_present && es.e[0].dicts[0].result_numeric && es.e[0].dicts[0].result == R_DENY);
  entries_free(&es);
  CHECK(ts_result(RES("<real>3.0</real>")) == R_DENY);
  CHECK(ts_result(RES("<real>0.3e1</real>")) == R_DENY);
  CHECK(ts_result(RES("<real>+1.</real>")) == R_TRUST_ROOT);
  CHECK(ts_result(RES("<real>2e0</real>")) == R_TRUST_AS_ROOT);
  return 1;
}

/* A real Result that doesn't read as SInt32 without loss voids the domain (ruling A). */
static int t_plist_lossy_result_voids(void) {
  static const char *const bad[] = {
    RES("<real>3.5</real>"), RES("<real>2.9999</real>"), RES("<real>4294967299.0</real>"),
    RES("<real>-2147483649</real>"), RES("<real>1e999</real>"), RES("<real>nan</real>"),
    RES("<real>NaN</real>"), RES("<real>inf</real>"), RES("<real>+infinity</real>"), RES("<real>-Infinity</real>"),
  };
  size_t i;
  for (i = 0; i < sizeof bad / sizeof bad[0]; i++) CHECK(ts_voids(bad[i]));
  return 1;
}
#undef RES

static int t_plist_empty_and_missing_settings_trustroot(void) {
  entries es;
  CHECK(ts_one("<key>trustSettings</key><array/>", &es) == 0);
  CHECK(es.e[0].empty_array && es.e[0].ndicts == 0 && tsdicts_ssl_result(&es.e[0]) == R_TRUST_ROOT);
  entries_free(&es);
  CHECK(ts_one("<key>trustSettings</key><array>\n</array>", &es) == 0);
  CHECK(es.e[0].empty_array && es.e[0].ndicts == 0);
  entries_free(&es);
  CHECK(ts_one("", &es) == 0);
  CHECK(es.e[0].empty_array && es.e[0].ndicts == 0 && tsdicts_ssl_result(&es.e[0]) == R_TRUST_ROOT);
  entries_free(&es);
  /* a missing Result is TrustRoot */
  CHECK(ts_result("<key>trustSettings</key><array><dict><key>kSecTrustSettingsKeyUsage</key><integer>1</integer></dict></array>") == R_TRUST_ROOT);
  return 1;
}

/* A settings element that isn't a dict voids the whole domain (shipyard ruling A, from Apple's
 * validateTrustSettingsArray): a user [<string>, Deny] contributes nothing, so the admin
 * TrustRoot of a self-signed root decides. */
static int t_plist_nondict_element_voids_domain(void) {
  entries es; resolved r; char body[16384] = "", t[512], err[256]; span cand[1];
  CHECK(ts_voids("<key>trustSettings</key><array><string>x</string></array>"));
  CHECK(ts_voids("<key>trustSettings</key><array><dict/><array/></array>"));
  snprintf(t, sizeof t, "<key>trustSettings</key><array><string>x</string><dict>%s<key>kSecTrustSettingsResult</key>"
           "<integer>3</integer></dict></array>\n", SSL_POL);
  ts_entry(body, F_root, 0, 0, 0, t);
  cand[0] = F_root;
  memset(&es, 0, sizeof es);
  CHECK(tsplist_entries(pl_doc(body), D_USER, cand, 1, &es, err, sizeof err) == 1 && es.n == 0);
  body[0] = '\0';
  ts_entry(body, F_root, 0, 0, 0, "<key>trustSettings</key><array/>\n");
  CHECK(tsplist_entries(pl_doc(body), D_ADMIN, cand, 1, &es, err, sizeof err) == 0);
  CHECK(es.n == 1 && es.e[0].dom == D_ADMIN);
  CHECK(resolve(&es, NONE, 1, NULL, 0, 1, &r) == 0);
  CHECK(r.nd == 0 && r.nk == 1 && in_list(r.keychain, r.nk, F_root));
  resolved_free(&r); entries_free(&es);
  return 1;
}

/* One malformed record voids every other record of its domain: a valid Deny for root2 is lost
 * with a bad record for root. */
static int t_plist_void_drops_other_denies(void) {
  entries es; resolved r; char body[16384] = "", t[512], err[256]; span cand[2];
  snprintf(t, sizeof t, "<key>trustSettings</key><array><dict>%s<key>kSecTrustSettingsResult</key>"
           "<integer>3</integer></dict></array>\n", SSL_POL);
  ts_entry(body, F_root2, 0, 0, 0, t);
  ts_entry(body, F_root, 0, 0, 0, "<key>trustSettings</key><dict/>\n");
  cand[0] = F_root; cand[1] = F_root2;
  memset(&es, 0, sizeof es);
  CHECK(tsplist_entries(pl_doc(body), D_USER, cand, 2, &es, err, sizeof err) == 1 && es.n == 0);
  CHECK(strstr(err, "trustList record 1") && strstr(err, "trustSettings"));
  CHECK(resolve(&es, bundle_of(F_root2, NONE, NONE), 1, NULL, 0, 1, &r) == 0);
  CHECK(r.nd == 0 && !has_deny(&r, "sha1", F_root2) && r.nb == 1);
  resolved_free(&r); entries_free(&es);
  /* the same plist without the bad record denies root2 */
  body[0] = '\0';
  ts_entry(body, F_root2, 0, 0, 0, t);
  CHECK(tsplist_entries(pl_doc(body), D_USER, cand, 2, &es, err, sizeof err) == 0);
  CHECK(resolve(&es, bundle_of(F_root2, NONE, NONE), 1, NULL, 0, 1, &r) == 0);
  CHECK(r.nd == 3 && denies_both(&r, F_root2) && r.nb == 0);
  resolved_free(&r); entries_free(&es);
  return 1;
}

static int t_plist_missing_moddate_voids(void) {
  CHECK(voids_body("<key>00112233445566778899AABBCCDDEEFF00112233</key>\n<dict><key>issuerName</key><data>MAA=</data>"
                   "<key>serialNumber</key><data>AQ==</data></dict>\n"));
  CHECK(voids_body("<key>00112233445566778899AABBCCDDEEFF00112233</key>\n<dict><key>issuerName</key><data>MAA=</data>"
                   "<key>serialNumber</key><data>AQ==</data><key>modDate</key><string>2026-10-12T16:54:28Z</string></dict>\n"));
  /* issuerName and serialNumber are required too */
  CHECK(voids_body("<key>00112233445566778899AABBCCDDEEFF00112233</key>\n<dict><key>serialNumber</key><data>AQ==</data>"
                   "<key>modDate</key><date>2026-10-12T16:54:28Z</date></dict>\n"));
  CHECK(voids_body("<key>00112233445566778899AABBCCDDEEFF00112233</key>\n<dict><key>issuerName</key><data>MAA=</data>"
                   "<key>modDate</key><date>2026-10-12T16:54:28Z</date></dict>\n"));
  return 1;
}

/* A whole document with trustVersion v (NULL: none); 1 when it voids, 0 when it loads. */
static int version_voids(const char *v) {
  static char doc[1024]; entries es; char err[256]; span s; int rc;
  snprintf(doc, sizeof doc, "<plist><dict><key>trustList</key><dict/>%s%s</dict></plist>",
           v ? "<key>trustVersion</key>" : "", v ? v : "");
  s.p = (const uint8_t *)doc; s.n = strlen(doc);
  memset(&es, 0, sizeof es);
  rc = tsplist_entries(s, D_ADMIN, NULL, 0, &es, err, sizeof err);
  entries_free(&es);
  return rc == 1 ? 1 : rc == 0 ? 0 : -1;
}

static int t_plist_version_0_voids(void) {
  CHECK(version_voids("<integer>0</integer>") == 1);
  CHECK(version_voids("<real>0.0</real>") == 1);
  CHECK(version_voids(NULL) == 1);                         /* absent */
  CHECK(version_voids("<string>1</string>") == 1);
  CHECK(version_voids("<real>1.5</real>") == 1);
  CHECK(version_voids("<integer>1</integer>") == 0);
  CHECK(version_voids("<real>1</real>") == 0);
  CHECK(version_voids("<integer>-1</integer>") == 0);      /* Apple's test is == 0 || > 1 only */
  return 1;
}

static int t_plist_version_2_voids(void) {
  CHECK(version_voids("<integer>2</integer>") == 1);
  CHECK(version_voids("<integer>4294967297</integer>") == 1);   /* 1 only after a lossy cast */
  return 1;
}

/* Apple doesn't check a trustList key's form: one that isn't 40 hex digits voids nothing, adds no
 * entry, and the rest of the domain still applies. */
static int t_plist_nonhex_key_ignored(void) {
  entries es; resolved r; char body[16384] = "", t[512], err[256]; span cand[1];
  snprintf(t, sizeof t, "<key>trustSettings</key><array><dict>%s<key>kSecTrustSettingsResult</key>"
           "<integer>3</integer></dict></array>\n", SSL_POL);
  strcat(body, "<key>0011</key><dict><key>issuerName</key><data>MAA=</data><key>serialNumber</key><data>AQ==</data>"
               "<key>modDate</key><date>2026-10-12T16:54:28Z</date></dict>\n");
  strcat(body, "<key>00112233445566778899AABBCCDDEEFF0011223G</key><dict><key>issuerName</key><data>MAA=</data>"
               "<key>serialNumber</key><data>AQ==</data><key>modDate</key><date>2026-10-12T16:54:28Z</date></dict>\n");
  ts_entry(body, F_root, 0, 0, 0, t);
  cand[0] = F_root;
  memset(&es, 0, sizeof es);
  CHECK(tsplist_entries(pl_doc(body), D_ADMIN, cand, 1, &es, err, sizeof err) == 0);
  CHECK(es.n == 1 && es.e[0].der.n == F_root.n);
  CHECK(resolve(&es, NONE, 1, NULL, 0, 0, &r) == 0);
  CHECK(r.nd == 3 && denies_both(&r, F_root));
  resolved_free(&r); entries_free(&es);
  /* ...but its value is still validated */
  CHECK(voids_body("<key>0011</key><string>x</string>\n"));
  return 1;
}

/* Parses body for domain dom with candidates; 0 and es set, or -1. */
static int ts_parse(const char *body, enum domain dom, span *cand, int nc, entries *es);
/* Apple looks a certificate up by its uppercase hex SHA-1, exactly (CFDictionaryGetValue on
 * SecTrustSettingsCertHashStrFromData's string). A lowercase or mixed-case key never matches:
 * it adds nothing and is not malformed. */
static int t_plist_lowercase_key_ignored(void) {
  char body[16384] = "", t[512], *k; entries es; span cand[1];
  snprintf(t, sizeof t, "<key>trustSettings</key><array><dict>%s<key>kSecTrustSettingsResult</key>"
           "<integer>3</integer></dict></array>\n", SSL_POL);
  ts_entry(body, F_root, 1, 0, 0, t);
  cand[0] = F_root;
  CHECK(ts_parse(body, D_ADMIN, cand, 1, &es) == 0);
  CHECK(es.n == 0);
  entries_free(&es);
  /* one uppercase digit lowered: still no match */
  body[0] = '\0';
  ts_entry(body, F_root, 0, 0, 0, t);
  for (k = strstr(body, "<key>") + 5; *k && !(*k >= 'A' && *k <= 'F'); k++) {}
  CHECK(*k);
  *k = (char)(*k - 'A' + 'a');
  CHECK(ts_parse(body, D_ADMIN, cand, 1, &es) == 0);
  CHECK(es.n == 0);
  entries_free(&es);
  /* uppercase matches */
  body[0] = '\0';
  ts_entry(body, F_root, 0, 0, 0, t);
  CHECK(ts_parse(body, D_ADMIN, cand, 1, &es) == 0);
  CHECK(es.n == 1 && es.e[0].der.n == F_root.n);
  entries_free(&es);
  return 1;
}

static const char DEFAULT_REC[] =
  "<key>kSecTrustRecordDefaultRootCert</key>\n<dict>\n<key>issuerName</key><data></data>"
  "<key>modDate</key><date>2026-12-13T00:00:00Z</date><key>serialNumber</key><data></data>%s</dict>\n";

/* The trustList key kSecTrustRecordDefaultRootCert is the domain's default-root record. */
static int t_plist_default_root_record(void) {
  char body[16384], t[512]; entries es; resolved r; span cand[1];
  snprintf(t, sizeof t, "<key>trustSettings</key><array><dict>%s<key>kSecTrustSettingsResult</key>"
           "<integer>3</integer></dict></array>", SSL_POL);
  snprintf(body, sizeof body, DEFAULT_REC, t);
  CHECK(ts_parse(body, D_ADMIN, NULL, 0, &es) == 0);
  CHECK(es.n == 1 && es.e[0].default_root && es.e[0].der.n == 0 && !es.e[0].have_sha1);
  CHECK(es.e[0].dom == D_ADMIN && tsdicts_ssl_result(&es.e[0]) == R_DENY);
  /* it denies a root-store root */
  CHECK(entries_add_der(&es, D_SYSTEM, F_root.p, F_root.n) != NULL);
  CHECK(resolve(&es, NONE, 1, NULL, 0, 0, &r) == 0);
  CHECK(r.nd == 3 && denies_both(&r, F_root) && r.nk == 0);
  resolved_free(&r); entries_free(&es);
  /* no trustSettings: TrustRoot */
  snprintf(body, sizeof body, DEFAULT_REC, "");
  CHECK(ts_parse(body, D_USER, NULL, 0, &es) == 0);
  CHECK(es.n == 1 && es.e[0].default_root && tsdicts_ssl_result(&es.e[0]) == R_TRUST_ROOT);
  entries_free(&es);
  /* a record whose own key is the default's, beside a certificate's: both kept */
  snprintf(body, sizeof body, DEFAULT_REC, "");
  ts_entry(body, F_root, 0, 0, 0, "");
  cand[0] = F_root;
  CHECK(ts_parse(body, D_ADMIN, cand, 1, &es) == 0);
  CHECK(es.n == 2);
  entries_free(&es);
  /* validated like any record: no modDate voids the domain */
  CHECK(voids_body("<key>kSecTrustRecordDefaultRootCert</key><dict><key>issuerName</key><data></data>"
                   "<key>serialNumber</key><data></data></dict>\n"));
  /* any other spelling never matches */
  CHECK(ts_parse("<key>kSecTrustRecordDefaultRootCertX</key><dict><key>issuerName</key><data></data>"
                 "<key>serialNumber</key><data></data><key>modDate</key><date>2026-12-13T00:00:00Z</date></dict>\n"
                 "<key>ksectrustrecorddefaultrootcert</key><dict><key>issuerName</key><data></data>"
                 "<key>serialNumber</key><data></data><key>modDate</key><date>2026-12-13T00:00:00Z</date></dict>\n",
                 D_ADMIN, NULL, 0, &es) == 0);
  CHECK(es.n == 0);
  entries_free(&es);
  return 1;
}

/* An integer Result outside 0..4 is a good SInt32 (not void) and is final for the record. */
static int t_plist_result_out_of_range(void) {
  char t[512];
  snprintf(t, sizeof t, "<key>trustSettings</key><array><dict><key>kSecTrustSettingsResult</key><integer>7</integer></dict>"
           "<dict><key>kSecTrustSettingsResult</key><integer>3</integer></dict></array>");
  CHECK(ts_result(t) == 7);
  snprintf(t, sizeof t, "<key>trustSettings</key><array><dict><key>kSecTrustSettingsResult</key><integer>-1</integer></dict></array>");
  CHECK(ts_result(t) == -1);
  snprintf(t, sizeof t, "<key>trustSettings</key><array><dict><key>kSecTrustSettingsResult</key><integer>0</integer></dict>"
           "<dict><key>kSecTrustSettingsResult</key><integer>3</integer></dict></array>");
  CHECK(ts_result(t) == R_DENY);
  return 1;
}

/* Parses body for domain dom with candidates; 0 and es set, or -1. */
static int ts_parse(const char *body, enum domain dom, span *cand, int nc, entries *es) {
  char err[256];
  memset(es, 0, sizeof *es);
  if (tsplist_entries(pl_doc(body), dom, cand, nc, es, err, sizeof err) != 0) {
    fprintf(stderr, "ts_parse: %s\n", err); entries_free(es); return -1;
  }
  return 0;
}

static int t_candidate_sha1_match_wrong_issuer_ignored(void) {
  char body[8192] = ""; entries es; span cand[1]; uint8_t h[20];
  ts_entry(body, F_root, 0, 1, 0, "");
  cand[0] = F_root;
  CHECK(ts_parse(body, D_ADMIN, cand, 1, &es) == 0);
  sha1(F_root.p, F_root.n, h);
  CHECK(es.n == 1 && es.e[0].der.n == 0 && es.e[0].have_sha1 && memcmp(es.e[0].sha1, h, 20) == 0);
  entries_free(&es); return 1;
}

static int t_candidate_sha1_match_wrong_serial_ignored(void) {
  char body[8192] = ""; entries es; span cand[1];
  ts_entry(body, F_root, 0, 0, 1, "");
  cand[0] = F_root;
  CHECK(ts_parse(body, D_ADMIN, cand, 1, &es) == 0);
  CHECK(es.n == 1 && es.e[0].der.n == 0 && es.e[0].have_sha1);
  entries_free(&es); return 1;
}

/* The matcher compares lengths too: a prefix of the issuer, or the serial with an extra leading
 * 00 (the same number, a different encoding), is no match. */
static int t_candidate_issuer_prefix_rejected(void) {
  char body[8192] = ""; entries es; span cand[1];
  ts_entry(body, F_root, 0, 2, 0, "");
  cand[0] = F_root;
  CHECK(ts_parse(body, D_ADMIN, cand, 1, &es) == 0);
  CHECK(es.n == 1 && es.e[0].der.n == 0 && es.e[0].have_sha1);
  entries_free(&es);
  /* the unaltered entry does match, so the length is what rejected it */
  body[0] = '\0';
  ts_entry(body, F_root, 0, 0, 0, "");
  CHECK(ts_parse(body, D_ADMIN, cand, 1, &es) == 0);
  CHECK(es.n == 1 && es.e[0].der.n == F_root.n);
  entries_free(&es); return 1;
}

static int t_candidate_serial_leading_zero_rejected(void) {
  char body[8192] = ""; entries es; span cand[1];
  ts_entry(body, F_root, 0, 0, 2, "");
  cand[0] = F_root;
  CHECK(ts_parse(body, D_ADMIN, cand, 1, &es) == 0);
  CHECK(es.n == 1 && es.e[0].der.n == 0 && es.e[0].have_sha1);
  entries_free(&es); return 1;
}

static int t_candidate_match_gives_bytes(void) {
  char body[16384] = ""; entries es; span cand[3]; uint8_t h[20];
  ts_entry(body, F_root, 0, 0, 0, "<key>trustSettings</key><array/>\n");
  ts_entry(body, F_inter, 0, 0, 0, "");
  cand[0] = F_root2; cand[1] = F_inter; cand[2] = F_root;
  CHECK(ts_parse(body, D_USER, cand, 3, &es) == 0);
  CHECK(es.n == 2);
  sha1(F_root.p, F_root.n, h);
  CHECK(es.e[0].dom == D_USER && es.e[0].have_sha1 && memcmp(es.e[0].sha1, h, 20) == 0);
  CHECK(es.e[0].der.n == F_root.n && memcmp(es.e[0].der.p, F_root.p, F_root.n) == 0 && es.e[0].der_parseable);
  CHECK(es.e[0].der.p != F_root.p);              /* a copy, owned by the entries */
  CHECK(es.e[1].der.n == F_inter.n && memcmp(es.e[1].der.p, F_inter.p, F_inter.n) == 0);
  entries_free(&es);
  /* appended after what out already held */
  memset(&es, 0, sizeof es);
  CHECK(entries_add_der(&es, D_SYSTEM, F_root2.p, F_root2.n) != NULL);
  {
    char err[256];
    CHECK(tsplist_entries(pl_doc(body), D_ADMIN, cand, 3, &es, err, sizeof err) == 0);
  }
  CHECK(es.n == 3 && es.e[0].dom == D_SYSTEM && es.e[2].dom == D_ADMIN && es.e[2].der.n == F_inter.n);
  entries_free(&es);
  return 1;
}

static int t_no_candidate_deny_is_sha1(void) {
  char body[8192] = "", t[256]; entries es; resolved r;
  snprintf(t, sizeof t, "<key>trustSettings</key><array><dict>%s<key>kSecTrustSettingsResult</key><integer>3</integer></dict></array>\n", SSL_POL);
  ts_entry(body, F_root, 0, 0, 0, t);
  CHECK(ts_parse(body, D_ADMIN, NULL, 0, &es) == 0);
  CHECK(resolve(&es, bundle_of(F_root, F_root2, NONE), 1, NULL, 0, 0, &r) == 0);
  CHECK(r.nd == 1 && has_deny(&r, "sha1", F_root));
  CHECK(r.nk == 0 && r.nb == 1 && in_list(r.bundle, r.nb, F_root2));
  resolved_free(&r); entries_free(&es);
  /* with the candidate: both hashes */
  {
    span cand[1]; cand[0] = F_root;
    CHECK(ts_parse(body, D_ADMIN, cand, 1, &es) == 0);
    CHECK(resolve(&es, NONE, 1, NULL, 0, 0, &r) == 0);
    CHECK(r.nd == 3 && denies_both(&r, F_root));
    resolved_free(&r); entries_free(&es);
  }
  /* a trust result without bytes anchors nothing */
  body[0] = '\0';
  ts_entry(body, F_root, 0, 0, 0, "<key>trustSettings</key><array/>\n");
  CHECK(ts_parse(body, D_ADMIN, NULL, 0, &es) == 0);
  CHECK(resolve(&es, NONE, 1, NULL, 0, 0, &r) == 0);
  CHECK(r.nd == 0 && r.nk == 0);
  resolved_free(&r); entries_free(&es);
  return 1;
}

/* Each voids the domain (1) with err set, leaving out as it was. */
static int rejects(const char *doc) {
  entries es; char err[256]; span s; int rc, ok;
  memset(&es, 0, sizeof es);
  if (!entries_add_der(&es, D_SYSTEM, F_root.p, F_root.n)) return 0;
  s.p = (const uint8_t *)doc; s.n = strlen(doc);
  err[0] = '\0';
  rc = tsplist_entries(s, D_ADMIN, NULL, 0, &es, err, sizeof err);
  ok = rc == 1 && err[0] && es.n == 1 && es.e[0].dom == D_SYSTEM;
  if (!ok) fprintf(stderr, "not rejected (rc %d, n %d): %s\n", rc, es.n, doc);
  entries_free(&es);
  return ok;
}

static int t_plist_rejects_garbage(void) {
  static const char K[] = "<key>00112233445566778899AABBCCDDEEFF00112233</key>";
  char doc[8192], deep[4096]; span good; int i;
  good = pl_doc("");
  /* every prefix of a good document is truncated */
  for (i = 0; (size_t)i + 1 < good.n; i += 7) {
    char t[2048];
    memcpy(t, good.p, (size_t)i); t[i] = '\0';
    CHECK(rejects(t));
  }
  CHECK(rejects(""));
  CHECK(rejects("not xml at all"));
  CHECK(rejects("<plist><dict><key>trustList</key><dict/><foo/></dict></plist>"));      /* unknown element */
  CHECK(rejects("<plist><dict><key>trustList</key><dict/></dict></plist><plist/>"));     /* two roots */
  CHECK(rejects("<plist><dict><key>trustList</key><dict/></array></plist>"));            /* mismatched close */
  CHECK(rejects("<plist><dict><key>trustList</key>text<dict/></dict></plist>"));         /* text in a dict */
  CHECK(rejects("<plist><dict><key>trustList</key></dict></plist>"));                    /* key without value */
  CHECK(rejects("<plist><dict><dict/></dict></plist>"));                                  /* value without key */
  CHECK(rejects("<plist><dict><key>a&amp</key><dict/><key>trustList</key><dict/></dict></plist>"));   /* unterminated entity */
  CHECK(rejects("<plist><dict><key>a&#65;</key><dict/><key>trustList</key><dict/></dict></plist>"));  /* numeric entity */
  CHECK(rejects("<plist><dict><key>a&nbsp;</key><dict/><key>trustList</key><dict/></dict></plist>")); /* unknown entity */
  CHECK(rejects("<plist><dict><key><![CDATA[x]]></key><dict/><key>trustList</key><dict/></dict></plist>"));
  CHECK(rejects("<!DOCTYPE plist [<!ENTITY x \"y\">]><plist><dict><key>trustList</key><dict/></dict></plist>"));
  CHECK(rejects("<?xml version=\"1.0\"?><?other pi?><plist><dict><key>trustList</key><dict/></dict></plist>"));
  CHECK(rejects("<plist><dict><key>trustList</key><dict/><key>x</key><integer>1x</integer></dict></plist>"));
  CHECK(rejects("<plist><dict><key>trustList</key><dict/><key>x</key><integer/></dict></plist>"));
  CHECK(rejects("<plist><dict><key>trustList</key><dict/><key>x</key><integer>99999999999999999999</integer></dict></plist>"));
  CHECK(rejects("<plist><dict><key>trustList</key><dict/><key>x</key><date>yesterday</date></dict></plist>"));
  CHECK(rejects("<plist><dict><key>trustList</key><dict/><key>x</key><real>1.2.3</real></dict></plist>"));
  CHECK(rejects("<plist><dict><key>trustList</key><dict/><key>x</key><real>1e</real></dict></plist>"));
  CHECK(rejects("<plist><dict><key>trustList</key><dict/><key>x</key><real>nanx</real></dict></plist>"));
  CHECK(rejects("<plist><dict><key>trustList</key><dict/><key>x</key><real>0x10</real></dict></plist>"));
  CHECK(rejects("<plist><dict><key>trustList</key><dict/><key>x</key><dict attr=\"1\"/></dict></plist>"));
  CHECK(rejects("<plist><dict><key>trustList</key><dict/><key>x</key><string>a<b</string></dict></plist>"));
  CHECK(rejects("<plist><dict><key>trustList</key><dict/></dict></plist><!-- unterminated"));
  /* bad base64 */
  CHECK(rejects((const char *)pl_doc("<key>00112233445566778899AABBCCDDEEFF00112233</key><dict><key>issuerName</key><data>M*A=</data></dict>").p));
  CHECK(rejects((const char *)pl_doc("<key>00112233445566778899AABBCCDDEEFF00112233</key><dict><key>issuerName</key><data>MAA</data></dict>").p));
  CHECK(rejects((const char *)pl_doc("<key>00112233445566778899AABBCCDDEEFF00112233</key><dict><key>issuerName</key><data>M=A=</data></dict>").p));
  CHECK(rejects((const char *)pl_doc("<key>00112233445566778899AABBCCDDEEFF00112233</key><dict><key>issuerName</key><data>MA===</data></dict>").p));
  /* shapes */
  CHECK(rejects("<plist><array/></plist>"));                                             /* root not a dict */
  CHECK(rejects("<plist><dict><key>trustVersion</key><integer>1</integer></dict></plist>")); /* no trustList */
  CHECK(rejects("<plist><dict><key>trustList</key><array/></dict></plist>"));
  snprintf(doc, sizeof doc, "%s<string>x</string>", K);
  CHECK(rejects((const char *)pl_doc(doc).p));                                           /* entry not a dict */
  snprintf(doc, sizeof doc, "%s<dict><key>trustSettings</key><dict/></dict>", K);
  CHECK(rejects((const char *)pl_doc(doc).p));                                           /* trustSettings not an array */
  snprintf(doc, sizeof doc, "%s<dict><key>issuerName</key><string>x</string></dict>", K);
  CHECK(rejects((const char *)pl_doc(doc).p));
  snprintf(doc, sizeof doc, "%s<dict><key>serialNumber</key><integer>1</integer></dict>", K);
  CHECK(rejects((const char *)pl_doc(doc).p));
  /* nesting deeper than PLIST_MAX_DEPTH */
  deep[0] = '\0';
  strcat(deep, "<plist><dict><key>trustList</key><dict/><key>x</key>");
  for (i = 0; i < PLIST_MAX_DEPTH; i++) strcat(deep, "<array>");
  for (i = 0; i < PLIST_MAX_DEPTH; i++) strcat(deep, "</array>");
  strcat(deep, "</dict></plist>");
  CHECK(rejects(deep));
  /* ...but PLIST_MAX_DEPTH itself is fine */
  {
    pl_node *root; char err[256]; span s;
    deep[0] = '\0';
    strcat(deep, "<plist><dict><key>x</key>");
    for (i = 0; i < PLIST_MAX_DEPTH - 1; i++) strcat(deep, "<array>");
    for (i = 0; i < PLIST_MAX_DEPTH - 1; i++) strcat(deep, "</array>");
    strcat(deep, "</dict></plist>");
    s.p = (const uint8_t *)deep; s.n = strlen(deep);
    CHECK(plist_parse(s, &root, err, sizeof err) == 0);
    plist_free(root);
  }
  return 1;
}

/* "<plist><array>" + n "<true/>" + "</array></plist>": n + 1 nodes, generated here. */
static uint8_t *trues_doc(size_t n, size_t *len) {
  static const char h[] = "<plist><array>", e[] = "</array></plist>";
  size_t i, k = 0; uint8_t *b = malloc(sizeof h + 7 * n + sizeof e);
  if (!b) return NULL;
  memcpy(b, h, sizeof h - 1); k = sizeof h - 1;
  for (i = 0; i < n; i++) { memcpy(b + k, "<true/>", 7); k += 7; }
  memcpy(b + k, e, sizeof e - 1); k += sizeof e - 1;
  *len = k; return b;
}

static int t_plist_node_cap(void) {
  size_t n; uint8_t *b; span s; pl_node *root; char err[256];
  /* PLIST_MAX_NODES nodes in all parses... */
  CHECK((b = trues_doc(PLIST_MAX_NODES - 1, &n)) != NULL);
  s.p = b; s.n = n;
  CHECK(plist_parse(s, &root, err, sizeof err) == 0 && root->n == PLIST_MAX_NODES - 1);
  plist_free(root); free(b);
  /* ...one more is an error */
  CHECK((b = trues_doc(PLIST_MAX_NODES, &n)) != NULL);
  s.p = b; s.n = n; err[0] = '\0';
  CHECK(plist_parse(s, &root, err, sizeof err) == -1 && root == NULL && strstr(err, "nodes"));
  CHECK(strstr(err, "1000000") != NULL);   /* the number, not the macro's name */
  free(b);
  return 1;
}

/* The duplicate-key handling is not quadratic: 200,000 distinct keys parse in well under a second
 * (CPU time), and a duplicate among them still wins over its twin (duplicate_key_last_wins). */
static int t_plist_many_keys_fast(void) {
  const size_t nk = 200000; size_t i, k; uint8_t *b; span s; pl_node *root; char err[256];
  clock_t t0; double secs;
  CHECK((b = malloc(64 + nk * 40)) != NULL);
  k = (size_t)sprintf((char *)b, "<plist><dict>");
  for (i = 0; i < nk; i++) k += (size_t)sprintf((char *)b + k, "<key>k%lu</key><true/>", (unsigned long)i);
  k += (size_t)sprintf((char *)b + k, "</dict></plist>");
  s.p = b; s.n = k;
  t0 = clock();
  CHECK(plist_parse(s, &root, err, sizeof err) == 0);
  secs = (double)(clock() - t0) / CLOCKS_PER_SEC;
  CHECK(root->n == nk && plist_dict_get(root, "k199999") && plist_dict_get(root, "k0"));
  CHECK(strcmp(root->keys[0], "k0") == 0 && strcmp(root->keys[nk - 1], "k199999") == 0);   /* order kept */
  plist_free(root);
  if (secs >= 0.5) fprintf(stderr, "plist_many_keys_fast: %.2f s\n", secs);
  CHECK(secs < 0.5);
  /* a duplicate, far from its twin */
  k -= strlen("</dict></plist>");
  k += (size_t)sprintf((char *)b + k, "<key>k7</key><false/></dict></plist>");
  s.n = k;
  CHECK(plist_parse(s, &root, err, sizeof err) == 0);
  CHECK(root->n == nk && plist_dict_get(root, "k7")->type == PL_FALSE);
  plist_free(root);
  free(b);
  return 1;
}

/* A dict's duplicate keys are last-wins, as CF's XML parser has them (CFDictionarySetValue): no
 * error, and nothing of the earlier value survives, so validation sees only the last one. */
static int t_duplicate_key_last_wins(void) {
  static const char d[] = "<plist><dict><key>a</key><integer>1</integer><key>b</key><true/>"
                          "<key>a</key><integer>2</integer><key>a</key><integer>3</integer></dict></plist>";
  char body[8192], err[256]; pl_node *root; span s; entries es;
  s.p = (const uint8_t *)d; s.n = strlen(d);
  CHECK(plist_parse(s, &root, err, sizeof err) == 0);
  CHECK(root->n == 2 && plist_dict_get(root, "a")->ival == 3 && plist_dict_get(root, "b")->type == PL_TRUE);
  plist_free(root);
  /* an earlier trustList that Apple would refuse is replaced by a good one: nothing voids */
  snprintf(body, sizeof body, "<plist><dict><key>trustList</key><string>x</string>"
           "<key>trustVersion</key><integer>1</integer><key>trustList</key><dict/></dict></plist>");
  s.p = (const uint8_t *)body; s.n = strlen(body);
  memset(&es, 0, sizeof es);
  CHECK(tsplist_entries(s, D_ADMIN, NULL, 0, &es, err, sizeof err) == 0 && es.n == 0);
  /* ...and a good one replaced by a bad one voids */
  snprintf(body, sizeof body, "<plist><dict><key>trustList</key><dict/>"
           "<key>trustVersion</key><integer>1</integer><key>trustList</key><string>x</string></dict></plist>");
  s.p = (const uint8_t *)body; s.n = strlen(body);
  CHECK(tsplist_entries(s, D_ADMIN, NULL, 0, &es, err, sizeof err) == 1);
  /* within one settings dict, the last Result decides */
  snprintf(body, sizeof body, "<key>trustSettings</key><array><dict>%s<key>kSecTrustSettingsResult</key>"
           "<integer>1</integer><key>kSecTrustSettingsResult</key><integer>3</integer></dict></array>", SSL_POL);
  CHECK(ts_result(body) == R_DENY);
  return 1;
}

/* Dropping one user's entries leaves the system and admin ones as they were. */
static int t_entries_truncate_keeps_head(void) {
  entries es;
  memset(&es, 0, sizeof es);
  CHECK(entries_add_der(&es, D_SYSTEM, F_root.p, F_root.n) && entries_add_der(&es, D_ADMIN, F_root2.p, F_root2.n));
  CHECK(entries_add_der(&es, D_USER, F_inter.p, F_inter.n) && entry_add_dict(&es.e[2]));
  entries_truncate(&es, 2);
  CHECK(es.n == 2 && es.e[0].dom == D_SYSTEM && es.e[1].dom == D_ADMIN);
  CHECK(es.e[1].der.n == F_root2.n && memcmp(es.e[1].der.p, F_root2.p, F_root2.n) == 0);
  CHECK(entries_add_der(&es, D_USER, F_root.p, F_root.n) && es.n == 3);
  entries_truncate(&es, 5);   /* past the end: nothing */
  CHECK(es.n == 3);
  entries_free(&es);
  return 1;
}

/* --- the user domain's files --- */
static int t_user_plist_filename_filter(void) {
  uint8_t u[16];
  static const char *no[] = {
    "Admin.plist", "not-a-uuid.plist", "D0C032EA-BC7A-4A12-AECE-81DDBBF3FF3B",
    "D0C032EABC7A4A12AECE81DDBBF3FF3B.plist", "D0C032EA-BC7A-4A12-AECE-81DDBBF3FF3G.plist",
    "D0C032E-ABC7A-4A12-AECE-81DDBBF3FF3B.plist", "D0C032EA-BC7A-4A12-AECE-81DDBBF3FF3.plist",
    "D0C032EA-BC7A-4A12-AECE-81DDBBF3FF3BB.plist", "{D0C032EA-BC7A-4A12-AECE-81DDBBF3FF3B}.plist",
    "D0C032EA-BC7A-4A12-AECE-81DDBBF3FF3B.plist.bak", "D0C032EA-BC7A-4A12-AECE-81DDBBF3FF3B.plist~",
    " D0C032EA-BC7A-4A12-AECE-81DDBBF3FF3B.plist", "D0C032EA_BC7A_4A12_AECE_81DDBBF3FF3B.plist",
    ".plist", "", NULL };
  int i;
  for (i = 0; no[i]; i++) {
    if (user_plist_name(no[i], u) != 0) { fprintf(stderr, "taken: '%s'\n", no[i]); return 0; }
  }
  memset(u, 0, sizeof u);
  CHECK(user_plist_name("D0C032EA-BC7A-4A12-AECE-81DDBBF3FF3B.plist", u) == 1);
  CHECK(u[0] == 0xd0 && u[4] == 0xbc && u[15] == 0x3b);
  /* uuid_parse takes either case, and HFS+ opens the uppercase name Apple asks for as this one */
  memset(u, 0, sizeof u);
  CHECK(user_plist_name("d0c032ea-bc7a-4a12-aece-81ddbbf3ff3b.plist", u) == 1);
  CHECK(u[0] == 0xd0 && u[4] == 0xbc && u[15] == 0x3b);
  return 1;
}

/* The stub directory service: 0x11... is uid 501's GeneratedUID and 0x33... uid 0's; 0x22... is
 * no local account's; 0x44... is an alias (as a compatibility UUID is) that maps to 501, whose
 * own GeneratedUID is 0x11... */
/* stub_fail: every lookup is an error (EIO), as when opendirectoryd times out at boot.
 * stub_late: 0x55... names no user for the first stub_late lookups of it, then uid 502 (whose own
 * GeneratedUID it is): a plist that becomes a user's between a listing and a removal. */
static int stub_fail, stub_late, stub_calls;
static int stub_to_uid(const uint8_t uuid[16], long *uid) {
  stub_calls++;
  if (stub_fail) { errno = EIO; return -1; }
  if (uuid[0] == 0x11 || uuid[0] == 0x44) { *uid = 501; return 0; }
  if (uuid[0] == 0x33) { *uid = 0; return 0; }
  if (uuid[0] == 0x55) { if (stub_late > 0) { stub_late--; return 1; } *uid = 502; return 0; }
  return 1;
}
static int stub_to_uuid(long uid, uint8_t uuid[16]) {
  /* <lead x4>-2222-3333-4444-555555555555 */
  static const uint8_t tail[12] = { 0x22, 0x22, 0x33, 0x33, 0x44, 0x44, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55 };
  if (stub_fail) { errno = EIO; return -1; }
  if (uid != 501 && uid != 0 && uid != 502) return 1;
  memset(uuid, uid == 501 ? 0x11 : uid == 0 ? 0x33 : 0x55, 4);
  memcpy(uuid + 4, tail, sizeof tail);
  return 0;
}
static const uuid_mapper stub_map = { stub_to_uid, stub_to_uuid };

/* makes dir/<each name>, empty */
static int touch_all(const char *dir, const char **names) {
  char p[1200]; FILE *f; int i;
  for (i = 0; names[i]; i++) {
    snprintf(p, sizeof p, "%s/%s", dir, names[i]);
    if (!(f = fopen(p, "w"))) return 0;
    fclose(f);
  }
  return 1;
}

static int t_orphan_user_plist_ignored(void) {
  const char *t = getenv("TMPDIR"); char dir[1024], p[1200], cmd[1300]; user_plist *l = NULL;
  static const char *names[] = { "11111111-2222-3333-4444-555555555555.plist",
    "22222222-2222-3333-4444-555555555555.plist", "33333333-2222-3333-4444-555555555555.plist",
    "Admin.plist", "readme.txt", NULL };
  int n = -1, ok = 1;
  snprintf(dir, sizeof dir, "%s/up.XXXXXX", t && *t ? t : "/tmp");
  CHECK(mkdtemp(dir) != NULL);
  ok = touch_all(dir, names);
  ok = ok && user_plists_list(dir, &stub_map, &l, &n) == 0 && n == 2;
  /* sorted by uid; the orphan, Admin.plist and readme.txt are not there */
  ok = ok && l[0].uid == 0 && strstr(l[0].path, "/33333333-") && l[1].uid == 501
       && strcmp(l[1].path + strlen(dir), "/11111111-2222-3333-4444-555555555555.plist") == 0;
  if (l) user_plists_free(l, n);
  /* a missing directory: no users */
  l = NULL; n = -1;
  snprintf(p, sizeof p, "%s/no-such-dir", dir);
  ok = ok && user_plists_list(p, &stub_map, &l, &n) == 0 && n == 0;
  if (l) user_plists_free(l, n);
  snprintf(cmd, sizeof cmd, "rm -rf '%s'", dir);
  if (system(cmd)) {}
  return ok;
}

/* A file whose UUID maps to a uid but is not that uid's own GeneratedUID (a compatibility-UUID
 * alias) is not read by Apple, so it is ignored: the mapping must round-trip. */
static int t_alias_uuid_ignored(void) {
  const char *t = getenv("TMPDIR"); char dir[1024], cmd[1300]; user_plist *l = NULL;
  static const char *alias_only[] = { "44111111-2222-3333-4444-555555555555.plist", NULL };
  static const char *both[] = { "11111111-2222-3333-4444-555555555555.plist", NULL };
  int n = -1, ok;
  snprintf(dir, sizeof dir, "%s/ua.XXXXXX", t && *t ? t : "/tmp");
  CHECK(mkdtemp(dir) != NULL);
  ok = touch_all(dir, alias_only);
  /* the alias alone: no user */
  ok = ok && user_plists_list(dir, &stub_map, &l, &n) == 0 && n == 0;
  if (l) user_plists_free(l, n);
  /* beside the real file: the real one, whatever the names' order */
  l = NULL; n = -1;
  ok = ok && touch_all(dir, both);
  ok = ok && user_plists_list(dir, &stub_map, &l, &n) == 0 && n == 1 && l[0].uid == 501
       && strstr(l[0].path, "/11111111-") != NULL;
  if (l) user_plists_free(l, n);
  snprintf(cmd, sizeof cmd, "rm -rf '%s'", dir);
  if (system(cmd)) {}
  return ok;
}

/* A lookup error (not "no such user") in either direction fails the listing, with errno set,
 * rather than make a live user's file look like an orphan. */
static int t_mapper_error_fails_listing(void) {
  const char *t = getenv("TMPDIR"); char dir[1024], cmd[1300]; user_plist *l = NULL;
  static const char *names[] = { "11111111-2222-3333-4444-555555555555.plist", NULL };
  int n = -1, ok;
  snprintf(dir, sizeof dir, "%s/ue.XXXXXX", t && *t ? t : "/tmp");
  CHECK(mkdtemp(dir) != NULL);
  ok = touch_all(dir, names);
  stub_fail = 1; errno = 0;
  ok = ok && user_plists_list(dir, &stub_map, &l, &n) == -1 && errno == EIO && l == NULL && n == 0;
  stub_fail = 0;
  snprintf(cmd, sizeof cmd, "rm -rf '%s'", dir);
  if (system(cmd)) {}
  return ok;
}

/* out/uid/<n> exists for each of uids (an empty build) */
static int seed_uids(const char *out, const long *uids, int n) {
  resolved r; char sub[64]; int i;
  memset(&r, 0, sizeof r);
  for (i = 0; i < n; i++) {
    snprintf(sub, sizeof sub, "uid/%ld", uids[i]);
    if (write_build(out, sub, &r, "")) return 0;
  }
  return 1;
}
static int has_uid(const char *out, long uid) {
  char p[1300]; struct stat st;
  snprintf(p, sizeof p, "%s/uid/%ld/current/format", out, uid);
  return stat(p, &st) == 0;
}

/* Pruning removes uid/<n> only for users with no file, decided again under the lock: a lookup
 * error removes nothing; a file that becomes a user's after the first listing keeps its dir. */
static int t_prune_keeps_on_error_and_late_plist(void) {
  const char *t = getenv("TMPDIR"); char base[1024], ts[1100], out[1100], cmd[1300];
  static const char *names[] = { "11111111-2222-3333-4444-555555555555.plist",
                                 "55555555-2222-3333-4444-555555555555.plist", NULL };
  static const long uids[] = { 501, 502, 503 };
  int ok;
  snprintf(base, sizeof base, "%s/pr.XXXXXX", t && *t ? t : "/tmp");
  CHECK(mkdtemp(base) != NULL);
  snprintf(ts, sizeof ts, "%s/ts", base); snprintf(out, sizeof out, "%s/out", base);
  ok = mkdir(ts, 0755) == 0 && touch_all(ts, names) && seed_uids(out, uids, 3);
  /* every lookup fails: -1 (EIO), and all three dirs stay */
  stub_fail = 1; errno = 0;
  ok = ok && user_outputs_prune(out, ts, &stub_map, -1) == -1 && errno == EIO;
  stub_fail = 0;
  ok = ok && has_uid(out, 501) && has_uid(out, 502) && has_uid(out, 503);
  /* 502's file names no user at the first listing, and is 502's by the time of its removal:
   * 502 stays; 503, with no file at all, goes; 501, with its file, stays */
  stub_late = 1;
  ok = ok && user_outputs_prune(out, ts, &stub_map, -1) == 0;
  ok = ok && has_uid(out, 501) && has_uid(out, 502) && !has_uid(out, 503);
  /* with --uid: only that one is considered */
  stub_late = 0;
  ok = ok && seed_uids(out, uids + 2, 1) && user_outputs_prune(out, ts, &stub_map, 501) == 0 && has_uid(out, 503);
  ok = ok && user_outputs_prune(out, ts, &stub_map, 503) == 0 && !has_uid(out, 503) && has_uid(out, 502);
  snprintf(cmd, sizeof cmd, "rm -rf '%s'", base);
  if (system(cmd)) {}
  return ok;
}

/* out/uid/NAME as a directory holding one file */
static int stray(const char *out, const char *name) {
  char p[1300]; FILE *f;
  snprintf(p, sizeof p, "%s/uid/%s", out, name);
  if (mkdir(p, 0755) != 0) return 0;
  snprintf(p, sizeof p, "%s/uid/%s/x", out, name);
  if (!(f = fopen(p, "w"))) return 0;
  return fclose(f) == 0;
}
static int exists_uid(const char *out, const char *name) {
  char p[1300]; struct stat st;
  snprintf(p, sizeof p, "%s/uid/%s", out, name);
  return lstat(p, &st) == 0;
}

/* uid/<n> is written only as the uid's decimal, no leading zero: a uid/0501 (or uid/00) is no
 * user's output, which no consumer reads, and pruning removes it, as it does a <name>.tmp a
 * crash left; with --uid, only that uid is considered. With no uid/ at all there is nothing to
 * prune, and the user files are not even listed. */
static int t_prune_strays_and_no_needless_listing(void) {
  const char *t = getenv("TMPDIR"); char base[1024], ts[1100], out[1100], cmd[1300];
  static const char *names[] = { "11111111-2222-3333-4444-555555555555.plist", NULL };
  static const long uids[] = { 501 };
  int ok;
  snprintf(base, sizeof base, "%s/ps.XXXXXX", t && *t ? t : "/tmp");
  CHECK(mkdtemp(base) != NULL);
  snprintf(ts, sizeof ts, "%s/ts", base); snprintf(out, sizeof out, "%s/out", base);
  ok = mkdir(ts, 0755) == 0 && touch_all(ts, names);
  /* no out/ at all, then an out/ with no uid/: no listing */
  stub_calls = 0;
  ok = ok && user_outputs_prune(out, ts, &stub_map, -1) == 0 && stub_calls == 0;
  ok = ok && mkdir(out, 0755) == 0 && user_outputs_prune(out, ts, &stub_map, -1) == 0 && stub_calls == 0;
  ok = ok && seed_uids(out, uids, 1) && stray(out, "0501") && stray(out, "00") && stray(out, "503.tmp");
  /* --uid 501: the strays are no uid's, so they stay */
  ok = ok && user_outputs_prune(out, ts, &stub_map, 501) == 0;
  ok = ok && has_uid(out, 501) && exists_uid(out, "0501") && exists_uid(out, "00") && exists_uid(out, "503.tmp");
  ok = ok && user_outputs_prune(out, ts, &stub_map, -1) == 0;
  ok = ok && has_uid(out, 501) && !exists_uid(out, "0501") && !exists_uid(out, "00") && !exists_uid(out, "503.tmp")
       && !exists_uid(out, "0501.tmp");
  snprintf(cmd, sizeof cmd, "rm -rf '%s'", base);
  if (system(cmd)) {}
  return ok;
}

/* A user file that can't be opened or read: as root, the domain is void (one stderr line, uid/N
 * still written); not as root, EACCES is skipped silently (it is not this user's to read), and
 * any other failure voids. */
static int t_unreadable_user_plist_decision(void) {
  /* ENOENT is no plist; EACCES not as root is another user's file; anything
   * else fails the run (fail closed) */
  CHECK(user_unreadable_fails(1, EACCES) == 1);
  CHECK(user_unreadable_fails(1, EIO) == 1);
  CHECK(user_unreadable_fails(1, EMFILE) == 1);
  CHECK(user_unreadable_fails(1, EINTR) == 1);
  CHECK(user_unreadable_fails(1, ENOENT) == 0);
  CHECK(user_unreadable_fails(1, EISDIR) == 1);
  CHECK(user_unreadable_fails(0, EACCES) == 0);
  CHECK(user_unreadable_fails(0, EIO) == 1);
  CHECK(user_unreadable_fails(0, ENOENT) == 0);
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

/* A user's keychain is read (as root) only when its status shows a regular file that user owns:
 * not a symlink, a FIFO or a directory, and not another user's file. */
static int t_keychain_file_owned_regular(void) {
  char d[] = "/tmp/cakc.XXXXXX", f[256], l[256], sub[256], fifo[256]; struct stat st; FILE *fp; int ok = 0;
  if (!mkdtemp(d)) return 0;
  snprintf(f, sizeof f, "%s/login.keychain", d);
  snprintf(l, sizeof l, "%s/link.keychain", d);
  snprintf(sub, sizeof sub, "%s/dir.keychain", d);
  snprintf(fifo, sizeof fifo, "%s/fifo.keychain", d);
  if (!(fp = fopen(f, "w"))) goto out;
  fclose(fp);
  if (symlink(f, l) != 0 || mkdir(sub, 0755) != 0 || mkfifo(fifo, 0600) != 0) goto out;
  if (lstat(f, &st) != 0 || user_keychain_ok(&st, (long)getuid()) != 1) goto out;
  if (user_keychain_ok(&st, (long)getuid() + 1) != 0) goto out;
  if (lstat(l, &st) != 0 || user_keychain_ok(&st, (long)getuid()) != 0) goto out;
  if (lstat(sub, &st) != 0 || user_keychain_ok(&st, (long)getuid()) != 0) goto out;
  /* a FIFO, which root's open would block on, is refused by its status alone, never opened */
  if (lstat(fifo, &st) != 0 || user_keychain_ok(&st, (long)getuid()) != 0) goto out;
  ok = 1;
out:
  unlink(l); unlink(f); unlink(fifo); rmdir(sub); rmdir(d);
  return ok;
}

/* The directories on the way to a user's keychains, below their home, must be real directories that
 * user owns: a symlink there could send root's reads anywhere. Each is opened without following a
 * symlink and checked by its descriptor, and the run then stands in Keychains, so a swap after the
 * check sends it nowhere else. */
static int enters(const char *home, long uid, const char *want) {
  struct stat here, w; int cwd = open(".", O_RDONLY), r, ok;
  if (cwd < 0) return -1;
  r = user_keychain_dir_enter(home, uid);
  ok = r == 1 ? stat(".", &here) == 0 && lstat(want, &w) == 0 && here.st_dev == w.st_dev && here.st_ino == w.st_ino
              : r == 0;
  if (fchdir(cwd) != 0) ok = 0;
  close(cwd);
  return ok ? r : -1;
}

static int t_keychain_dir_owned_real(void) {
  char d[] = "/tmp/cakd.XXXXXX", p[256], q[256], o[] = "/tmp/cako.XXXXXX"; int ok = 0; long me = (long)getuid();
  if (!mkdtemp(d) || !mkdtemp(o)) return 0;
  snprintf(p, sizeof p, "%s/Library", d);
  snprintf(q, sizeof q, "%s/Library/Keychains", d);
  if (enters(d, me, q) != 0) goto out;                             /* no Library */
  if (mkdir(p, 0700) != 0) goto out;
  if (enters(d, me, q) != 0) goto out;                             /* no Keychains */
  if (symlink(o, q) != 0) goto out;
  if (enters(d, me, q) != 0) goto out;                             /* Keychains a symlink */
  if (unlink(q) != 0 || mkdir(q, 0700) != 0) goto out;
  if (enters(d, me, q) != 1) goto out;
  if (enters(d, me + 1, q) != 0) goto out;                         /* someone else's */
  if (rmdir(q) != 0 || rmdir(p) != 0 || symlink(o, p) != 0 || mkdir(q, 0700) != 0) goto out;
  if (enters(d, me, q) != 0) goto out;                             /* Library a symlink */
  ok = 1;
out:
  rmdir(q); unlink(p); rmdir(p); snprintf(q, sizeof q, "%s/Keychains", o); rmdir(q); rmdir(o); rmdir(d);
  return ok;
}

/* A user's keychain is copied for root only up to the size fstat gave when it was checked, so a
 * file that grows while it is copied copies no more; one over KEYCHAIN_MAX is never copied. */
static int t_keychain_copy_bounded(void) {
  char d[] = "/tmp/cakc.XXXXXX", src[256], out[512], buf[200]; int fd = -1, ok = 0, i; struct stat st;
  if (!mkdtemp(d)) return 0;
  snprintf(src, sizeof src, "%s/src", d);
  if ((fd = open(src, O_RDWR | O_CREAT | O_EXCL, 0600)) < 0) goto out;
  for (i = 0; i < 100; i++) buf[i] = (char)i;
  if (write(fd, buf, 100) != 100 || lseek(fd, 0, SEEK_SET) != 0) goto out;
  if (keychain_copy(fd, 10, d, out, sizeof out) != 0) goto out;          /* fstat said 10 */
  if (stat(out, &st) != 0 || st.st_size != 10 || (st.st_mode & 07777) != 0600) goto out;
  unlink(out);
  if (lseek(fd, 0, SEEK_SET) != 0 || keychain_copy(fd, 100, d, out, sizeof out) != 0) goto out;
  if (stat(out, &st) != 0 || st.st_size != 100) goto out;
  unlink(out);
  if (keychain_too_big(KEYCHAIN_MAX) || !keychain_too_big((off_t)KEYCHAIN_MAX + 1)) goto out;
  if (KEYCHAIN_MAX != 64L * 1024 * 1024) goto out;
  ok = 1;
out:
  if (fd >= 0) close(fd);
  unlink(src); rmdir(d);
  return ok;
}

/* OUTROOT/.tmp-keychains, where root copies a user's keychains, is made afresh (0700, empty) under
 * the writer's lock and removed after; whatever a killed run left there goes at the next run's
 * start (keychain_tmp_clear) or the next use. */
static int t_keychain_tmp_cleared(void) {
  char d[] = "/tmp/cakt.XXXXXX", k[256], f[300]; int ok = 0, lk = -1; struct stat st;
  if (!mkdtemp(d)) return 0;
  snprintf(k, sizeof k, "%s/.tmp-keychains", d);
  snprintf(f, sizeof f, "%s/0.keychain", k);
  if (mkdir(k, 0755) != 0 || close(open(f, O_WRONLY | O_CREAT, 0600)) != 0) goto out;
  if (keychain_tmp_clear(d) != 0 || lstat(k, &st) == 0) goto out;          /* stale: gone */
  if (keychain_tmp_clear(d) != 0) goto out;                               /* none: fine */
  if (mkdir(k, 0755) != 0 || close(open(f, O_WRONLY | O_CREAT, 0600)) != 0) goto out;
  if ((lk = keychain_tmp_open(d, f, sizeof f)) < 0 || strcmp(f, k) != 0) goto out;
  if (lstat(k, &st) != 0 || !S_ISDIR(st.st_mode) || (st.st_mode & 07777) != 0700) goto out;
  snprintf(f, sizeof f, "%s/0.keychain", k);
  if (lstat(f, &st) == 0) goto out;                                       /* stale copy gone */
  if (close(open(f, O_WRONLY | O_CREAT, 0600)) != 0) goto out;
  keychain_tmp_close(k, lk); lk = -1;
  if (lstat(k, &st) == 0) goto out;
  ok = 1;
out:
  if (lk >= 0) close(lk);
  unlink(f); rmdir(k); snprintf(f, sizeof f, "%s/.lock", d); unlink(f); rmdir(d);
  return ok;
}

/* Each user's keychains share one budget: KEYCHAIN_FILES_MAX files and KEYCHAIN_MAX bytes in all,
 * and a file already taken (same dev and inode: a hard link) is never taken again. */
static int t_keychain_budget(void) {
  keychain_budget b; struct stat st; int i;
  if (KEYCHAIN_FILES_MAX != 32) return 0;
  memset(&st, 0, sizeof st);
  keychain_budget_init(&b);
  st.st_dev = 1; st.st_ino = 7; st.st_size = 1000;
  if (keychain_budget_take(&b, &st) != KB_TAKE) return 0;
  for (i = 0; i < 100; i++) if (keychain_budget_take(&b, &st) != KB_SEEN) return 0;   /* links */
  st.st_dev = 2;                                                                  /* same inode, other device */
  if (keychain_budget_take(&b, &st) != KB_TAKE) return 0;
  for (i = 0; i < KEYCHAIN_FILES_MAX - 2; i++) {
    st.st_ino = 100 + i;
    if (keychain_budget_take(&b, &st) != KB_TAKE) return 0;
  }
  st.st_ino = 99999;
  if (keychain_budget_take(&b, &st) != KB_SPENT) return 0;                        /* the 33rd file */
  keychain_budget_init(&b);
  st.st_ino = 1; st.st_size = KEYCHAIN_MAX / 2;
  if (keychain_budget_take(&b, &st) != KB_TAKE) return 0;
  st.st_ino = 2;
  if (keychain_budget_take(&b, &st) != KB_TAKE) return 0;                         /* exactly KEYCHAIN_MAX */
  st.st_ino = 3; st.st_size = 1;
  if (keychain_budget_take(&b, &st) != KB_SPENT) return 0;                        /* one byte over, in all */
  /* a file over KEYCHAIN_MAX is never read; it counts as a file, and once seen is seen */
  keychain_budget_init(&b);
  st.st_ino = 1; st.st_size = (off_t)KEYCHAIN_MAX + 1;
  if (keychain_budget_take(&b, &st) != KB_TOOBIG || b.n != 1 || b.bytes != 0) return 0;
  if (keychain_budget_take(&b, &st) != KB_SEEN) return 0;
  for (i = 0; i < KEYCHAIN_FILES_MAX - 1; i++) {
    st.st_ino = 10 + i;
    if (keychain_budget_take(&b, &st) != KB_TOOBIG) return 0;
  }
  st.st_ino = 99; st.st_size = 1;
  if (keychain_budget_take(&b, &st) != KB_SPENT) return 0;                        /* 32 files, all too big */
  /* at most KEYCHAIN_CERTS_MAX certificates in all */
  if (KEYCHAIN_CERTS_MAX != 1024) return 0;
  keychain_budget_init(&b);
  for (i = 0; i < KEYCHAIN_CERTS_MAX; i++) if (!keychain_budget_cert(&b)) return 0;
  if (keychain_budget_cert(&b) || keychain_budget_cert(&b)) return 0;
  /* at most KEYCHAIN_NAMES_MAX names considered */
  if (KEYCHAIN_NAMES_MAX != 256) return 0;
  return 1;
}

/* keychain_tmp_open fails silently, leaving errno saying why, so its caller's line is the only one. */
static int t_keychain_tmp_open_quiet(void) {
  char d[] = "/tmp/cakq.XXXXXX", f[256], dir[512], e[] = "/tmp/cakqe.XXXXXX", got[200];
  int ok = 0, efd, save, r, en; ssize_t n;
  if (!mkdtemp(d) || (efd = mkstemp(e)) < 0) return 0;
  snprintf(f, sizeof f, "%s/file", d);
  if (close(open(f, O_WRONLY | O_CREAT, 0600)) != 0) goto out;
  fflush(stderr); save = dup(2); dup2(efd, 2);
  errno = 0;
  r = keychain_tmp_open(f, dir, sizeof dir);                          /* OUTROOT is a file */
  en = errno;
  fflush(stderr); dup2(save, 2); close(save);
  if (r != -1 || en != ENOTDIR) goto out;
  if ((n = pread(efd, got, sizeof got, 0)) != 0) goto out;
  ok = 1;
out:
  close(efd); unlink(e); unlink(f); rmdir(d);
  return ok;
}

/* Resolution is near-linear in the candidates: 20,000 distinct roots under a user's default-root
 * TrustRoot record (writable through security trust-settings-import), each anchored, resolve in
 * well under the per-user time limit. */
static double now_s(void) {
  struct timeval t; gettimeofday(&t, NULL);
  return (double)t.tv_sec + (double)t.tv_usec / 1e6;
}

static int t_resolve_many_candidates_fast(void) {
  enum { N = 20000 };
  entries es; entry *e; tsdict d; uint8_t *blob; span is, su, ser; resolved r; int i, ok = 0; size_t off;
  double t0, dt;
  if (der_cert_fields(F_root, &is, &su, &ser) != 0 || ser.n < 3) return 0;
  off = (size_t)(ser.p - F_root.p);
  e = calloc(N + 1, sizeof *e); blob = malloc((size_t)N * F_root.n);
  if (!e || !blob) { free(e); free(blob); return 0; }
  memset(&es, 0, sizeof es); es.e = e;
  memset(&d, 0, sizeof d); d.result_present = 1; d.result_numeric = 1; d.result = R_TRUST_ROOT;
  e[0].dom = D_USER; e[0].default_root = 1; e[0].dicts = &d; e[0].ndicts = 1;
  for (i = 0; i < N; i++) {
    uint8_t *c = blob + (size_t)i * F_root.n;
    memcpy(c, F_root.p, F_root.n);
    c[off + ser.n - 2] = (uint8_t)(i >> 8); c[off + ser.n - 1] = (uint8_t)i;
    c[off + ser.n - 3] = (uint8_t)(0x10 + (i >> 16));
    e[i + 1].dom = D_CAND; e[i + 1].der.p = c; e[i + 1].der.n = F_root.n; e[i + 1].der_parseable = 1;
  }
  es.n = N + 1;
  t0 = now_s();
  if (resolve(&es, NONE, 0, NULL, 0, 1, &r) != 0) goto out;
  dt = now_s() - t0;
  if (r.nk != N || r.nd != 0) { fprintf(stderr, "nk %d nd %d\n", r.nk, r.nd); resolved_free(&r); goto out; }
  resolved_free(&r);
  if (dt > 3.0) { fprintf(stderr, "resolve of %d candidates took %.2f s\n", N, dt); goto out; }
  ok = 1;
out:
  free(e); free(blob);
  return ok;
}

/* Production's watchdog: once armed, a run that outlives it exits 1 with one stderr line. */
static int t_watchdog_exits(void) {
  pid_t p; int st = 0, i;
  fflush(NULL);
  if ((p = fork()) < 0) return 0;
  if (p == 0) {
    int fd = open("/dev/null", O_WRONLY);
    if (fd >= 0) { dup2(fd, 2); close(fd); }
    watchdog_arm(1);
    for (;;) pause();
  }
  for (i = 0; i < 100; i++) {           /* at most 10 s */
    if (waitpid(p, &st, WNOHANG) == p) break;
    { struct timespec ts = { 0, 100000000L }; nanosleep(&ts, NULL); }
  }
  if (i == 100) { kill(p, SIGKILL); waitpid(p, &st, 0); return 0; }
  CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 1);
  return 1;
}

/* run_limited: a child that ends in time gives its status; one that outruns the limit is killed,
 * with 1, near the limit; one that can't be run exits 127. */
static int t_run_limited(void) {
  char *const quick[] = { "sh", "-c", "exit 3", NULL };
  char *const slow[] = { "sleep", "30", NULL };
  char *const none[] = { "none", NULL };
  int st; double t0, dt;
  CHECK(run_limited("/bin/sh", quick, 5, &st) == 0 && WIFEXITED(st) && WEXITSTATUS(st) == 3);
  t0 = now_s();
  CHECK(run_limited("/bin/sleep", slow, 1, &st) == 1);
  dt = now_s() - t0;
  CHECK(dt >= 0.9 && dt < 5.0);
  CHECK(run_limited("/nonexistent/ca-certs-none", none, 5, &st) == 0 && WIFEXITED(st) && WEXITSTATUS(st) == 127);
  return 1;
}

/* The watchdog, firing while run_limited waits, kills the child before the run exits. */
static int t_watchdog_kills_child(void) {
  char f[] = "/tmp/cawk.XXXXXX", buf[32], cmd[200]; char *sh[4];
  pid_t p, kid; int st = 0, fd, i; ssize_t n;
  if ((fd = mkstemp(f)) < 0) return 0;
  close(fd);
  snprintf(cmd, sizeof cmd, "echo $$ > %s; exec sleep 30", f);
  sh[0] = "sh"; sh[1] = "-c"; sh[2] = cmd; sh[3] = NULL;
  fflush(NULL);
  if ((p = fork()) < 0) { unlink(f); return 0; }
  if (p == 0) {
    int dn = open("/dev/null", O_WRONLY);
    if (dn >= 0) { dup2(dn, 2); close(dn); }
    watchdog_arm(1);
    (void)run_limited("/bin/sh", sh, 60, &st);
    _exit(0);
  }
  for (i = 0; i < 100; i++) {
    if (waitpid(p, &st, WNOHANG) == p) break;
    { struct timespec ts = { 0, 100000000L }; nanosleep(&ts, NULL); }
  }
  if (i == 100) { kill(p, SIGKILL); waitpid(p, &st, 0); unlink(f); return 0; }
  CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 1);
  fd = open(f, O_RDONLY); n = fd >= 0 ? read(fd, buf, sizeof buf - 1) : -1;
  if (fd >= 0) close(fd);
  unlink(f);
  CHECK(n > 0);
  buf[n] = '\0'; kid = (pid_t)atol(buf);
  CHECK(kid > 0);
  for (i = 0; i < 50 && kill(kid, 0) == 0; i++) { struct timespec ts = { 0, 100000000L }; nanosleep(&ts, NULL); }
  CHECK(kill(kid, 0) != 0);
  return 1;
}

/* discard_partial removes what a killed writer left in OUTROOT/SUB (its *.tmp), under the lock,
 * and keeps the published builds and current. */
static int t_discard_partial(void) {
  char d[] = "/tmp/cadp.XXXXXX", p[300]; struct stat st; int ok = 0;
  if (!mkdtemp(d)) return 0;
  snprintf(p, sizeof p, "%s/uid", d); mkdir(p, 0755);
  snprintf(p, sizeof p, "%s/uid/5", d); mkdir(p, 0755);
  snprintf(p, sizeof p, "%s/uid/5/build-1", d); mkdir(p, 0755);
  snprintf(p, sizeof p, "%s/uid/5/current", d); if (symlink("build-1", p) != 0) goto out;
  snprintf(p, sizeof p, "%s/uid/5/build-2.tmp", d); mkdir(p, 0755);
  snprintf(p, sizeof p, "%s/uid/5/build-2.tmp/format", d); close(open(p, O_WRONLY | O_CREAT, 0644));
  snprintf(p, sizeof p, "%s/uid/5/current.tmp", d); if (symlink("build-2", p) != 0) goto out;
  if (discard_partial(d, "uid/5") != 0) goto out;
  snprintf(p, sizeof p, "%s/uid/5/build-2.tmp", d); if (lstat(p, &st) == 0) goto out;
  snprintf(p, sizeof p, "%s/uid/5/current.tmp", d); if (lstat(p, &st) == 0) goto out;
  snprintf(p, sizeof p, "%s/uid/5/build-1", d); if (lstat(p, &st) != 0) goto out;
  snprintf(p, sizeof p, "%s/uid/5/current", d); if (lstat(p, &st) != 0) goto out;
  if (discard_partial(d, "uid/6") != 0) goto out;                            /* none: fine */
  ok = 1;
out:
  snprintf(p, sizeof p, "rm -rf '%s'", d); if (system(p) != 0) ok = 0;
  return ok;
}

/* A user's child's wait status, as the parent reads it: published (0), failed (1), "stop the run"
 * (its exit status 3 only), or rejected its arguments (2: usage), which is no reason to stop. */
static int t_child_result(void) {
  int st;
  pid_t p;
  CHECK(CHILD_STOP_RUN == 3);
  for (st = 0; st < 5; st++) {
    int got;
    fflush(NULL);
    if ((p = fork()) == 0) _exit(st);
    if (p < 0 || waitpid(p, &got, 0) != p) return 0;
    CHECK(child_result(got) == (st == 0 ? CR_OK : st == 2 ? CR_USAGE : st == 3 ? CR_STOP : CR_FAILED));
  }
  fflush(NULL);
  if ((p = fork()) == 0) _exit(127);                 /* run_limited's child whose exec failed */
  if (p < 0 || waitpid(p, &st, 0) != p) return 0;
  CHECK(child_result(st) == CR_NOEXEC);
  fflush(NULL);
  if ((p = fork()) == 0) { raise(SIGKILL); _exit(0); }
  if (p < 0 || waitpid(p, &st, 0) != p) return 0;
  CHECK(child_result(st) == CR_DIED);
  return 1;
}

/* The watchdog's time left; unarmed, none is counted. */
static int t_watchdog_left(void) {
  pid_t p; int st;
  CHECK(watchdog_left() < 0);
  fflush(NULL);
  if ((p = fork()) == 0) {
    long l;
    watchdog_arm(30);
    l = watchdog_left();
    alarm(0);
    _exit(l >= 29 && l <= 30 ? 0 : 1);
  }
  if (p < 0 || waitpid(p, &st, 0) != p) return 0;
  CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
  return 1;
}

/* current_build: the number of the build OUTROOT/SUB/current names, else 0. */
static int t_current_build(void) {
  char d[] = "/tmp/cacb.XXXXXX", p[300]; int ok = 0;
  if (!mkdtemp(d)) return 0;
  if (current_build(d, "system") != 0) goto out;
  snprintf(p, sizeof p, "%s/system", d); mkdir(p, 0755);
  snprintf(p, sizeof p, "%s/system/current", d); if (symlink("build-17", p) != 0) goto out;
  if (current_build(d, "system") != 17) goto out;
  unlink(p); if (symlink("junk", p) != 0) goto out;
  if (current_build(d, "system") != 0) goto out;
  ok = 1;
out:
  snprintf(p, sizeof p, "rm -rf '%s'", d); if (system(p) != 0) ok = 0;
  return ok;
}

/* Runs f with stderr into a file; the number of lines it wrote, with the text in buf. */
static int stderr_lines(int (*f)(void *), void *ctx, int *ret, char *buf, size_t bn) {
  char path[] = "/tmp/caerr.XXXXXX"; int fd = mkstemp(path), save, n = 0; ssize_t r; size_t i;
  if (fd < 0) return -1;
  fflush(stderr);
  save = dup(2); dup2(fd, 2);
  *ret = f(ctx);
  fflush(stderr);
  dup2(save, 2); close(save);
  lseek(fd, 0, SEEK_SET);
  r = read(fd, buf, bn - 1);
  buf[r > 0 ? r : 0] = '\0';
  for (i = 0; buf[i]; i++) n += buf[i] == '\n';
  close(fd); unlink(path);
  return n;
}

static int still_gone_eio(long uid, void *ctx) { (void)uid; (void)ctx; errno = EIO; return -1; }
static int remove_503_eio(void *ctx) { return remove_uid_if((const char *)ctx, 503, still_gone_eio, NULL); }

/* A removal whose recheck fails keeps the dir and says so in one stderr line naming it. */
static int t_remove_uid_if_error_one_line(void) {
  const char *t = getenv("TMPDIR"); char base[1024], out[1100], buf[2048], want[1200], cmd[1200];
  static const long uids[] = { 503 }; int ret = 0, n;
  snprintf(base, sizeof base, "%s/re.XXXXXX", t && *t ? t : "/tmp");
  CHECK(mkdtemp(base) != NULL);
  snprintf(out, sizeof out, "%s/out", base);
  CHECK(seed_uids(out, uids, 1));
  n = stderr_lines(remove_503_eio, out, &ret, buf, sizeof buf);
  snprintf(want, sizeof want, "%s/uid/503", out);
  snprintf(cmd, sizeof cmd, "rm -rf '%s'", base);
  CHECK(ret == -1 && n == 1 && strstr(buf, want) != NULL);
  CHECK(has_uid(out, 503));
  if (system(cmd)) {}
  return 1;
}

/* --standalone's tree rule, openssl35's (patch 0004): a real directory (or, where a file is read, a
 * regular file), owned by root or by the invoking user, writable only by its owner. */
static int t_standalone_path_rule(void) {
  struct stat st; long me = 501;
  memset(&st, 0, sizeof st);
  st.st_mode = S_IFDIR | 0755; st.st_uid = 501;
  CHECK(standalone_path_rule(&st, 0, me) == SR_OK);
  st.st_uid = 0;
  CHECK(standalone_path_rule(&st, 0, me) == SR_OK);                  /* root's */
  st.st_uid = 502;
  CHECK(standalone_path_rule(&st, 0, me) == SR_OWNER);               /* another user's */
  st.st_uid = 501; st.st_mode = S_IFDIR | 0775;
  CHECK(standalone_path_rule(&st, 0, me) == SR_WRITABLE);            /* umask 002 */
  st.st_mode = S_IFDIR | 0757;
  CHECK(standalone_path_rule(&st, 0, me) == SR_WRITABLE);
  st.st_mode = S_IFDIR | 0700;
  CHECK(standalone_path_rule(&st, 0, me) == SR_OK);
  st.st_mode = S_IFLNK | 0755;
  CHECK(standalone_path_rule(&st, 0, me) == SR_SYMLINK);
  CHECK(standalone_path_rule(&st, 1, me) == SR_SYMLINK);
  st.st_mode = S_IFREG | 0644;
  CHECK(standalone_path_rule(&st, 0, me) == SR_TYPE);                /* a file where a directory goes */
  CHECK(standalone_path_rule(&st, 1, me) == SR_OK);
  st.st_mode = S_IFREG | 0664;
  CHECK(standalone_path_rule(&st, 1, me) == SR_WRITABLE);
  st.st_mode = S_IFDIR | 0755;
  CHECK(standalone_path_rule(&st, 1, me) == SR_TYPE);
  return 1;
}

/* The tree is the parent of the program's own directory. */
static int t_standalone_tree_of(void) {
  char *t = NULL, *d = NULL; int ok = 0;
  if (standalone_tree_of("/a b/ca-certs-1/libexec/ca-certs-compile", &t, &d) != 0) goto out;
  if (strcmp(t, "/a b/ca-certs-1") != 0 || strcmp(d, "/a b/ca-certs-1/libexec") != 0) goto out;
  free(t); free(d); t = d = NULL;
  if (standalone_tree_of("/libexec/ca-certs-compile", &t, &d) != -1) goto out;   /* no tree above / */
  if (standalone_tree_of("/ca-certs-compile", &t, &d) != -1) goto out;
  if (standalone_tree_of("ca-certs-compile", &t, &d) != -1) goto out;
  ok = 1;
out:
  free(t); free(d);
  return ok;
}

/* Each path the mode uses is held to the rule; the first that fails is named with the rule. */
static int t_standalone_tree_check(void) {
  char d[] = "/tmp/castree.XXXXXX", p[512], err[1024]; const char *dirs[] = {
    "libexec", "share", "share/ca-certs", "share/ca-certs/mavericks-109-roots",
    "share/ca-certs/mavericks-109-roots/certs" };
  long me = (long)getuid(); int i, ok = 0; FILE *f;
  if (!mkdtemp(d) || chmod(d, 0755) != 0) return 0;
  for (i = 0; i < (int)(sizeof dirs / sizeof dirs[0]); i++) {
    snprintf(p, sizeof p, "%s/%s", d, dirs[i]);
    if (mkdir(p, 0755) != 0 || chmod(p, 0755) != 0) goto out;
  }
  snprintf(p, sizeof p, "%s/libexec", d);
  if (standalone_tree_check(d, p, me, err, sizeof err) != -1 || !strstr(err, "SystemTrustSettings.plist")) goto out;
  snprintf(p, sizeof p, "%s/share/ca-certs/mavericks-109-roots/SystemTrustSettings.plist", d);
  if (!(f = fopen(p, "w"))) goto out;
  fclose(f);
  if (chmod(p, 0644) != 0) goto out;
  snprintf(p, sizeof p, "%s/libexec", d);
  if (standalone_tree_check(d, p, me, err, sizeof err) != 0) { fprintf(stderr, "%s\n", err); goto out; }
  /* the optional ones, when present, are held to it too */
  snprintf(p, sizeof p, "%s/var", d);
  if (mkdir(p, 0775) != 0 || chmod(p, 0775) != 0) goto out;
  snprintf(p, sizeof p, "%s/libexec", d);
  if (standalone_tree_check(d, p, me, err, sizeof err) != -1) goto out;
  snprintf(p, sizeof p, "%s/var", d);
  if (!strstr(err, p) || !strstr(err, "writable")) goto out;
  if (chmod(p, 0755) != 0) goto out;
  snprintf(p, sizeof p, "%s/var/trust", d);
  if (symlink("/tmp", p) != 0) goto out;
  snprintf(p, sizeof p, "%s/libexec", d);
  if (standalone_tree_check(d, p, me, err, sizeof err) != -1 || !strstr(err, "symlink")) goto out;
  snprintf(p, sizeof p, "%s/var/trust", d);
  unlink(p);
  if (!(f = fopen(p, "w"))) goto out;
  fclose(f);
  snprintf(p, sizeof p, "%s/libexec", d);
  if (standalone_tree_check(d, p, me, err, sizeof err) != -1 || !strstr(err, "not a directory")) goto out;
  ok = 1;
out:
  snprintf(p, sizeof p, "rm -rf '%s'", d);
  if (system(p) != 0) ok = 0;
  return ok;
}

/* --standalone fails closed on a trust-settings read that failed: sec_export's -1 (any status but
 * errSecNoTrustSettings) fails the run, where production skips that domain. */
static int t_standalone_export_action(void) {
  CHECK(standalone_export_action(1) == SX_APPLY);
  CHECK(standalone_export_action(0) == SX_NONE);    /* errSecNoTrustSettings: no settings */
  CHECK(standalone_export_action(-1) == SX_FAIL);   /* any other status: the run fails */
  CHECK(standalone_export_action(-2) == SX_OOM);
  return 1;
}

#define RUN(name) do { if (t_##name()) printf("ok %s\n", #name); else { printf("not ok %s\n", #name); failures++; } } while (0)

int main(int argc, char **argv) {
  if (argc != 2) { fprintf(stderr, "usage: unit FIXTURE_DIR\n"); return 2; }
  fixdir = argv[1];
  RUN(sha_vectors);
  RUN(der_fields_selfsigned);
  RUN(der_fields_intermediate);
  RUN(der_garbage);
  RUN(der_rejects_malformed);
  RUN(der_rejects_nonminimal_length);
  RUN(is_root_cert_normalizes);
  RUN(pem_crlf_and_trailer);
  RUN(pem_callback_stop_and_empty_block);
  if (!setup_case()) { fprintf(stderr, "cannot set up case dir\n"); teardown_case(); return 2; }
  RUN(parse_minimal);
  RUN(parse_empty_array);
  RUN(parse_missing_and_unparseable);
  RUN(parse_absolute_cert_paths);
  RUN(parse_signed_allowederror);
  RUN(parse_domain_fails);
  RUN(parse_rejects_unknown_key);
  RUN(parse_tabs_and_crlf);
  RUN(parse_failure_after_dicts);
  RUN(parse_line_limits);
  RUN(ssl_result_rules);
  teardown_case();
  if (!load_fixtures()) { fprintf(stderr, "cannot load fixtures\n"); return 2; }
  RUN(user_definitive_beats_admin);
  RUN(user_unspecified_falls_through);
  RUN(system_is_trustroot);
  RUN(trustroot_anchors_any);
  RUN(trustasroot_anchors_either);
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
  RUN(system_record_rules);
  RUN(default_root_record);
  RUN(default_root_after_key_only_record);
  RUN(default_root_uses_is_root_cert);
  RUN(default_root_reaches_ber_root);
  RUN(invalid_record_anchors);
  RUN(trusted_result_anchors_any);
  RUN(result_out_of_range_decides);
  RUN(entries_add_in_memory);
  RUN(unread_settings_unspecified);
  RUN(plist_xml_subset);
  RUN(plist_parse_export_fixture);
  RUN(plist_policy_oid_ssl);
  RUN(policystring_host);
  RUN(plist_policystring_skips);
  RUN(plist_result_nonnumber_voids);
  RUN(plist_result_real_whole_is_numeric);
  RUN(plist_lossy_result_voids);
  RUN(plist_empty_and_missing_settings_trustroot);
  RUN(plist_nondict_element_voids_domain);
  RUN(plist_void_drops_other_denies);
  RUN(plist_missing_moddate_voids);
  RUN(plist_version_0_voids);
  RUN(plist_version_2_voids);
  RUN(plist_nonhex_key_ignored);
  RUN(plist_lowercase_key_ignored);
  RUN(plist_default_root_record);
  RUN(plist_result_out_of_range);
  RUN(candidate_sha1_match_wrong_issuer_ignored);
  RUN(candidate_sha1_match_wrong_serial_ignored);
  RUN(candidate_issuer_prefix_rejected);
  RUN(candidate_serial_leading_zero_rejected);
  RUN(candidate_match_gives_bytes);
  RUN(no_candidate_deny_is_sha1);
  RUN(plist_rejects_garbage);
  RUN(plist_node_cap);
  RUN(plist_many_keys_fast);
  RUN(duplicate_key_last_wins);
  RUN(entries_truncate_keeps_head);
  RUN(user_plist_filename_filter);
  RUN(orphan_user_plist_ignored);
  RUN(alias_uuid_ignored);
  RUN(mapper_error_fails_listing);
  RUN(prune_keeps_on_error_and_late_plist);
  RUN(prune_strays_and_no_needless_listing);
  RUN(unreadable_user_plist_decision);
  RUN(remove_uid_removes_dir);
  RUN(keychain_file_owned_regular);
  RUN(keychain_dir_owned_real);
  RUN(keychain_copy_bounded);
  RUN(keychain_tmp_cleared);
  RUN(keychain_budget);
  RUN(keychain_tmp_open_quiet);
  RUN(resolve_many_candidates_fast);
  RUN(run_limited);
  RUN(watchdog_kills_child);
  RUN(discard_partial);
  RUN(child_result);
  RUN(watchdog_left);
  RUN(current_build);
  RUN(watchdog_exits);
  RUN(remove_uid_if_error_one_line);
  RUN(standalone_path_rule);
  RUN(standalone_tree_of);
  RUN(standalone_tree_check);
  RUN(standalone_export_action);
  return failures ? 1 : 0;
}
