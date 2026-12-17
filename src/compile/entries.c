#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "entries.h"
#include "der.h"

static void seterr(char *err, size_t n, int line, const char *msg) {
  if (err && n) snprintf(err, n, "line %d: %s", line, msg);
}

static int hexval(int c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

/* an optionally signed decimal: KeyUsage and AllowedError are SInt32s, AllowedError negative in practice */
static int is_number(const char *s) {
  if (*s == '-') s++;
  if (!*s) return 0;
  for (; *s; s++) if (!isdigit((unsigned char)*s)) return 0;
  return 1;
}

static int read_file(const char *path, uint8_t **buf, size_t *n) {
  FILE *f = fopen(path, "rb");
  uint8_t *b = NULL; size_t cap = 0, len = 0, r;
  if (!f) return -1;
  do {
    if (len + 4096 > cap) {
      uint8_t *nb = realloc(b, cap ? cap * 2 : 8192);
      if (!nb) { free(b); fclose(f); return -1; }
      b = nb; cap = cap ? cap * 2 : 8192;
    }
    r = fread(b + len, 1, 4096, f); len += r;
  } while (r);
  if (ferror(f)) { free(b); fclose(f); return -1; }
  fclose(f);
  if (!b) { b = malloc(1); if (!b) return -1; }
  *buf = b; *n = len; return 0;
}

static int parse_domain(const char *s, enum domain *d) {
  if (!strcmp(s, "user")) *d = D_USER;
  else if (!strcmp(s, "admin")) *d = D_ADMIN;
  else if (!strcmp(s, "system")) *d = D_SYSTEM;
  else return -1;
  return 0;
}

/* one dict: comma-separated key:value */
static int parse_dict(char *s, tsdict *d) {
  memset(d, 0, sizeof *d);
  if (!*s) return -1;
  while (s) {
    char *next = strchr(s, ','), *colon;
    const char *k, *v;
    if (next) *next++ = 0;
    colon = strchr(s, ':');
    if (!colon) return -1;
    *colon = 0; k = s; v = colon + 1;
    if (!strcmp(k, "result")) {
      d->result_present = 1;
      if (!strcmp(v, "TrustRoot")) { d->result_numeric = 1; d->result = R_TRUST_ROOT; }
      else if (!strcmp(v, "TrustAsRoot")) { d->result_numeric = 1; d->result = R_TRUST_AS_ROOT; }
      else if (!strcmp(v, "Deny")) { d->result_numeric = 1; d->result = R_DENY; }
      else if (!strcmp(v, "Unspecified")) { d->result_numeric = 1; d->result = R_UNSPECIFIED; }
      else if (!strcmp(v, "bogus")) { d->result_numeric = 0; d->result = 0; }
      else return -1;
    } else if (!strcmp(k, "policy")) {
      d->policy_present = 1;
      if (!strcmp(v, "ssl")) d->policy_ssl = 1;
      else if (!strcmp(v, "other")) d->policy_ssl = 0;
      else return -1;
    } else if (!strcmp(k, "policystring")) {
      tsdict_policystring(d, (const uint8_t *)v, strlen(v));
    } else if (!strcmp(k, "application")) {
      /* ignored by resolution */
    } else if (!strcmp(k, "keyusage") || !strcmp(k, "allowederror")) {
      /* validated, not stored: resolution ignores both */
      if (!is_number(v)) return -1;
    } else return -1;
    s = next;
  }
  return 0;
}

static int parse_settings(char *s, entry *e) {
  if (!strcmp(s, "[]")) { e->empty_array = 1; return 0; }
  while (s) {
    char *next = strchr(s, ';'); tsdict *nd;
    if (next) *next++ = 0;
    nd = realloc(e->dicts, (size_t)(e->ndicts + 1) * sizeof *nd);
    if (!nd) return -1;
    e->dicts = nd;
    if (parse_dict(s, &e->dicts[e->ndicts]) < 0) return -1;
    e->ndicts++;
    s = next;
  }
  return 0;
}

static int parse_entry(char *rest, const char *casedir, entry *e, const char **why) {
  char *dom, *cert, *settings;
  memset(e, 0, sizeof *e);
  dom = strtok(rest, " \t");
  cert = strtok(NULL, " \t");
  settings = strtok(NULL, " \t");
  if (!dom || !cert || !settings || strtok(NULL, " \t")) { *why = "entry needs <domain> <cert> <settings>"; return -1; }
  if (parse_domain(dom, &e->dom) < 0) { *why = "bad domain"; return -1; }
  if (!strncmp(cert, "missing:", 8)) {
    const char *h = cert + 8; int i;
    if (strlen(h) != 40) { *why = "missing: needs 40 hex digits"; return -1; }
    for (i = 0; i < 20; i++) {
      int a = hexval(h[2 * i]), b = hexval(h[2 * i + 1]);
      if (a < 0 || b < 0) { *why = "missing: needs 40 hex digits"; return -1; }
      e->sha1[i] = (uint8_t)(a * 16 + b);
    }
    e->have_sha1 = 1;
  } else {
    const char *rel = cert; char *path; uint8_t *buf; size_t n; span s, i1, s1, s2;
    int unp = !strncmp(cert, "unparseable:", 12);
    if (unp) rel = cert + 12;
    else if (strncmp(cert, "certs/", 6) && cert[0] != '/') { *why = "bad cert"; return -1; }
    if (!*rel) { *why = "bad cert"; return -1; }
    /* an absolute path (the shared runner's) stands as it is; anything else is from casedir. A
     * test's own file names what it reads, so "certs/../x" is not refused: it is no boundary. */
    path = malloc(strlen(casedir) + strlen(rel) + 2);
    if (!path) { *why = "out of memory"; return -1; }
    if (rel[0] == '/') strcpy(path, rel);
    else sprintf(path, "%s/%s", casedir, rel);
    if (read_file(path, &buf, &n) < 0) { free(path); *why = "cannot read cert file"; return -1; }
    free(path);
    e->der.p = buf; e->der.n = n;
    s.p = buf; s.n = n;
    e->der_parseable = der_cert_fields(s, &i1, &s1, &s2) == 0;
  }
  if (parse_settings(settings, e) < 0) { *why = "bad settings"; return -1; }
  return 0;
}

void entries_truncate(entries *e, int n) {
  int i;
  if (n < 0) n = 0;
  for (i = n; i < e->n; i++) { free((void *)e->e[i].der.p); free(e->e[i].dicts); }
  if (n < e->n) e->n = n;
}

void entries_free(entries *e) {
  int i;
  for (i = 0; i < e->n; i++) { free((void *)e->e[i].der.p); free(e->e[i].dicts); }
  free(e->e); e->e = NULL; e->n = 0;
}

entry *entries_add_der(entries *es, enum domain d, const uint8_t *der, size_t n) {
  entry *ne = realloc(es->e, (size_t)(es->n + 1) * sizeof *ne), *e;
  uint8_t *copy; span s, i1, s1, s2;
  if (!ne) return NULL;
  es->e = ne;
  if (!(copy = malloc(n ? n : 1))) return NULL;
  if (n) memcpy(copy, der, n);
  e = &es->e[es->n++];
  memset(e, 0, sizeof *e);
  e->dom = d;
  e->der.p = copy; e->der.n = n;
  s.p = copy; s.n = n;
  e->der_parseable = der_cert_fields(s, &i1, &s1, &s2) == 0;
  return e;
}

tsdict *entry_add_dict(entry *e) {
  tsdict *nd = realloc(e->dicts, (size_t)(e->ndicts + 1) * sizeof *nd);
  if (!nd) return NULL;
  e->dicts = nd;
  memset(&nd[e->ndicts], 0, sizeof *nd);
  return &nd[e->ndicts++];
}

/* The next line of f into line (cap bytes), its newline dropped and NUL-terminated: 1, 0 at the
 * end of the file, -1 when it holds more than cap - 1 bytes, -2 when it holds a NUL byte, -3 on a
 * read error. Either of -1 and -2 still reads the whole line. */
static int get_line(FILE *f, char *line, size_t cap, size_t *len) {
  size_t l = 0; int c, any = 0, over = 0, nul = 0;
  while ((c = getc(f)) != EOF) {
    any = 1;
    if (c == '\n') break;
    if (c == '\0') nul = 1;
    if (l + 1 < cap) line[l++] = (char)c;
    else over = 1;
  }
  if (ferror(f)) return -3;
  line[l] = '\0'; *len = l;
  if (!any) return 0;
  return over ? -1 : nul ? -2 : 1;
}

int entries_parse_file(const char *path, const char *casedir, entries *out, char *err, size_t errlen) {
  FILE *f = fopen(path, "r");
  char line[8192]; int ln = 0, got; size_t l;
  memset(out, 0, sizeof *out);
  if (err && errlen) err[0] = 0;
  if (!f) { if (err && errlen) snprintf(err, errlen, "cannot open %s", path); return -1; }
  while ((got = get_line(f, line, sizeof line, &l)) != 0) {
    char *s = line; const char *why = "bad line";
    ln++;
    if (got == -1) { seterr(err, errlen, ln, "line too long (more than 8191 bytes)"); goto bad; }
    if (got == -2) { seterr(err, errlen, ln, "a NUL byte"); goto bad; }
    if (got == -3) { seterr(err, errlen, ln, "read error"); goto bad; }
    while (l && (line[l - 1] == '\r' || line[l - 1] == ' ' || line[l - 1] == '\t')) line[--l] = 0;
    while (*s == ' ' || *s == '\t') s++;
    if (!*s || *s == '#') continue;
    if (!strncmp(s, "entry=", 6)) {
      entry *ne = realloc(out->e, (size_t)(out->n + 1) * sizeof *ne);
      if (!ne) { seterr(err, errlen, ln, "out of memory"); goto bad; }
      out->e = ne;
      if (parse_entry(s + 6, casedir, &out->e[out->n], &why) < 0) {
        free((void *)out->e[out->n].der.p); free(out->e[out->n].dicts);
        seterr(err, errlen, ln, why); goto bad;
      }
      out->n++;
    } else if (!strncmp(s, "domain-fails=", 13)) {
      enum domain d;
      if (parse_domain(s + 13, &d) < 0) { seterr(err, errlen, ln, "bad domain"); goto bad; }
      out->domain_fails[d] = 1;
    } else { seterr(err, errlen, ln, "unknown key"); goto bad; }
  }
  fclose(f);
  return 0;
bad:
  fclose(f);
  return -1;
}

void tsdict_policystring(tsdict *d, const uint8_t *s, size_t n) {
  size_t i;
  d->has_policystring = 1;
  d->host[0] = 0;
  if (n && s[n - 1] == '.') n--;
  if (!n || n >= sizeof d->host || s[n - 1] == '.') return;
  for (i = 0; i < n; i++) {
    unsigned c = s[i];
    if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_')) {
      d->host[0] = 0;
      return;
    }
    d->host[i] = (char)c;
  }
  d->host[n] = 0;
}

int tsdicts_ssl_match(const entry *e, enum result *out) {
  return tsdicts_host_match(e, NULL, out);
}

int tsdicts_host_match(const entry *e, const char *host, enum result *out) {
  int i, found = 0, r = R_INVALID;
  if (e->empty_array) { *out = R_TRUST_ROOT; return 1; }
  for (i = 0; i < e->ndicts && (r == R_INVALID || r == R_UNSPECIFIED); i++) {
    const tsdict *d = &e->dicts[i];
    if (d->policy_present && !d->policy_ssl) continue;
    if (d->has_policystring && (!host || !d->host[0] || strcmp(host, d->host))) continue;
    found = 1;
    if (!d->result_present) r = R_TRUST_ROOT;
    else if (!d->result_numeric) r = R_INVALID;
    else r = d->result;
  }
  *out = found ? (enum result)r : R_UNSPECIFIED;
  return found;
}

enum result tsdicts_ssl_result(const entry *e) {
  enum result r;
  tsdicts_ssl_match(e, &r);
  return r;
}
