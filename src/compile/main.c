/* ca-certs-compile: the spec's "Command line". Portable mode (--entries) runs anywhere;
 * production mode (no --entries) reads Security.framework and is macOS-only. */
#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include "entries.h"
#include "pem.h"
#include "resolve.h"
#include "write.h"

static const char usage_text[] =
  "usage: ca-certs-compile [--uid N] [--out DIR]\n"
  "       ca-certs-compile --entries FILE --bundle PATH --distrust DIR --blocked DIR --out DIR [--uid N]\n";

static int usage(const char *why, const char *arg) {
  fprintf(stderr, "ca-certs-compile: %s%s\n%s", why, arg ? arg : "", usage_text);
  return 2;
}

/* --- a list of strings --- */
typedef struct { char **v; int n, cap; } strs;

static int strs_add(strs *l, char *s) {
  if (!s) return -1;
  if (l->n == l->cap) {
    int nc = l->cap ? l->cap * 2 : 16;
    char **nv = realloc(l->v, (size_t)nc * sizeof *nv);
    if (!nv) { free(s); return -1; }
    l->v = nv; l->cap = nc;
  }
  l->v[l->n++] = s;
  return 0;
}
static void strs_free(strs *l) {
  int i;
  for (i = 0; i < l->n; i++) free(l->v[i]);
  free(l->v);
}
static int cmp_str(const void *a, const void *b) {
  return strcmp(*(char *const *)a, *(char *const *)b);
}
static char *dupstr(const char *s) {
  char *d = malloc(strlen(s) + 1);
  if (d) strcpy(d, s);
  return d;
}

/* --- a list of owned DERs --- */
typedef struct { span *v; int n, cap; } spans;

static int spans_cb(span der, void *ctx) {
  spans *l = ctx; uint8_t *c;
  if (l->n == l->cap) {
    int nc = l->cap ? l->cap * 2 : 64;
    span *nv = realloc(l->v, (size_t)nc * sizeof *nv);
    if (!nv) return 1;
    l->v = nv; l->cap = nc;
  }
  if (!(c = malloc(der.n ? der.n : 1))) return 1;
  memcpy(c, der.p, der.n);
  l->v[l->n].p = c; l->v[l->n].n = der.n; l->n++;
  return 0;
}
static void spans_free(spans *l) {
  int i;
  for (i = 0; i < l->n; i++) free((void *)l->v[i].p);
  free(l->v);
}
static int count_cb(span der, void *ctx) { (void)der; (void)ctx; return 0; }

/* Reads all of fd into *out (NUL-terminated, length *n). 0, or -1 with errno set. */
static int slurp_fd(int fd, uint8_t **out, size_t *n) {
  size_t cap = 0, len = 0; uint8_t *b = NULL, *nb;
  for (;;) {
    ssize_t r;
    if (len + 4097 > cap) {
      cap = cap ? cap * 2 : 65536;
      if (!(nb = realloc(b, cap))) { free(b); errno = ENOMEM; return -1; }
      b = nb;
    }
    r = read(fd, b + len, cap - len - 1);
    if (r < 0) {
      if (errno == EINTR) continue;
      free(b); return -1;
    }
    if (r == 0) break;
    len += (size_t)r;
  }
  b[len] = '\0';
  *out = b; *n = len;
  return 0;
}

/* "<path> <size> <mtime-seconds>" */
static int add_input(strs *inputs, const char *path, const struct stat *st) {
  size_t n = strlen(path) + 64; char *s = malloc(n);
  if (s) snprintf(s, n, "%s %lld %lld", path, (long long)st->st_size, (long long)st->st_mtime);
  return strs_add(inputs, s);
}

static int ends_pem(const char *name) {
  size_t l = strlen(name);
  return l > 4 && strcmp(name + l - 4, ".pem") == 0;
}

/* Every *.pem in DIR, each holding one or more certificates, into certs. A missing directory,
 * an unreadable file or one without certificates is an error. */
static int read_deny_dir(const char *flag, const char *dir, spans *certs, strs *inputs) {
  DIR *d; struct dirent *de; strs names = { NULL, 0, 0 }; int i, rc = -1;
  if (!(d = opendir(dir))) {
    fprintf(stderr, "ca-certs-compile: %s %s: %s\n", flag, dir, strerror(errno));
    return -1;
  }
  while ((de = readdir(d))) {
    if (ends_pem(de->d_name) && strs_add(&names, dupstr(de->d_name))) {
      fprintf(stderr, "ca-certs-compile: out of memory\n"); closedir(d); goto out;
    }
  }
  closedir(d);
  if (names.n) qsort(names.v, (size_t)names.n, sizeof *names.v, cmp_str);
  for (i = 0; i < names.n; i++) {
    size_t pn = strlen(dir) + strlen(names.v[i]) + 2, len; char *path = malloc(pn);
    uint8_t *text; int fd, got; struct stat st; span t;
    if (!path) { fprintf(stderr, "ca-certs-compile: out of memory\n"); goto out; }
    snprintf(path, pn, "%s/%s", dir, names.v[i]);
    if ((fd = open(path, O_RDONLY)) < 0 || fstat(fd, &st) != 0 || slurp_fd(fd, &text, &len) != 0) {
      fprintf(stderr, "ca-certs-compile: %s: %s\n", path, strerror(errno));
      if (fd >= 0) close(fd);
      free(path); goto out;
    }
    close(fd);
    t.p = text; t.n = len;
    got = pem_each_cert(t, spans_cb, certs);
    free(text);
    if (got <= 0) {
      fprintf(stderr, "ca-certs-compile: %s: no readable certificate\n", path);
      free(path); goto out;
    }
    if (add_input(inputs, path, &st)) { fprintf(stderr, "ca-certs-compile: out of memory\n"); free(path); goto out; }
    free(path);
  }
  rc = 0;
out:
  strs_free(&names);
  return rc;
}

/* The shipped bundle: absent (ENOENT) is silent; present but unreadable, malformed or
 * certificate-free is "bad", given one stderr line naming it. *ok is 1 only for a good one. */
static int read_bundle(const char *path, uint8_t **text, size_t *len, int *ok, strs *inputs) {
  int fd; struct stat st;
  *text = NULL; *len = 0; *ok = 0;
  if ((fd = open(path, O_RDONLY)) < 0 && errno == ENOENT) return 0;
  if (fd >= 0 && fstat(fd, &st) == 0) {
    if (add_input(inputs, path, &st)) { close(fd); fprintf(stderr, "ca-certs-compile: out of memory\n"); return -1; }
    if (slurp_fd(fd, text, len) == 0) {
      span t; t.p = *text; t.n = *len;
      *ok = pem_each_cert(t, count_cb, NULL) > 0;
    }
  }
  if (fd >= 0) close(fd);
  if (!*ok)
    fprintf(stderr, "ca-certs-compile: %s: bundle unreadable or malformed; publishing no bundle anchors\n", path);
  return 0;
}

static int parse_uid(const char *s, long *uid) {
  long v = 0;
  if (!*s) return -1;
  for (; *s; s++) {
    if (*s < '0' || *s > '9') return -1;
    v = v * 10 + (*s - '0');
    if (v > 2147483647L) return -1;
  }
  *uid = v;
  return 0;
}

int main(int argc, char **argv) {
  /* Options, each taking one value. Add a flag by adding a row. */
  const char *o_entries = NULL, *o_bundle = NULL, *o_distrust = NULL, *o_blocked = NULL,
             *o_out = NULL, *o_uid = NULL;
  struct { const char *name; const char **val; } opts[] = {
    { "--entries", &o_entries }, { "--bundle", &o_bundle }, { "--distrust", &o_distrust },
    { "--blocked", &o_blocked }, { "--out", &o_out }, { "--uid", &o_uid },
  };
  const int nopts = (int)(sizeof opts / sizeof opts[0]);
  entries ents; resolved r; spans ca = { NULL, 0, 0 }; strs inputs = { NULL, 0, 0 };
  uint8_t *btext = NULL; size_t blen = 0; int bok = 0, i, k, rc = 1;
  char err[512], *casedir = NULL, *slash, sub[64], *itext = NULL; size_t ilen = 0;
  long uid = -1; span bt;

  for (i = 1; i < argc; i++) {
    for (k = 0; k < nopts && strcmp(argv[i], opts[k].name) != 0; k++) {}
    if (k == nopts) return usage("unknown argument: ", argv[i]);
    if (i + 1 >= argc) return usage("missing value for ", argv[i]);
    if (*opts[k].val) return usage("repeated ", argv[i]);
    *opts[k].val = argv[++i];
  }
  if (o_uid && parse_uid(o_uid, &uid)) return usage("--uid wants a number: ", o_uid);
  if (!o_entries) return usage("production mode (no --entries) is not available in this build", NULL);
  if (!o_bundle) return usage("portable mode needs ", "--bundle");
  if (!o_distrust) return usage("portable mode needs ", "--distrust");
  if (!o_blocked) return usage("portable mode needs ", "--blocked");
  if (!o_out) return usage("portable mode needs ", "--out");

  memset(&ents, 0, sizeof ents);
  memset(&r, 0, sizeof r);
  /* --entries cert paths are relative to the file's directory. */
  if (!(casedir = malloc(strlen(o_entries) + 2))) goto oom;
  strcpy(casedir, o_entries);
  if (!(slash = strrchr(casedir, '/'))) strcpy(casedir, ".");
  else if (slash == casedir) casedir[1] = '\0';
  else *slash = '\0';
  if (entries_parse_file(o_entries, casedir, &ents, err, sizeof err) != 0) {
    fprintf(stderr, "ca-certs-compile: --entries %s: %s\n", o_entries, err);
    goto out;
  }

  if (read_bundle(o_bundle, &btext, &blen, &bok, &inputs)) goto out;
  if (read_deny_dir("--distrust", o_distrust, &ca, &inputs)) goto out;
  if (read_deny_dir("--blocked", o_blocked, &ca, &inputs)) goto out;

  if (inputs.n) qsort(inputs.v, (size_t)inputs.n, sizeof *inputs.v, cmp_str);
  for (i = 0; i < inputs.n; i++) ilen += strlen(inputs.v[i]) + 1;
  if (!(itext = malloc(ilen + 1))) goto oom;
  itext[0] = '\0';
  for (i = 0, ilen = 0; i < inputs.n; i++) {
    size_t l = strlen(inputs.v[i]);
    memcpy(itext + ilen, inputs.v[i], l); itext[ilen + l] = '\n'; ilen += l + 1;
  }
  itext[ilen] = '\0';

  bt.p = btext; bt.n = blen;
  if (resolve(&ents, bt, bok, ca.v, ca.n, uid >= 0, &r) != 0) goto oom;
  if (uid >= 0) snprintf(sub, sizeof sub, "uid/%ld", uid);
  else strcpy(sub, "system");
  if (write_build(o_out, sub, &r, itext) == 0) rc = 0;
  goto out;

oom:
  fprintf(stderr, "ca-certs-compile: out of memory\n");
out:
  resolved_free(&r);
  entries_free(&ents);
  spans_free(&ca);
  strs_free(&inputs);
  free(btext); free(casedir); free(itext);
  return rc;
}
