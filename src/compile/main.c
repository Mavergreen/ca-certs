/* ca-certs-compile: the spec's "Command line". Portable mode (--entries, --admin-plist or
 * --user-plist) runs anywhere; production mode (none of them) reads Security.framework and is
 * macOS-only. */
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
#include "tsplist.h"
#include "write.h"
#ifdef __APPLE__
#include "macos_sec.h"
#include "sha.h"
#endif

static const char usage_text[] =
  "usage: ca-certs-compile [--uid N] [--out DIR]\n"
  "       ca-certs-compile [--entries FILE] [--admin-plist FILE --admin-certs DIR]\n"
  "                        [--user-plist FILE --user-certs DIR --uid N]\n"
  "                        --bundle PATH --distrust DIR --blocked DIR --out DIR [--uid N]\n"
  "       (portable mode needs at least one of --entries, --admin-plist and --user-plist)\n";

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

static int ends_with(const char *name, const char *ext) {
  size_t l = strlen(name), e = strlen(ext);
  return l > e && strcmp(name + l - e, ext) == 0;
}

/* Every *.pem in DIR, each holding one or more certificates, into certs; with der, also every
 * *.der, each holding one certificate's bytes. A missing directory, an unreadable file or a
 * *.pem without certificates is an error. An empty directory is fine. */
static int read_cert_dir(const char *flag, const char *dir, int der, spans *certs, strs *inputs) {
  DIR *d; struct dirent *de; strs names = { NULL, 0, 0 }; int i, rc = -1;
  if (!(d = opendir(dir))) {
    fprintf(stderr, "ca-certs-compile: %s %s: %s\n", flag, dir, strerror(errno));
    return -1;
  }
  while ((de = readdir(d))) {
    if ((ends_with(de->d_name, ".pem") || (der && ends_with(de->d_name, ".der")))
        && strs_add(&names, dupstr(de->d_name))) {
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
    if (ends_with(names.v[i], ".der")) got = spans_cb(t, certs) ? -1 : 1;
    else got = pem_each_cert(t, spans_cb, certs);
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

/* A trust-settings plist (FILE, given as FLAG) into es, for domain d, with candidates from the
 * certificates in CERTDIR and then cands. A plist Apple would refuse to load voids its domain
 * (nothing added): one stderr line names the file and the first failing check, and it is still 0.
 * 0, or -1 (unreadable file or dir, or no memory) with a message naming the file. */
static int read_plist(const char *flag, const char *file, const char *certflag, const char *certdir,
                      enum domain d, span *cands, int ncands, entries *es, strs *inputs) {
  spans dir = { NULL, 0, 0 }; span *all = NULL, x; uint8_t *text = NULL; size_t len; struct stat st;
  char err[512]; int fd, i, rc = -1;
  if (read_cert_dir(certflag, certdir, 1, &dir, inputs)) return -1;
  if ((fd = open(file, O_RDONLY)) < 0 || fstat(fd, &st) != 0 || slurp_fd(fd, &text, &len) != 0) {
    fprintf(stderr, "ca-certs-compile: %s %s: %s\n", flag, file, strerror(errno));
    if (fd >= 0) close(fd);
    goto out;
  }
  close(fd);
  if (add_input(inputs, file, &st)) { fprintf(stderr, "ca-certs-compile: out of memory\n"); goto out; }
  if (dir.n + ncands > 0 && !(all = malloc((size_t)(dir.n + ncands) * sizeof *all))) {
    fprintf(stderr, "ca-certs-compile: out of memory\n"); goto out;
  }
  for (i = 0; i < dir.n; i++) all[i] = dir.v[i];
  for (i = 0; i < ncands; i++) all[dir.n + i] = cands[i];
  x.p = text; x.n = len;
  switch (tsplist_entries(x, d, all, dir.n + ncands, es, err, sizeof err)) {
  case 0: break;
  case 1: fprintf(stderr, "ca-certs-compile: %s %s: domain void: %s\n", flag, file, err); break;
  default: fprintf(stderr, "ca-certs-compile: %s %s: %s\n", flag, file, err); goto out;
  }
  rc = 0;
out:
  free(all); free(text);
  spans_free(&dir);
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

#ifdef __APPLE__
static const char default_tree[] = "/usr/local/mavergreen/ca-certs";

static char *joinpath(const char *a, const char *b) {
  size_t n = strlen(a) + strlen(b) + 2; char *s = malloc(n);
  if (s) snprintf(s, n, "%s/%s", a, b);
  return s;
}

/* Every file in DIR whose name passes want() (NULL: all), stat'ed, into inputs. A directory
 * that can't be listed, or a file that can't be stat'ed, is skipped: some are root-only. */
static int add_dir_inputs(strs *inputs, const char *dir, int (*want)(const char *)) {
  DIR *d; struct dirent *de; int rc = 0;
  if (!(d = opendir(dir))) return 0;
  while (rc == 0 && (de = readdir(d))) {
    struct stat st; char *p;
    if (de->d_name[0] == '.' || (want && !want(de->d_name))) continue;
    if (!(p = joinpath(dir, de->d_name))) { rc = -1; break; }
    if (stat(p, &st) == 0 && S_ISREG(st.st_mode)) rc = add_input(inputs, p, &st);
    free(p);
  }
  closedir(d);
  return rc;
}
static int ends_plist(const char *name) {
  size_t l = strlen(name);
  return l > 6 && strcmp(name + l - 6, ".plist") == 0;
}

/* The system's trust files, so an OS update or a trust change changes the stamp. */
static int add_system_inputs(strs *inputs) {
  struct stat st;
  if (add_dir_inputs(inputs, "/Library/Security/Trust Settings", ends_plist)) return -1;
  if (stat("/Library/Keychains/System.keychain", &st) == 0
      && add_input(inputs, "/Library/Keychains/System.keychain", &st)) return -1;
  return add_dir_inputs(inputs, "/System/Library/Keychains", NULL);
}

/* CA_CERTS_COMPILE_DEBUG=1: one line per admin plist entry, "admin <sha1> <result>". */
static void debug_admin(const entries *es) {
  const char *v = getenv("CA_CERTS_COMPILE_DEBUG"); int i, j; const uint8_t *h; uint8_t own[20];
  if (!v || strcmp(v, "1") != 0) return;
  for (i = 0; i < es->n; i++) {
    if (es->e[i].dom != D_ADMIN) continue;
    if (es->e[i].have_sha1) h = es->e[i].sha1;
    else { sha1(es->e[i].der.p, es->e[i].der.n, own); h = own; }
    fprintf(stderr, "admin ");
    for (j = 0; j < 20; j++) fprintf(stderr, "%02x", h[j]);
    fprintf(stderr, " %d\n", (int)tsdicts_ssl_result(&es->e[i]));
  }
}

/* The admin domain (the spec's "Amendment (2026-12-13)"): its external representation, through
 * the plist path, with candidates from Security.framework (the admin certificates, then the
 * System keychain), the system roots already in es, and then cands (the bundle, distrust and
 * blocked). An export that fails, or that Apple would refuse to load, contributes nothing and
 * gets one stderr line. 0, or -1 when memory ran out. */
static int read_admin(entries *es, span *cands, int ncands) {
  spans sc = { NULL, 0, 0 }; span *all = NULL, x; uint8_t *xml = NULL; size_t xn;
  char err[512]; int n = 0, i, rc = -1, sys = 0;
  switch (sec_admin_export(&xml, &xn, err, sizeof err)) {
  case 0: return 0;
  case 1: break;
  case -1: fprintf(stderr, "ca-certs-compile: admin export: %s; admin trust skipped\n", err); return 0;
  default: return -1;
  }
  if (sec_admin_candidates(spans_cb, &sc)) goto out;
  for (i = 0; i < es->n; i++) sys += es->e[i].dom == D_SYSTEM && es->e[i].der.n > 0;
  if (sc.n + sys + ncands > 0 && !(all = malloc((size_t)(sc.n + sys + ncands) * sizeof *all))) goto out;
  for (i = 0; i < sc.n; i++) all[n++] = sc.v[i];
  for (i = 0; i < es->n; i++) if (es->e[i].dom == D_SYSTEM && es->e[i].der.n > 0) all[n++] = es->e[i].der;
  for (i = 0; i < ncands; i++) all[n++] = cands[i];
  x.p = xml; x.n = xn;
  /* the DERs in all stay put while es grows: each is its own allocation */
  switch (tsplist_entries(x, D_ADMIN, all, n, es, err, sizeof err)) {
  case 0: break;
  case 1: fprintf(stderr, "ca-certs-compile: admin export: domain void: %s\n", err); break;
  default: goto out;
  }
  rc = 0;
out:
  free(all); free(xml);
  spans_free(&sc);
  return rc;
}
#endif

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
             *o_out = NULL, *o_uid = NULL, *o_aplist = NULL, *o_acerts = NULL, *o_uplist = NULL,
             *o_ucerts = NULL;
  struct { const char *name; const char **val; } opts[] = {
    { "--entries", &o_entries }, { "--bundle", &o_bundle }, { "--distrust", &o_distrust },
    { "--blocked", &o_blocked }, { "--out", &o_out }, { "--uid", &o_uid },
    { "--admin-plist", &o_aplist }, { "--admin-certs", &o_acerts },
    { "--user-plist", &o_uplist }, { "--user-certs", &o_ucerts },
  };
  const int nopts = (int)(sizeof opts / sizeof opts[0]);
  entries ents; resolved r; spans ca = { NULL, 0, 0 }, bcerts = { NULL, 0, 0 }; strs inputs = { NULL, 0, 0 };
  span *cands = NULL;
  uint8_t *btext = NULL; size_t blen = 0; int bok = 0, i, k, rc = 1;
  char err[512], *casedir = NULL, *slash, sub[64], *itext = NULL; size_t ilen = 0;
  long uid = -1; span bt; int production = 0;
#ifdef __APPLE__
  char *p_bundle = NULL, *p_distrust = NULL, *p_blocked = NULL, *p_out = NULL;
#endif

  for (i = 1; i < argc; i++) {
    for (k = 0; k < nopts && strcmp(argv[i], opts[k].name) != 0; k++) {}
    if (k == nopts) return usage("unknown argument: ", argv[i]);
    if (i + 1 >= argc) return usage("missing value for ", argv[i]);
    if (*opts[k].val) return usage("repeated ", argv[i]);
    *opts[k].val = argv[++i];
  }
  if (o_uid && parse_uid(o_uid, &uid)) return usage("--uid wants a number: ", o_uid);
  if (!o_aplist != !o_acerts) return usage("--admin-plist and --admin-certs go together", NULL);
  if (!o_uplist != !o_ucerts) return usage("--user-plist and --user-certs go together", NULL);
  if (o_uplist && !o_uid) return usage("--user-plist needs ", "--uid");
  if (!o_entries && !o_aplist && !o_uplist) {
#ifdef __APPLE__
    if (o_bundle) return usage("production mode takes no ", "--bundle");
    if (o_distrust) return usage("production mode takes no ", "--distrust");
    if (o_blocked) return usage("production mode takes no ", "--blocked");
    if (o_uid) return usage("production mode with --uid is not available in this build", NULL);
    production = 1;
#else
    return usage("production mode (no --entries, --admin-plist or --user-plist) is not available in this build", NULL);
#endif
  } else {
    if (!o_bundle) return usage("portable mode needs ", "--bundle");
    if (!o_distrust) return usage("portable mode needs ", "--distrust");
    if (!o_blocked) return usage("portable mode needs ", "--blocked");
    if (!o_out) return usage("portable mode needs ", "--out");
  }

  memset(&ents, 0, sizeof ents);
  memset(&r, 0, sizeof r);
#ifdef __APPLE__
  if (production) {
    /* CA_CERTS_TREE (a test hook) stands in for the installed tree. */
    const char *tree = getenv("CA_CERTS_TREE");
    if (!tree || !*tree) tree = default_tree;
    if (!(p_bundle = joinpath(tree, "share/ca-certs/ca-certificates.crt"))
        || !(p_distrust = joinpath(tree, "share/ca-certs/distrust"))
        || !(p_blocked = joinpath(tree, "share/ca-certs/blocked"))
        || !(p_out = joinpath(tree, "var/trust"))) goto oom;
    o_bundle = p_bundle; o_distrust = p_distrust; o_blocked = p_blocked;
    if (!o_out) o_out = p_out;
    if (sec_read_system(&ents)) goto oom;
    if (add_system_inputs(&inputs)) goto oom;
  }
#endif
  if (!production && o_entries) {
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
  }

  if (read_bundle(o_bundle, &btext, &blen, &bok, &inputs)) goto out;
  if (read_cert_dir("--distrust", o_distrust, 0, &ca, &inputs)) goto out;
  if (read_cert_dir("--blocked", o_blocked, 0, &ca, &inputs)) goto out;

  /* The plists' candidates beyond their own directories (or, in production, Security.framework's):
   * the bundle (when good), then ca-certs' distrust and blocked certificates. Their entries follow
   * --entries' (or the system domain's). */
  if (o_aplist || o_uplist || production) {
    if (bok) {
      bt.p = btext; bt.n = blen;
      if (pem_each_cert(bt, spans_cb, &bcerts) < 0) goto oom;
    }
    if (bcerts.n + ca.n > 0 && !(cands = malloc((size_t)(bcerts.n + ca.n) * sizeof *cands))) goto oom;
    for (i = 0; i < bcerts.n; i++) cands[i] = bcerts.v[i];
    for (i = 0; i < ca.n; i++) cands[bcerts.n + i] = ca.v[i];
    if (o_aplist && read_plist("--admin-plist", o_aplist, "--admin-certs", o_acerts, D_ADMIN,
                               cands, bcerts.n + ca.n, &ents, &inputs)) goto out;
    if (o_uplist && read_plist("--user-plist", o_uplist, "--user-certs", o_ucerts, D_USER,
                               cands, bcerts.n + ca.n, &ents, &inputs)) goto out;
#ifdef __APPLE__
    if (production) {
      if (read_admin(&ents, cands, bcerts.n + ca.n)) goto oom;
      debug_admin(&ents);
    }
#endif
  }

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
  spans_free(&bcerts);
  free(cands);
  strs_free(&inputs);
  free(btext); free(casedir); free(itext);
#ifdef __APPLE__
  free(p_bundle); free(p_distrust); free(p_blocked); free(p_out);
#endif
  return rc;
}
