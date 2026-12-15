/* ca-certs-compile: the spec's "Command line". Portable mode (--entries, --admin-plist or
 * --user-plist) runs anywhere; production mode (none of them) reads Security.framework and is
 * macOS-only; --standalone compiles the invoking user's output in the unpacked tree it runs from. */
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
#include "contract.h"
#include "der.h"
#include "entries.h"
#include "pem.h"
#include "resolve.h"
#include "standalone.h"
#include "tsplist.h"
#include "write.h"
#ifdef __APPLE__
#include "macos_sec.h"
#include "macos_user.h"
#include "sha.h"
#include "userplist.h"
#include <mach-o/dyld.h>
#include <signal.h>
#include <sys/wait.h>
#endif

static const char usage_text[] =
  "usage: ca-certs-compile [--uid N] [--out DIR]\n"
  "       ca-certs-compile --standalone\n"
  "       ca-certs-compile [--entries FILE] [--admin-plist FILE --admin-certs DIR]\n"
  "                        [--system-plist FILE --system-certs DIR]\n"
  "                        [--user-plist FILE --user-certs DIR --uid N]\n"
  "                        --bundle PATH --distrust DIR --blocked DIR --out DIR [--uid N]\n"
  "                        [--inputs-prefix /FROM=/TO] [--contract-tree TREE]\n"
  "       (portable mode needs at least one of --entries, --admin-plist, --system-plist and\n"
  "        --user-plist;\n"
  "        --contract-tree, for tests, publishes TREE's contract bundle as production does)\n";

static int usage(const char *why, const char *arg) {
  fprintf(stderr, "ca-certs-compile: %s%s\n%s", why, arg ? arg : "", usage_text);
  return 2;
}

/* 1 when es holds any user-domain entry. */
static int has_user_entries(const entries *es) {
  int i;
  for (i = 0; i < es->n; i++) if (es->e[i].dom == D_USER) return 1;
  return 0;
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

/* --inputs-prefix FROM=TO: an input under FROM is named under TO instead (packaging names the
 * staged files where they will be installed); --standalone's TO is "", naming an input under its
 * tree relative to it. NULL: names stay as read. */
static const char *inputs_from = NULL, *inputs_to = NULL;
static size_t inputs_from_len = 0;

/* "<path> <size> <mtime-seconds>" */
static int add_input(strs *inputs, const char *path, const struct stat *st) {
  const char *pre = "", *rest = path; size_t n; char *s;
  if (inputs_from && strncmp(path, inputs_from, inputs_from_len) == 0
      && (path[inputs_from_len] == '/' || path[inputs_from_len] == '\0')) {
    pre = inputs_to; rest = path + inputs_from_len;
    if (!*pre && *rest == '/') rest++;   /* --standalone: named relative to the tree */
  }
  n = strlen(pre) + strlen(rest) + 64;
  if ((s = malloc(n))) snprintf(s, n, "%s%s %lld %lld", pre, rest, (long long)st->st_size, (long long)st->st_mtime);
  return strs_add(inputs, s);
}

/* The inputs file: a's and b's lines, sorted and without duplicates, each ending in a newline.
 * A fresh string, or NULL when memory ran out. */
static char *inputs_text(char *const *a, int na, char *const *b, int nb) {
  char **v = NULL, *t; size_t len = 0; int i, n = 0;
  if (na + nb > 0 && !(v = malloc((size_t)(na + nb) * sizeof *v))) return NULL;
  for (i = 0; i < na; i++) v[n++] = a[i];
  for (i = 0; i < nb; i++) v[n++] = b[i];
  if (n) qsort(v, (size_t)n, sizeof *v, cmp_str);
  for (i = 0; i < n; i++) len += strlen(v[i]) + 1;
  if (!(t = malloc(len + 1))) { free(v); return NULL; }
  for (i = 0, len = 0; i < n; i++) {
    size_t l = strlen(v[i]);
    if (i > 0 && strcmp(v[i], v[i - 1]) == 0) continue;
    memcpy(t + len, v[i], l); t[len + l] = '\n'; len += l + 1;
  }
  t[len] = '\0';
  free(v);
  return t;
}

static int ends_with(const char *name, const char *ext) {
  size_t l = strlen(name), e = strlen(ext);
  return l > e && strcmp(name + l - e, ext) == 0;
}

/* Collects one directory's certificates: with strict, each must parse (der_cert_fields). */
typedef struct { spans *l; int strict, oom; } dir_ctx;
static int dir_cb(span der, void *ctx) {
  dir_ctx *c = ctx; span is, su, se;
  if (c->strict && der_cert_fields(der, &is, &su, &se) != 0) return 1;
  if (spans_cb(der, c->l)) { c->oom = 1; return 1; }
  return 0;
}

/* Every *.pem in DIR, each holding one or more certificates, into certs; with der, also every
 * *.der, each holding one certificate's bytes. A missing directory, an unreadable file or a
 * *.pem without certificates is an error; with strict (ca-certs' distrust and blocked, which are
 * hashed as they are), so is a *.der, or a *.pem's block, that is not a certificate. An empty
 * directory is fine. */
static int read_cert_dir(const char *flag, const char *dir, int der, int strict, spans *certs, strs *inputs) {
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
    uint8_t *text; int fd, got; struct stat st; span t; dir_ctx dc;
    if (!path) { fprintf(stderr, "ca-certs-compile: out of memory\n"); goto out; }
    snprintf(path, pn, "%s/%s", dir, names.v[i]);
    if ((fd = open(path, O_RDONLY)) < 0 || fstat(fd, &st) != 0 || slurp_fd(fd, &text, &len) != 0) {
      fprintf(stderr, "ca-certs-compile: %s: %s\n", path, strerror(errno));
      if (fd >= 0) close(fd);
      free(path); goto out;
    }
    close(fd);
    t.p = text; t.n = len;
    dc.l = certs; dc.strict = strict; dc.oom = 0;
    if (ends_with(names.v[i], ".der")) got = dir_cb(t, &dc) ? -1 : 1;
    else got = pem_each_cert(t, dir_cb, &dc);
    free(text);
    if (dc.oom) { fprintf(stderr, "ca-certs-compile: out of memory\n"); free(path); goto out; }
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

/* Each of certs as a D_CAND entry: a keychain certificate with no record, which only a domain's
 * default-root record can reach. 0, or -1 when memory ran out. */
static int add_cands(entries *es, const span *certs, int n) {
  int i;
  for (i = 0; i < n; i++) if (!entries_add_der(es, D_CAND, certs[i].p, certs[i].n)) return -1;
  return 0;
}

/* A trust-settings plist (FILE, given as FLAG) into es, for domain d, with candidates from the
 * certificates in CERTDIR and then cands; CERTDIR's certificates also join es as candidates
 * (add_cands). A plist Apple would refuse to load voids its domain (nothing added): one stderr
 * line names the file and the first failing check, and it is still 0. 0, or -1 (unreadable file
 * or dir, or no memory) with a message naming the file. */
static int read_plist(const char *flag, const char *file, const char *certflag, const char *certdir,
                      enum domain d, span *cands, int ncands, entries *es, strs *inputs) {
  spans dir = { NULL, 0, 0 }; span *all = NULL, x; uint8_t *text = NULL; size_t len; struct stat st;
  char err[512]; int fd, i, rc = -1;
  if (read_cert_dir(certflag, certdir, 1, 0, &dir, inputs)) return -1;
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
  if (add_cands(es, dir.v, dir.n)) { fprintf(stderr, "ca-certs-compile: out of memory\n"); goto out; }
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

static char *joinpath(const char *a, const char *b) {
  size_t n = strlen(a) + strlen(b) + 2; char *s = malloc(n);
  if (s) snprintf(s, n, "%s/%s", a, b);
  return s;
}

/* All of a plist's candidates, in order: first (the user's keychains, or none), the admin
 * candidates from Security.framework (sc), the system roots in es, then cands (the bundle,
 * distrust and blocked). A fresh array (*n long; free it) borrowing their DERs, which stay put
 * while es grows, each being its own allocation; NULL with *n 0 when there are none or memory
 * ran out (*oom says which). */
static span *all_candidates(const spans *first, const spans *sc, const entries *es, span *cands,
                            int ncands, int *n, int *oom) {
  span *all = NULL; int i, k = 0, sys = 0, nf = first ? first->n : 0;
  *n = 0; *oom = 0;
  for (i = 0; i < es->n; i++) sys += es->e[i].dom == D_SYSTEM && es->e[i].der.n > 0;
  if (nf + sc->n + sys + ncands == 0) return NULL;
  if (!(all = malloc((size_t)(nf + sc->n + sys + ncands) * sizeof *all))) { *oom = 1; return NULL; }
  for (i = 0; i < nf; i++) all[k++] = first->v[i];
  for (i = 0; i < sc->n; i++) all[k++] = sc->v[i];
  for (i = 0; i < es->n; i++) if (es->e[i].dom == D_SYSTEM && es->e[i].der.n > 0) all[k++] = es->e[i].der;
  for (i = 0; i < ncands; i++) all[k++] = cands[i];
  *n = k;
  return all;
}

static int debug_on(void) {
  const char *v = getenv("CA_CERTS_COMPILE_DEBUG");
  return v && strcmp(v, "1") == 0;
}

/* The whole run, Security.framework calls and the users' keychains included, is bounded: a hang
 * dies with nothing more published, and the next run starts clean. */
static void arm_watchdog(void) {
  /* CA_CERTS_COMPILE_WATCHDOG (a test hook): fewer seconds than 120 for the watchdog */
  const char *w = getenv("CA_CERTS_COMPILE_WATCHDOG"); long ws = w && *w ? atol(w) : 0;
  if (ws > 0 && ws < 120) {
    if (debug_on()) fprintf(stderr, "ca-certs-compile: debug: CA_CERTS_COMPILE_WATCHDOG=%ld (a test hook) stands in for 120\n", ws);
    watchdog_arm((unsigned)ws);
  } else {
    watchdog_arm(120);
  }
}

#ifdef __APPLE__
static const char default_tree[] = "/usr/local/mavergreen/ca-certs";

/* The daemon's stderr (its plist's StandardErrorPath) is tree's var/log/ca-certs-compile.log, which
 * nothing rotates: when stderr is that very file and it has grown past 1 MiB, cut it to its last
 * 64 KiB, from the first whole line in them, before this run writes. Any other stderr is left
 * alone. launchd opens the file anew, appending, for every run. */
#define DAEMON_LOG_MAX (1024L * 1024L)
#define DAEMON_LOG_KEEP 65536
static void trim_daemon_log(const char *tree) {
  struct stat fs, ls; char *log = joinpath(tree, "var/log/ca-certs-compile.log");
  static char keep[DAEMON_LOG_KEEP + 1];
  int fd = -1; ssize_t got = 0; size_t from = 0;
  if (!log || fstat(2, &fs) != 0 || !S_ISREG(fs.st_mode) || fs.st_size <= DAEMON_LOG_MAX) goto out;
  if ((fd = open(log, O_RDONLY | O_NOFOLLOW | O_NONBLOCK)) < 0 || fstat(fd, &ls) != 0) goto out;
  if (!S_ISREG(ls.st_mode) || ls.st_dev != fs.st_dev || ls.st_ino != fs.st_ino) goto out;
  /* one byte more than kept, to tell whether the kept part starts a line */
  if (lseek(fd, fs.st_size - (DAEMON_LOG_KEEP + 1), SEEK_SET) < 0) goto out;
  while (got < DAEMON_LOG_KEEP + 1) {
    ssize_t r = read(fd, keep + got, (size_t)(DAEMON_LOG_KEEP + 1 - got));
    if (r <= 0) break;
    got += r;
  }
  if (got != DAEMON_LOG_KEEP + 1) goto out;
  from = 1;
  if (keep[0] != '\n') {
    while (from < (size_t)got && keep[from] != '\n') from++;
    from++;
  }
  if (ftruncate(2, 0) != 0) goto out;
  (void)lseek(2, 0, SEEK_SET);
  while (from < (size_t)got) {
    ssize_t w = write(2, keep + from, (size_t)got - from);
    if (w <= 0) break;
    from += (size_t)w;
  }
out:
  if (fd >= 0) close(fd);
  free(log);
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
static int add_system_inputs(strs *inputs, const char *tsdir) {
  struct stat st;
  if (add_dir_inputs(inputs, tsdir, ends_plist)) return -1;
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
    if (es->e[i].default_root) {
      fprintf(stderr, "admin default-root %d\n", (int)tsdicts_ssl_result(&es->e[i]));
      continue;
    }
    if (es->e[i].have_sha1) h = es->e[i].sha1;
    else { sha1(es->e[i].der.p, es->e[i].der.n, own); h = own; }
    fprintf(stderr, "admin ");
    for (j = 0; j < 20; j++) fprintf(stderr, "%02x", h[j]);
    fprintf(stderr, " %d\n", (int)tsdicts_ssl_result(&es->e[i]));
  }
}

static const char *export_name(enum sec_domain d) {
  return d == SEC_SYSTEM ? "system" : d == SEC_USER ? "user" : "admin";
}

/* A domain's external representation (sec_export): 1 with it in *xml, 0 when there is none or
 * (production) the export failed (one stderr line), -1 when memory ran out. With standalone set, a
 * failed export fails the run instead (standalone_export_action): -2, with one stderr line. */
static int get_export(enum sec_domain d, uint8_t **xml, size_t *xn, int standalone) {
  char err[512]; const char *what = export_name(d); int got = sec_export(d, xml, xn, err, sizeof err);
  if (standalone) {
    switch (standalone_export_action(got)) {
    case SX_APPLY: return 1;
    case SX_NONE: return 0;
    case SX_FAIL:
      fprintf(stderr, "ca-certs-compile: --standalone: %s trust settings unreadable: %s; uid/%ld kept as it was\n",
              what, err, (long)getuid());
      return -2;
    default: return -1;
    }
  }
  switch (got) {
  case 0: return 0;
  case 1: return 1;
  case -1: fprintf(stderr, "ca-certs-compile: %s export: %s; %s trust skipped\n", what, err, what); return 0;
  default: return -1;
  }
}

/* An export's records into es, through the plist path, as d's domain, with candidates first (the
 * user's keychains, or none), then sc, the system roots already in es, and then cands. One that
 * Apple would refuse to load contributes nothing and gets one stderr line. 0, or -1 when memory
 * ran out. */
static int apply_export(enum sec_domain d, const uint8_t *xml, size_t xn, const spans *first,
                        entries *es, const spans *sc, span *cands, int ncands) {
  span *all, x; char err[512]; int n, oom, rc = -1;
  all = all_candidates(first, sc, es, cands, ncands, &n, &oom);
  if (oom) return -1;
  x.p = xml; x.n = xn;
  switch (tsplist_entries(x, d == SEC_SYSTEM ? D_SYSREC : d == SEC_USER ? D_USER : D_ADMIN, all, n, es, err, sizeof err)) {
  case 0: break;
  case 1: fprintf(stderr, "ca-certs-compile: %s export: domain void: %s\n", export_name(d), err); break;
  default: goto out;
  }
  rc = 0;
out:
  free(all);
  return rc;
}

/* The admin domain (the spec's "Amendment (2026-12-13)") or the system domain's own records: its
 * external representation, through the plist path, with candidates from Security.framework (sc:
 * the admin certificates, then the System keychain), the system roots already in es, and then
 * cands (the bundle, distrust and blocked). An export that fails, or that Apple would refuse to
 * load, contributes nothing and gets one stderr line. 0, or -1 when memory ran out. */
static int read_export(enum sec_domain d, entries *es, const spans *sc, span *cands, int ncands) {
  uint8_t *xml = NULL; size_t xn; int got = get_export(d, &xml, &xn, 0), rc;
  if (got <= 0) return got;
  rc = apply_export(d, xml, xn, NULL, es, sc, cands, ncands);
  free(xml);
  return rc;
}

/* What every user's output shares: system and admin entries in es, and the rest of resolve's
 * and the writer's inputs. */
typedef struct {
  const char *out; entries *es; const strs *sysin; const spans *sc; span *cands; int ncands;
  span bt; int bok; const spans *ca;
} users_ctx;

#define USER_CHILD "CA_CERTS_COMPILE_USER_CHILD"
#define USER_SECONDS 20
/* what is kept of the watchdog's time for the removal of users' outputs after the users */
#define PRUNE_SECONDS 10

/* Is uid in list, a comma-separated list of uids? */
static int uid_listed(const char *list, long uid) {
  const char *p = list;
  while (*p) {
    char *e; long v = strtol(p, &e, 10);
    if (e != p && v == uid && (*e == ',' || !*e)) return 1;
    p = strchr(p, ',');
    if (!p) break;
    p++;
  }
  return 0;
}

static int user_child_mode(void) {
  const char *v = getenv(USER_CHILD);
  return v && strcmp(v, "1") == 0;
}

/* One user's output, uid/<uid>, from the file at path (written whenever the file
 * exists and maps to a uid, voided or not). A file that can't be opened or read is skipped or
 * fails the run (user_unreadable_fails). es gets the user's entries, and loses them again. 0
 * (published or skipped), 1 when the write failed, 2 when the file's read, or the return to the
 * current directory after the user's keychains, failed the run (one stderr line; nothing written),
 * -1 when memory ran out. */
static int one_user(const users_ctx *c, long uid, const char *path) {
  strs uin = { NULL, 0, 0 }; spans kc = { NULL, 0, 0 }; span *all = NULL, x; uint8_t *xml = NULL;
  size_t xn; struct stat st; char err[512], sub[64], *text = NULL; resolved r;
  int base = c->es->n, n, oom, rc = -1, got, errnum;
  const char *slow = getenv("CA_CERTS_COMPILE_SLOW_UID");
  memset(&r, 0, sizeof r);
  /* CA_CERTS_COMPILE_SLOW_UID (a test hook), a comma-separated list of uids, makes each one's child
   * hang holding a keychain copy, as a user whose keychains take too long would. */
  if (slow && *slow && user_child_mode() && uid_listed(slow, uid)) {
    char kd[4096], kf[4200];
    if (debug_on()) fprintf(stderr, "ca-certs-compile: debug: CA_CERTS_COMPILE_SLOW_UID=%s (a test hook): uid %ld hangs\n", slow, uid);
    if (keychain_tmp_open(c->out, kd, sizeof kd) >= 0 && snprintf(kf, sizeof kf, "%s/hang.keychain", kd) < (int)sizeof kf)
      close(open(kf, O_WRONLY | O_CREAT | O_EXCL, 0600));
    for (;;) pause();
  }
  got = user_plist_xml(path, &xml, &xn, &st, &errnum, err, sizeof err);
  if (got == -2) goto out;
  if (got == 0) {
    if (user_unreadable_fails(geteuid() == 0, errnum)) {
      fprintf(stderr, "ca-certs-compile: %s: %s; failing, uid/%ld kept as it was\n", path, err, uid);
      rc = 2; goto out;
    }
    if (debug_on()) fprintf(stderr, "ca-certs-compile: debug: %s: %s; uid %ld skipped\n", path, err, uid);
    rc = 0; goto out;
  }
  if (add_input(&uin, path, &st)) goto out;
  if (got < 0) {
    fprintf(stderr, "ca-certs-compile: %s: domain void: %s\n", path, err);
  } else {
    /* candidates: the user's keychains first, then the admin domain's */
    switch (user_keychain_candidates(uid, c->out, spans_cb, &kc)) {
    case 0: break;
    case 1: rc = 2; goto out;
    default: goto out;
    }
    all = all_candidates(&kc, c->sc, c->es, c->cands, c->ncands, &n, &oom);
    if (oom) goto out;
    x.p = xml; x.n = xn;
    switch (tsplist_entries(x, D_USER, all, n, c->es, err, sizeof err)) {
    case 0: break;
    case 1: fprintf(stderr, "ca-certs-compile: %s: domain void: %s\n", path, err); break;
    default: goto out;
    }
    if (add_cands(c->es, kc.v, kc.n)) goto out;
  }
  if (!(text = inputs_text(c->sysin->v, c->sysin->n, uin.v, uin.n))) goto out;
  if (resolve(c->es, c->bt, c->bok, c->ca->v, c->ca->n, 1, &r) != 0) goto out;
  snprintf(sub, sizeof sub, "uid/%ld", uid);
  rc = write_build(c->out, sub, &r, text) == 0 ? 0 : 1;
out:
  resolved_free(&r);
  entries_truncate(c->es, base);
  free(all); free(xml); free(text);
  spans_free(&kc);
  strs_free(&uin);
  return rc;
}

/* The uids that have an output under out/uid, into *v (*n long; free it); a stray there
 * (uid_dir_name 0) is removed instead, unless only is set (*failed then 1 when that failed). 0,
 * or -1 (no memory). */
static int output_uids(const char *out, long only, long **v, int *n, int *failed) {
  char *dir = joinpath(out, "uid"); DIR *d; struct dirent *de; long *l = NULL, *nl, u; int cnt = 0, cap = 0, k;
  *v = NULL; *n = 0; *failed = 0;
  if (!dir) return -1;
  d = opendir(dir);
  free(dir);
  if (!d) return 0;
  while ((de = readdir(d))) {
    if ((k = uid_dir_name(de->d_name, &u)) < 0) continue;   /* ".", ".." */
    if (k == 0) {
      if (only < 0 && remove_uid_stray(out, de->d_name)) *failed = 1;
      continue;
    }
    if (cnt == cap) {
      int nc = cap ? cap * 2 : 8;
      if (!(nl = realloc(l, (size_t)nc * sizeof *nl))) { free(l); closedir(d); return -1; }
      l = nl; cap = nc;
    }
    l[cnt++] = u;
  }
  closedir(d);
  *v = l; *n = cnt;
  return 0;
}

/* Each user's output is compiled in a child of its own: this program again, with --out and --uid,
 * and USER_CHILD in its environment. A child exec's afresh, since Security.framework can't be used
 * in a forked child that doesn't. It gets USER_SECONDS, so one user's keychains or records can't
 * hold back the users after it: never more than the watchdog's time left, less PRUNE_SECONDS. */
/* uid's output, in a child given secs: one_user's 0, 1 or 2 (from the child's exit status: 2 from
 * CHILD_STOP_RUN), or 1 with one stderr line when it overran, died, rejected its arguments or
 * couldn't be run. After a kill or a death, what it left (an unfinished build, its keychain
 * copies) is removed. */
static int user_child(const users_ctx *c, long uid, unsigned secs) {
  char self[4096], ub[32], sub[64]; uint32_t sz = sizeof self; char *argv[6]; int st = 0, r; long before, after;
  if (_NSGetExecutablePath(self, &sz) != 0) {
    fprintf(stderr, "ca-certs-compile: uid %ld: can't find this program to run its output; uid/%ld kept as it was\n", uid, uid);
    return 1;
  }
  snprintf(ub, sizeof ub, "%ld", uid);
  snprintf(sub, sizeof sub, "uid/%ld", uid);
  argv[0] = self; argv[1] = "--out"; argv[2] = (char *)c->out; argv[3] = "--uid"; argv[4] = ub; argv[5] = NULL;
  before = current_build(c->out, sub);
  if (setenv(USER_CHILD, "1", 1) != 0) return -1;
  r = run_limited(self, argv, secs, &st);
  unsetenv(USER_CHILD);
  if (r < 0) {
    fprintf(stderr, "ca-certs-compile: uid %ld: can't run its output: %s; uid/%ld kept as it was\n", uid, strerror(errno), uid);
    return 1;
  }
  if (r == 0) {
    switch (child_result(st)) {
    case CR_OK: return 0;
    case CR_STOP: return 2;
    case CR_FAILED: return 1;   /* it said why */
    case CR_USAGE:
      fprintf(stderr, "ca-certs-compile: uid %ld: its run rejected its arguments; uid/%ld kept as it was\n", uid, uid);
      return 1;
    case CR_NOEXEC:
      fprintf(stderr, "ca-certs-compile: uid %ld: its run could not start; uid/%ld kept as it was\n", uid, uid);
      return 1;
    default: break;
    }
  }
  (void)discard_partial(c->out, sub);
  (void)keychain_tmp_clear(c->out);
  after = current_build(c->out, sub);
  if (r == 1)
    fprintf(stderr, "ca-certs-compile: uid %ld: took over %u s; stopped", uid, secs);
  else
    fprintf(stderr, "ca-certs-compile: uid %ld: its run died (signal %d)", uid, WIFSIGNALED(st) ? WTERMSIG(st) : 0);
  if (after != before) fprintf(stderr, " after publishing build-%ld\n", after);
  else fprintf(stderr, ", its unfinished build discarded, uid/%ld kept as it was\n", uid);
  return 1;
}

/* One stderr line naming the users from the j-th on (in the loop's order from start) that get no
 * run for want of time. */
static void skip_users(const user_plist *l, int n, int start, int j, long only) {
  int k, any = 0;
  fprintf(stderr, "ca-certs-compile: out of time; not compiled, kept as they were:");
  for (k = j; k < n; k++) {
    const user_plist *u = &l[(start + k) % n];
    if (only >= 0 && u->uid != only) continue;
    fprintf(stderr, "%s uid %ld", any ? "," : "", u->uid);
    any = 1;
  }
  fprintf(stderr, "\n");
}

/* Production's per-user outputs: for every user file in tsdir that maps to a uid (only
 * uid only, when that is not -1), uid/<uid>/; and every uid/<n>/ with no such file goes
 * (user_outputs_prune, which decides each removal under the lock). A failed lookup or listing
 * writes and removes nothing. 0, 1 when a write or a removal failed (or a user's child did), 2 when
 * a user's file couldn't be read (the run stops there), -1 when memory ran out. */
static int production_users(const users_ctx *c, const char *tsdir, long only) {
  user_plist *l = NULL; long *have = NULL; int n = 0, nh = 0, i, j, start, rc = 0, one, failed = 0;
  if (!user_outputs_supported()) {
    if (output_uids(c->out, only, &have, &nh, &failed)) return -1;
    rc = failed;
    /* The spec's "Spike first: user trust on current macOS", outcome (b), from run
     * https://github.com/Mavergreen/ca-certs/actions/runs/49113517588: on macOS 11 and later the
     * user-domain layout is unconfirmed, so those Macs get no per-user outputs, and their users
     * get the system output. Any uid/ left from an earlier OS goes. */
    for (i = 0; i < nh; i++)
      if ((only < 0 || have[i] == only) && remove_uid(c->out, (int)have[i])) rc = 1;
    free(have);
    return rc;
  }
  if (user_plists_list(tsdir, &user_mapper, &l, &n)) {
    int e = errno;
    if (e == ENOMEM) return -1;
    /* can't tell who has settings: neither write nor remove */
    if (debug_on()) fprintf(stderr, "ca-certs-compile: debug: %s: %s; no per-user outputs\n", tsdir, strerror(e));
    return 0;
  }
  /* The loop starts at a place that moves with every system build, so that no user is always
   * last when time runs short. */
  start = n ? (int)(current_build(c->out, "system") % n) : 0;
  for (j = 0; j < n && rc >= 0 && !failed; j++) {
    i = (start + j) % n;
    if (only >= 0 && l[i].uid != only) continue;
    if (user_child_mode()) one = one_user(c, l[i].uid, l[i].path);
    else {
      long left = watchdog_left(); unsigned secs = USER_SECONDS;
      if (left >= 0 && left - PRUNE_SECONDS < 1) { skip_users(l, n, start, j, only); rc = 1; break; }
      if (left >= 0 && left - PRUNE_SECONDS < (long)secs) secs = (unsigned)(left - PRUNE_SECONDS);
      one = user_child(c, l[i].uid, secs);
    }
    if (one < 0) rc = -1;
    else if (one == 2) failed = 1;
    else if (one) rc = 1;
  }
  user_plists_free(l, n);
  if (rc < 0) return rc;
  /* a failed read stops the run: no more users, nothing removed */
  if (failed) return 2;
  /* every uid/<n> without a file goes, each decided again under the lock */
  switch (user_outputs_prune(c->out, tsdir, &user_mapper, only)) {
  case 0: break;
  case 1: rc = 1; break;
  default:
    if (errno == ENOMEM) return -1;
    if (debug_on()) fprintf(stderr, "ca-certs-compile: debug: %s: %s; no uid/ removed\n", tsdir, strerror(errno));
  }
  return rc;
}
#endif

/* --- --standalone --- */

/* This program's own path, every symlink resolved: a fresh string, or NULL. */
static char *self_path(const char *argv0) {
#ifdef __APPLE__
  char b[4096]; uint32_t sz = sizeof b;
  (void)argv0;
  return _NSGetExecutablePath(b, &sz) == 0 ? realpath(b, NULL) : NULL;
#elif defined(__linux__)
  /* the kernel's link already has every symlink resolved */
  char b[4096], *p; ssize_t n = readlink("/proc/self/exe", b, sizeof b - 1);
  (void)argv0;
  if (n <= 0 || n >= (ssize_t)sizeof b - 1) return NULL;
  b[n] = '\0';
  if ((p = malloc((size_t)n + 1))) memcpy(p, b, (size_t)n + 1);
  return p;
#else
  (void)argv0;   /* no portable way to know: the test hooks' hosts are Darwin and Linux */
  return NULL;
#endif
}

/* A test hook's value, or NULL when it is unset or empty; CA_CERTS_COMPILE_DEBUG=1 names it. */
static const char *standalone_hook(const char *name, const char *stands_for) {
  const char *v = getenv(name);
  if (!v || !*v) return NULL;
  if (debug_on()) fprintf(stderr, "ca-certs-compile: debug: %s=%s (a test hook) stands in for %s\n", name, v, stands_for);
  return v;
}

/* --standalone (docs/ca-certs-compile.md): the invoking user's output, TREE/var/trust/uid/<uid>/,
 * in the tree this program runs from (TREE/<dir>/ca-certs-compile), over the tree's own system
 * domain: the Mavericks fixture as the system roots and records, then the admin and user domains
 * (Security.framework, or the CA_CERTS_STANDALONE_* test hooks), with the tree's bundle, distrust
 * and blocked. Never the host's system keychain or system trust settings. 0, or 1 with one stderr
 * line. */
static int standalone(const char *argv0) {
  long me = (long)getuid();
  char *exe = NULL, *tree = NULL, *exedir = NULL, *bundle = NULL, *distrust = NULL, *blocked = NULL,
       *fxplist = NULL, *fxcerts = NULL, *out = NULL, *itext = NULL, err[1024], sub[64];
  const char *ap, *ac, *up, *uc;
  entries ents; resolved r; spans fx = { NULL, 0, 0 }, ca = { NULL, 0, 0 }, bcerts = { NULL, 0, 0 },
    sc = { NULL, 0, 0 }, kc = { NULL, 0, 0 };
  strs inputs = { NULL, 0, 0 }; span *cands = NULL, *all = NULL, bt; uint8_t *btext = NULL; size_t blen = 0;
  int bok = 0, i, n, oom, nc, rc = 1;
#ifdef __APPLE__
  uint8_t *uxml = NULL, *axml = NULL; size_t uxn = 0, axn = 0; int ugot, agot;
#endif
  memset(&ents, 0, sizeof ents);
  memset(&r, 0, sizeof r);
  if (getuid() == 0 || geteuid() == 0) {
    fprintf(stderr, "ca-certs-compile: --standalone is not for root: root uses the installed product\n");
    return 1;
  }
  if (!(exe = self_path(argv0)) || standalone_tree_of(exe, &tree, &exedir)) {
    fprintf(stderr, "ca-certs-compile: --standalone: cannot find the tree this program is in%s%s\n",
            exe ? ": " : "", exe ? exe : "");
    goto out;
  }
  if (standalone_tree_check(tree, exedir, me, err, sizeof err)) {
    fprintf(stderr, "ca-certs-compile: --standalone: %s; a tree must be real directories owned by root or uid %ld"
            " and writable by their owner alone; nothing written\n", err, me);
    goto out;
  }
  ap = standalone_hook("CA_CERTS_STANDALONE_ADMIN_PLIST", "the admin domain");
  ac = standalone_hook("CA_CERTS_STANDALONE_ADMIN_CERTS", "the admin domain's certificates");
  up = standalone_hook("CA_CERTS_STANDALONE_USER_PLIST", "the user's domain");
  uc = standalone_hook("CA_CERTS_STANDALONE_USER_CERTS", "the user's keychains");
  if (!ap != !ac) { fprintf(stderr, "ca-certs-compile: CA_CERTS_STANDALONE_ADMIN_PLIST and CA_CERTS_STANDALONE_ADMIN_CERTS go together\n"); goto out; }
  if (!up != !uc) { fprintf(stderr, "ca-certs-compile: CA_CERTS_STANDALONE_USER_PLIST and CA_CERTS_STANDALONE_USER_CERTS go together\n"); goto out; }
#ifndef __APPLE__
  if (!ap || !up) {
    fprintf(stderr, "ca-certs-compile: --standalone is not available in this build: it reads the admin and user trust domains from Security.framework\n");
    goto out;
  }
#endif
  arm_watchdog();
  if (!(bundle = joinpath(tree, "share/ca-certs/ca-certificates.crt"))
      || !(distrust = joinpath(tree, "share/ca-certs/distrust"))
      || !(blocked = joinpath(tree, "share/ca-certs/blocked"))
      || !(fxplist = joinpath(tree, STANDALONE_FIXTURE "/SystemTrustSettings.plist"))
      || !(fxcerts = joinpath(tree, STANDALONE_FIXTURE "/certs"))
      || !(out = joinpath(tree, "var/trust"))) goto oom;
  inputs_from = tree; inputs_from_len = strlen(tree); inputs_to = "";
  /* a killed run's keychain copies go, whatever this run reads */
  (void)keychain_tmp_clear(out);

  /* the system roots: the fixture's certificates, as build/compile-store.sh's system entries */
  if (read_cert_dir("fixture", fxcerts, 1, 0, &fx, &inputs)) goto out;
  for (i = 0; i < fx.n; i++) if (!entries_add_der(&ents, D_SYSTEM, fx.v[i].p, fx.v[i].n)) goto oom;
  if (read_bundle(bundle, &btext, &blen, &bok, &inputs)) goto out;
  if (read_cert_dir("--distrust", distrust, 1, 1, &ca, &inputs)) goto out;
  if (read_cert_dir("--blocked", blocked, 1, 1, &ca, &inputs)) goto out;
  if (bok) {
    bt.p = btext; bt.n = blen;
    if (pem_each_cert(bt, spans_cb, &bcerts) < 0) goto oom;
  }
  nc = bcerts.n + ca.n;
  if (nc > 0 && !(cands = malloc((size_t)nc * sizeof *cands))) goto oom;
  for (i = 0; i < bcerts.n; i++) cands[i] = bcerts.v[i];
  for (i = 0; i < ca.n; i++) cands[bcerts.n + i] = ca.v[i];

  /* the admin domain, then the system domain's records (the fixture's), as production orders them */
  if (ap) {
    all = all_candidates(NULL, &sc, &ents, cands, nc, &n, &oom);
    if (oom) goto oom;
    if (read_plist("CA_CERTS_STANDALONE_ADMIN_PLIST", ap, "CA_CERTS_STANDALONE_ADMIN_CERTS", ac, D_ADMIN,
                   all, n, &ents, &inputs)) goto out;
    free(all); all = NULL;
  }
#ifdef __APPLE__
  else {
    /* a domain that can't be read fails the run: publishing without its Denies would fail open */
    switch (sec_admin_certs(spans_cb, &sc, err, sizeof err)) {
    case 0: break;
    case 1:
      fprintf(stderr, "ca-certs-compile: --standalone: admin certificates unreadable: %s; uid/%ld kept as it was\n", err, me);
      goto out;
    default: goto oom;
    }
    if ((agot = get_export(SEC_ADMIN, &axml, &axn, 1)) == -2) goto out;
    if (agot < 0) goto oom;
    if (agot && apply_export(SEC_ADMIN, axml, axn, NULL, &ents, &sc, cands, nc)) goto oom;
  }
#endif
  all = all_candidates(NULL, &sc, &ents, cands, nc, &n, &oom);
  if (oom) goto oom;
  if (read_plist("fixture", fxplist, "fixture", fxcerts, D_SYSREC, all, n, &ents, &inputs)) goto out;
  free(all); all = NULL;
  if (add_cands(&ents, sc.v, sc.n)) goto oom;

  /* the invoking user's domain, its candidates the user's keychains first, as production's per-user run has them */
  if (up) {
    all = all_candidates(NULL, &sc, &ents, cands, nc, &n, &oom);
    if (oom) goto oom;
    if (read_plist("CA_CERTS_STANDALONE_USER_PLIST", up, "CA_CERTS_STANDALONE_USER_CERTS", uc, D_USER,
                   all, n, &ents, &inputs)) goto out;
    free(all); all = NULL;
  }
#ifdef __APPLE__
  else {
    if ((ugot = get_export(SEC_USER, &uxml, &uxn, 1)) == -2) goto out;
    if (ugot < 0) goto oom;
    if (ugot) {
      switch (user_keychain_candidates(me, out, spans_cb, &kc)) {
      case 0: break;
      case 1: goto out;   /* it said why */
      default: goto oom;
      }
      if (apply_export(SEC_USER, uxml, uxn, &kc, &ents, &sc, cands, nc)) goto oom;
      if (add_cands(&ents, kc.v, kc.n)) goto oom;
    }
  }
#endif

  bt.p = btext; bt.n = blen;
  if (!(itext = inputs_text(inputs.v, inputs.n, NULL, 0))) goto oom;
  if (resolve(&ents, bt, bok, ca.v, ca.n, 1, &r) != 0) goto oom;
  snprintf(sub, sizeof sub, "uid/%ld", me);
  rc = write_build(out, sub, &r, itext) == 0 ? 0 : 1;
  goto out;
oom:
  fprintf(stderr, "ca-certs-compile: out of memory\n");
out:
  resolved_free(&r);
  entries_free(&ents);
  spans_free(&fx); spans_free(&ca); spans_free(&bcerts); spans_free(&sc); spans_free(&kc);
  strs_free(&inputs);
  free(cands); free(all); free(btext); free(itext);
  free(exe); free(tree); free(exedir); free(bundle); free(distrust); free(blocked);
  free(fxplist); free(fxcerts); free(out);
#ifdef __APPLE__
  free(uxml); free(axml);
#endif
  return rc;
}

int main(int argc, char **argv) {
  /* Options, each taking one value. Add a flag by adding a row. */
  const char *o_entries = NULL, *o_bundle = NULL, *o_distrust = NULL, *o_blocked = NULL,
             *o_out = NULL, *o_uid = NULL, *o_aplist = NULL, *o_acerts = NULL, *o_uplist = NULL,
             *o_ucerts = NULL, *o_iprefix = NULL, *o_ctree = NULL, *o_splist = NULL, *o_scerts = NULL;
  struct { const char *name; const char **val; } opts[] = {
    { "--entries", &o_entries }, { "--bundle", &o_bundle }, { "--distrust", &o_distrust },
    { "--blocked", &o_blocked }, { "--out", &o_out }, { "--uid", &o_uid },
    { "--admin-plist", &o_aplist }, { "--admin-certs", &o_acerts },
    { "--system-plist", &o_splist }, { "--system-certs", &o_scerts },
    { "--user-plist", &o_uplist }, { "--user-certs", &o_ucerts },
    { "--inputs-prefix", &o_iprefix }, { "--contract-tree", &o_ctree },
  };
  const int nopts = (int)(sizeof opts / sizeof opts[0]);
  entries ents; resolved r; spans ca = { NULL, 0, 0 }, bcerts = { NULL, 0, 0 }; strs inputs = { NULL, 0, 0 };
  span *cands = NULL;
  uint8_t *btext = NULL; size_t blen = 0; int bok = 0, i, k, rc = 1, wrc = 0, child_rc = 0;
  char err[512], *casedir = NULL, *slash, sub[64], *itext = NULL;
  long uid = -1; span bt; int production = 0;
  /* the tree whose contract bundle and receipt follow the system build, or NULL */
  const char *contract_tree = NULL;
#ifdef __APPLE__
  char *p_bundle = NULL, *p_distrust = NULL, *p_blocked = NULL, *p_out = NULL;
  const char *tsdir = NULL; spans sc = { NULL, 0, 0 };
#endif

  for (i = 1; i < argc; i++) {
    if (strcmp(argv[i], "--standalone") == 0) {
      if (argc != 2) return usage("--standalone takes no other argument", NULL);
      return standalone(argv[0]);
    }
  }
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
  if (!o_splist != !o_scerts) return usage("--system-plist and --system-certs go together", NULL);
  if (o_uplist && !o_uid) return usage("--user-plist needs ", "--uid");
  if (o_iprefix) {
    const char *eq = strchr(o_iprefix, '=');
    if (!eq || eq == o_iprefix || o_iprefix[0] != '/' || eq[1] != '/')
      return usage("--inputs-prefix wants /FROM=/TO: ", o_iprefix);
    inputs_from = o_iprefix; inputs_from_len = (size_t)(eq - o_iprefix); inputs_to = eq + 1;
  }
  if (!o_entries && !o_aplist && !o_uplist && !o_splist) {
#ifdef __APPLE__
    if (o_bundle) return usage("production mode takes no ", "--bundle");
    if (o_distrust) return usage("production mode takes no ", "--distrust");
    if (o_blocked) return usage("production mode takes no ", "--blocked");
    if (o_iprefix) return usage("production mode takes no ", "--inputs-prefix");
    if (o_ctree) return usage("production mode takes no ", "--contract-tree");
    production = 1;
    arm_watchdog();
#else
    return usage("production mode (no --entries, --admin-plist, --system-plist or --user-plist) is not available in this build", NULL);
#endif
  } else {
    if (!o_bundle) return usage("portable mode needs ", "--bundle");
    if (!o_distrust) return usage("portable mode needs ", "--distrust");
    if (!o_blocked) return usage("portable mode needs ", "--blocked");
    if (!o_out) return usage("portable mode needs ", "--out");
    contract_tree = o_ctree;
  }

  memset(&ents, 0, sizeof ents);
  memset(&r, 0, sizeof r);
#ifdef __APPLE__
  if (production) {
    /* CA_CERTS_TREE (a test hook) stands in for the installed tree. */
    const char *tree = getenv("CA_CERTS_TREE");
    int hooked = tree && *tree;
    if (!hooked) tree = default_tree;
    /* Paths are used after the run has changed directory (into a user's Keychains), so only
     * absolute ones are taken. */
    if (tree[0] != '/') {
      fprintf(stderr, "ca-certs-compile: CA_CERTS_TREE must be an absolute path in production mode: %s\n", tree);
      goto out;
    }
    if (o_out && o_out[0] != '/') {
      fprintf(stderr, "ca-certs-compile: --out must be an absolute path in production mode: %s\n", o_out);
      goto out;
    }
    trim_daemon_log(tree);
    if (hooked && debug_on()) fprintf(stderr, "ca-certs-compile: debug: CA_CERTS_TREE=%s (a test hook) stands in for %s\n", tree, default_tree);
    if (!(p_bundle = joinpath(tree, "share/ca-certs/ca-certificates.crt"))
        || !(p_distrust = joinpath(tree, "share/ca-certs/distrust"))
        || !(p_blocked = joinpath(tree, "share/ca-certs/blocked"))
        || !(p_out = joinpath(tree, "var/trust"))) goto oom;
    o_bundle = p_bundle; o_distrust = p_distrust; o_blocked = p_blocked;
    /* Only production's own output is the system's: with --out it is somewhere else's. */
    if (!o_out) { o_out = p_out; contract_tree = tree; }
    /* CA_CERTS_TRUST_SETTINGS_DIR (a test hook) stands in for the Trust Settings directory. */
    tsdir = getenv("CA_CERTS_TRUST_SETTINGS_DIR");
    if (!tsdir || !*tsdir) tsdir = "/Library/Security/Trust Settings";
    else if (debug_on()) fprintf(stderr, "ca-certs-compile: debug: CA_CERTS_TRUST_SETTINGS_DIR=%s (a test hook) stands in for /Library/Security/Trust Settings\n", tsdir);
    /* a killed run's keychain copies go, whatever this run reads */
    (void)keychain_tmp_clear(o_out);
    if (sec_read_system(&ents)) goto oom;
    if (add_system_inputs(&inputs, tsdir)) goto oom;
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
  if (read_cert_dir("--distrust", o_distrust, 1, 1, &ca, &inputs)) goto out;
  if (read_cert_dir("--blocked", o_blocked, 1, 1, &ca, &inputs)) goto out;

  /* The plists' candidates beyond their own directories (or, in production, Security.framework's):
   * the bundle (when good), then ca-certs' distrust and blocked certificates. Their entries follow
   * --entries' (or the system domain's). */
  if (o_aplist || o_uplist || o_splist || production) {
    if (bok) {
      bt.p = btext; bt.n = blen;
      if (pem_each_cert(bt, spans_cb, &bcerts) < 0) goto oom;
    }
    if (bcerts.n + ca.n > 0 && !(cands = malloc((size_t)(bcerts.n + ca.n) * sizeof *cands))) goto oom;
    for (i = 0; i < bcerts.n; i++) cands[i] = bcerts.v[i];
    for (i = 0; i < ca.n; i++) cands[bcerts.n + i] = ca.v[i];
    if (o_aplist && read_plist("--admin-plist", o_aplist, "--admin-certs", o_acerts, D_ADMIN,
                               cands, bcerts.n + ca.n, &ents, &inputs)) goto out;
    if (o_splist && read_plist("--system-plist", o_splist, "--system-certs", o_scerts, D_SYSREC,
                               cands, bcerts.n + ca.n, &ents, &inputs)) goto out;
    if (o_uplist && read_plist("--user-plist", o_uplist, "--user-certs", o_ucerts, D_USER,
                               cands, bcerts.n + ca.n, &ents, &inputs)) goto out;
#ifdef __APPLE__
    if (production) {
      if (sec_admin_candidates(spans_cb, &sc)) goto oom;
      if (read_export(SEC_ADMIN, &ents, &sc, cands, bcerts.n + ca.n)) goto oom;
      if (read_export(SEC_SYSTEM, &ents, &sc, cands, bcerts.n + ca.n)) goto oom;
      if (add_cands(&ents, sc.v, sc.n)) goto oom;
      debug_admin(&ents);
    }
#endif
  }

  bt.p = btext; bt.n = blen;
  /* Production with --uid writes just that user (below); otherwise system/, or portable's uid/N. */
  if (!production && uid >= 0 && !o_uplist && !has_user_entries(&ents)) {
    /* uid/<uid>/ exists only while that user has user-domain trust settings (the design's
     * "Outputs"): in portable mode, a user plist or a user entry. None: any old one goes. */
    wrc = remove_uid(o_out, (int)uid);
  } else if (!production || uid < 0) {
    if (!(itext = inputs_text(inputs.v, inputs.n, NULL, 0))) goto oom;
    if (resolve(&ents, bt, bok, ca.v, ca.n, !production && uid >= 0, &r) != 0) goto oom;
    if (uid >= 0) snprintf(sub, sizeof sub, "uid/%ld", uid);
    else strcpy(sub, "system");
    wrc = write_build(o_out, sub, &r, itext);
    /* The contract bundle follows every system build (the design's "The contract bundle"). */
    if (wrc == 0 && uid < 0 && contract_tree && publish_contract(o_out, contract_tree, bt)) wrc = -1;
  }
#ifdef __APPLE__
  if (production) {
    /* Then the users: system/ is published first, so a user failure never holds it back. */
    users_ctx uc;
    uc.out = o_out; uc.es = &ents; uc.sysin = &inputs; uc.sc = &sc; uc.cands = cands;
    uc.ncands = bcerts.n + ca.n; uc.bt = bt; uc.bok = bok; uc.ca = &ca;
    switch (production_users(&uc, tsdir, uid)) {
    case 0: break;
    case 1: wrc = -1; break;
    case 2: wrc = -1; if (user_child_mode()) child_rc = CHILD_STOP_RUN; break;
    default: goto oom;
    }
  }
#endif
  if (wrc == 0) rc = 0;
  else if (child_rc) rc = child_rc;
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
  spans_free(&sc);
#endif
  return rc;
}
