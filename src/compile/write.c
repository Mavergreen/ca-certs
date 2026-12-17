/* The writer: the spec's "Outputs", published atomically under a lock. */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE /* flock on glibc >= 2.19 */
#define _BSD_SOURCE     /* flock on older glibc; silent beside _DEFAULT_SOURCE */
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/types.h>
#include <unistd.h>
#include "write.h"

#define PATHLEN 4096

/* While quiet (keychain_tmp_open, whose caller says the one line), a failure is not printed:
 * quiet_errno keeps the first one's errno. */
static int quiet, quiet_errno;

static void say(int err, const char *fmt, ...) {
  va_list ap;
  if (quiet) { if (!quiet_errno) quiet_errno = err; return; }
  va_start(ap, fmt); vfprintf(stderr, fmt, ap); va_end(ap);
}

static void complain(const char *what, const char *path) {
  say(errno, "ca-certs-compile: %s %s: %s\n", what, path, strerror(errno));
}

/* snprintf into a PATHLEN buffer; -1 (with a message) when it doesn't fit */
static int pj(char *b, const char *fmt, ...) {
  va_list ap; int n;
  va_start(ap, fmt); n = vsnprintf(b, PATHLEN, fmt, ap); va_end(ap);
  if (n < 0 || n >= PATHLEN) { say(ENAMETOOLONG, "ca-certs-compile: path too long\n"); return -1; }
  return 0;
}

/* --- a growable byte buffer --- */
typedef struct { char *p; size_t n, cap; int oom; } buf;

static void put(buf *b, const void *s, size_t n) {
  if (b->oom) return;
  if (b->n + n > b->cap) {
    size_t nc = b->cap ? b->cap : 4096; char *np;
    while (nc < b->n + n) nc *= 2;
    if (!(np = realloc(b->p, nc))) { b->oom = 1; return; }
    b->p = np; b->cap = nc;
  }
  memcpy(b->p + b->n, s, n); b->n += n;
}
static void puts_(buf *b, const char *s) { put(b, s, strlen(s)); }

static void pem(buf *b, span der) {
  static const char a[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  size_t i; int col = 0; char q[4];
  puts_(b, "-----BEGIN CERTIFICATE-----\n");
  for (i = 0; i < der.n; i += 3) {
    size_t left = der.n - i;
    uint32_t v = (uint32_t)der.p[i] << 16;
    if (left > 1) v |= (uint32_t)der.p[i + 1] << 8;
    if (left > 2) v |= der.p[i + 2];
    q[0] = a[v >> 18 & 63]; q[1] = a[v >> 12 & 63];
    q[2] = left > 1 ? a[v >> 6 & 63] : '=';
    q[3] = left > 2 ? a[v & 63] : '=';
    put(b, q, 4);
    if ((col += 4) == 64) { put(b, "\n", 1); col = 0; }
  }
  if (col) put(b, "\n", 1);
  puts_(b, "-----END CERTIFICATE-----\n");
}

/* --- filesystem helpers --- */
static int fsync_dir(const char *path) {
  int fd = open(path, O_RDONLY), rc;
  if (fd < 0) { complain("cannot open", path); return -1; }
  rc = fsync(fd);
  if (rc != 0 && errno != EINVAL) { complain("cannot fsync", path); close(fd); return -1; }
  close(fd);
  return 0;
}

/* mkdir, then chmod 0755 explicitly; an existing directory is chmodded only when force */
static int mkdir755(const char *path, int force) {
  struct stat st;
  if (mkdir(path, 0755) != 0) {
    if (errno != EEXIST) { complain("cannot create", path); return -1; }
    if (stat(path, &st) != 0 || !S_ISDIR(st.st_mode)) {
      say(ENOTDIR, "ca-certs-compile: %s is not a directory\n", path); return -1;
    }
    if (!force) return 0;
  }
  if (chmod(path, 0755) != 0) { complain("cannot chmod", path); return -1; }
  return 0;
}

static int rm_tree(const char *path) {
  struct stat st; DIR *d; struct dirent *de; char p[PATHLEN]; int rc = 0;
  if (lstat(path, &st) != 0) {
    if (errno == ENOENT) return 0;
    complain("cannot stat", path); return -1;
  }
  if (!S_ISDIR(st.st_mode)) {
    if (unlink(path) != 0 && errno != ENOENT) { complain("cannot remove", path); return -1; }
    return 0;
  }
  if (!(d = opendir(path))) { complain("cannot open", path); return -1; }
  while ((de = readdir(d))) {
    if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
    if (pj(p, "%s/%s", path, de->d_name) || rm_tree(p)) { rc = -1; break; }
  }
  closedir(d);
  if (rc == 0 && rmdir(path) != 0) { complain("cannot remove", path); rc = -1; }
  return rc;
}

static int write_file(const char *dir, const char *name, const char *data, size_t n) {
  char p[PATHLEN]; int fd; size_t off = 0;
  if (pj(p, "%s/%s", dir, name)) return -1;
  if ((fd = open(p, O_WRONLY | O_CREAT | O_EXCL, 0644)) < 0) { complain("cannot create", p); return -1; }
  while (off < n) {
    ssize_t w = write(fd, data + off, n - off);
    if (w < 0) {
      if (errno == EINTR) continue;
      complain("cannot write", p); close(fd); return -1;
    }
    off += (size_t)w;
  }
  if (fchmod(fd, 0644) != 0) { complain("cannot chmod", p); close(fd); return -1; }
  if (fsync(fd) != 0) { complain("cannot fsync", p); close(fd); return -1; }
  if (close(fd) != 0) { complain("cannot close", p); return -1; }
  return 0;
}

/* n when name is build-<n> exactly, else -1 */
static long build_number(const char *name) {
  const char *s; long n = 0;
  if (strncmp(name, "build-", 6) != 0 || !name[6]) return -1;
  for (s = name + 6; *s; s++) {
    if (*s < '0' || *s > '9' || n > 99999999L) return -1;
    n = n * 10 + (*s - '0');
  }
  return n;
}

static int ends_tmp(const char *name) {
  size_t l = strlen(name);
  return l >= 4 && strcmp(name + l - 4, ".tmp") == 0;
}

/* opens and exclusively locks OUTROOT/.lock; the fd, or -1 */
static int take_lock(const char *outroot) {
  char p[PATHLEN]; int fd;
  if (pj(p, "%s/.lock", outroot)) return -1;
  if ((fd = open(p, O_RDWR | O_CREAT, 0644)) < 0) { complain("cannot open", p); return -1; }
  if (fchmod(fd, 0644) != 0) { complain("cannot chmod", p); close(fd); return -1; }
  while (flock(fd, LOCK_EX) != 0) {
    if (errno != EINTR) { complain("cannot lock", p); close(fd); return -1; }
  }
  return fd;
}

/* mkdir OUTROOT, 0755, chmodded only when created here (the lock lives in it) */
static int make_root(const char *outroot) {
  struct stat st;
  if (stat(outroot, &st) != 0) {
    if (errno != ENOENT) { complain("cannot stat", outroot); return -1; }
    return mkdir755(outroot, 1);
  }
  if (!S_ISDIR(st.st_mode)) {
    say(ENOTDIR, "ca-certs-compile: %s is not a directory\n", outroot); return -1;
  }
  return 0;
}

/* mkdir -p OUTROOT/SUB, 0755, under the lock: remove_uid, also under it, can then never rename
 * a uid/<n> away between its creation here and the build written into it */
static int make_dirs(const char *outroot, const char *sub) {
  char p[PATHLEN]; size_t base, i;
  if (pj(p, "%s/%s", outroot, sub)) return -1;
  base = strlen(outroot) + 1;
  for (i = base; ; i++) {
    if (p[i] == '/' || p[i] == '\0') {
      char c = p[i];
      p[i] = '\0';
      if (mkdir755(p, 1)) return -1;
      if (!(p[i] = c)) break;
    }
  }
  return 0;
}

static int build_files(const char *tmp, const resolved *r, const char *inputs_text, int *stopped) {
  const char *fail_after = getenv("CA_CERTS_COMPILE_FAIL_AFTER");
  const char *hang_after = getenv("CA_CERTS_COMPILE_HANG_AFTER");
  buf kc = { NULL, 0, 0, 0 }, bd = { NULL, 0, 0, 0 }, dn = { NULL, 0, 0, 0 };
  struct { const char *name; const char *p; size_t n; } f[5];
  int i, rc = 0, scoped = 0;
  for (i = 0; i < r->nk; i++) pem(&kc, r->keychain[i]);
  for (i = 0; i < r->nb; i++) pem(&bd, r->bundle[i]);
  for (i = 0; i < r->nd; i++) {
    if (!strncmp(r->deny[i], "host ", 5)) scoped = 1;
    puts_(&dn, r->deny[i]); put(&dn, "\n", 1);
  }
  if (kc.oom || bd.oom || dn.oom) { fprintf(stderr, "ca-certs-compile: out of memory\n"); rc = -1; goto out; }
  f[0].name = "format";               f[0].p = scoped ? "mavergreen-trust 3\n" : "mavergreen-trust 2\n"; f[0].n = strlen(f[0].p);
  f[1].name = "keychain-anchors.pem"; f[1].p = kc.p; f[1].n = kc.n;
  f[2].name = "bundle-anchors.pem";   f[2].p = bd.p; f[2].n = bd.n;
  f[3].name = "deny";                 f[3].p = dn.p; f[3].n = dn.n;
  f[4].name = "inputs";               f[4].p = inputs_text; f[4].n = strlen(inputs_text);
  for (i = 0; i < 5; i++) {
    if (write_file(tmp, f[i].name, f[i].p ? f[i].p : "", f[i].n)) { rc = -1; goto out; }
    if (fail_after && strcmp(fail_after, f[i].name) == 0) {
      fprintf(stderr, "ca-certs-compile: stopping after %s (CA_CERTS_COMPILE_FAIL_AFTER)\n", f[i].name);
      *stopped = 1; rc = -1; goto out;
    }
    /* CA_CERTS_COMPILE_HANG_AFTER (a test hook): hang, lock held, once that file is written, for a
     * test to kill the run there */
    if (hang_after && strcmp(hang_after, f[i].name) == 0) for (;;) pause();
  }
out:
  free(kc.p); free(bd.p); free(dn.p);
  return rc;
}

int write_build(const char *outroot, const char *sub, const resolved *r, const char *inputs_text) {
  char dir[PATHLEN], p[PATHLEN], tmp[PATHLEN], fin[PATHLEN], cur[PATHLEN], name[64], prev[256];
  DIR *d; struct dirent *de; long n, max = 0; int lock, rc = -1, stopped = 0; ssize_t pl;

  if (make_root(outroot)) return -1;
  if ((lock = take_lock(outroot)) < 0) return -1;
  if (make_dirs(outroot, sub) || pj(dir, "%s/%s", outroot, sub)) goto out;

  /* What a crash left (*.tmp) goes; the largest build number is found. */
  if (!(d = opendir(dir))) { complain("cannot open", dir); goto out; }
  while ((de = readdir(d))) {
    if (ends_tmp(de->d_name)) {
      if (pj(p, "%s/%s", dir, de->d_name) || rm_tree(p)) { closedir(d); goto out; }
    } else if ((n = build_number(de->d_name)) > max) {
      max = n;
    }
  }
  closedir(d);

  snprintf(name, sizeof name, "build-%ld", max + 1);
  if (pj(tmp, "%s/%s.tmp", dir, name) || pj(fin, "%s/%s", dir, name) || pj(cur, "%s/current", dir))
    goto out;
  if (mkdir(tmp, 0755) != 0) { complain("cannot create", tmp); goto out; }
  if (chmod(tmp, 0755) != 0) { complain("cannot chmod", tmp); goto out; }
  if (build_files(tmp, r, inputs_text, &stopped)) goto out;
  if (fsync_dir(tmp)) goto out;
  if (rename(tmp, fin) != 0) { complain("cannot rename", tmp); goto out; }
  if (fsync_dir(dir)) goto out;

  /* current's predecessor, kept by the collection below */
  pl = readlink(cur, prev, sizeof prev - 1);
  prev[pl > 0 ? pl : 0] = '\0';

  if (pj(p, "%s/current.tmp", dir)) goto out;
  if (symlink(name, p) != 0) { complain("cannot create", p); goto out; }
  if (rename(p, cur) != 0) { complain("cannot rename", p); goto out; }
  if (fsync_dir(dir)) goto out;

  /* Published. Keep the new build and its predecessor; a build that can't be collected is one
   * stderr line (rm_tree's, or opendir's), stops the collection, and leaves rc 0: the next run
   * collects it. */
  rc = 0;
  if (!(d = opendir(dir))) { complain("cannot open", dir); goto out; }
  while ((de = readdir(d))) {
    if (build_number(de->d_name) < 0 || !strcmp(de->d_name, name) || !strcmp(de->d_name, prev))
      continue;
    if (pj(p, "%s/%s", dir, de->d_name) || rm_tree(p)) break;
  }
  closedir(d);
out:
  if (stopped) rc = -1;
  close(lock);
  return rc;
}

/* run_limited's child while it runs, which the watchdog kills before the run exits */
static volatile pid_t running_child;
/* when the watchdog fires (time(NULL)), or 0 while it isn't armed */
static time_t watchdog_deadline;

static void watchdog_fire(int sig) {
  static const char m[] = "ca-certs-compile: watchdog: the run took too long; exiting, nothing more published\n";
  ssize_t w;
  (void)sig;
  if (running_child > 0) kill(running_child, SIGKILL);
  w = write(2, m, sizeof m - 1);
  (void)w;
  _exit(1);
}

long watchdog_left(void) {
  return watchdog_deadline ? (long)(watchdog_deadline - time(NULL)) : -1;
}

int child_result(int st) {
  if (!WIFEXITED(st)) return CR_DIED;
  switch (WEXITSTATUS(st)) {
  case 0: return CR_OK;
  case 2: return CR_USAGE;
  case CHILD_STOP_RUN: return CR_STOP;
  case 127: return CR_NOEXEC;
  default: return CR_FAILED;
  }
}

long current_build(const char *outroot, const char *sub) {
  char p[PATHLEN], t[64]; ssize_t n; long b;
  if (snprintf(p, sizeof p, "%s/%s/current", outroot, sub) >= (int)sizeof p) return 0;
  if ((n = readlink(p, t, sizeof t - 1)) <= 0) return 0;
  t[n] = '\0';
  return (b = build_number(t)) > 0 ? b : 0;
}

int run_limited(const char *path, char *const argv[], unsigned secs, int *status) {
  pid_t p; unsigned long waited = 0, limit = (unsigned long)secs * 1000UL; sigset_t alrm, old;
  fflush(NULL);
  /* the watchdog can't fire between the fork and the child's pid being noted */
  sigemptyset(&alrm); sigaddset(&alrm, SIGALRM);
  sigprocmask(SIG_BLOCK, &alrm, &old);
  if ((p = fork()) < 0) { sigprocmask(SIG_SETMASK, &old, NULL); return -1; }
  if (p == 0) {
    sigprocmask(SIG_SETMASK, &old, NULL);
    execv(path, argv);
    _exit(127);
  }
  running_child = p;
  sigprocmask(SIG_SETMASK, &old, NULL);
  for (;;) {
    pid_t w = waitpid(p, status, WNOHANG);
    if (w == p) { running_child = 0; return 0; }
    if (w < 0 && errno != EINTR) { running_child = 0; kill(p, SIGKILL); return -1; }
    if (waited >= limit) break;
    { struct timespec ts = { 0, 10000000L }; nanosleep(&ts, NULL); }
    waited += 10;
  }
  kill(p, SIGKILL);
  while (waitpid(p, status, 0) < 0 && errno == EINTR) {}
  running_child = 0;
  return 1;
}

int discard_partial(const char *outroot, const char *sub) {
  char dir[PATHLEN], p[PATHLEN]; DIR *d; struct dirent *de; int lock, rc = 0;
  if (pj(dir, "%s/%s", outroot, sub)) return -1;
  if (!(d = opendir(dir))) return errno == ENOENT ? 0 : (complain("cannot open", dir), -1);
  closedir(d);
  if ((lock = take_lock(outroot)) < 0) return -1;
  if ((d = opendir(dir))) {
    while ((de = readdir(d)))
      if (ends_tmp(de->d_name) && (pj(p, "%s/%s", dir, de->d_name) || rm_tree(p))) { rc = -1; break; }
    closedir(d);
  }
  close(lock);
  return rc;
}

void watchdog_arm(unsigned secs) {
  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sa.sa_handler = watchdog_fire;
  sigemptyset(&sa.sa_mask);
  sigaction(SIGALRM, &sa, NULL);
  watchdog_deadline = time(NULL) + (time_t)secs;
  alarm(secs);
}

int write_lock(const char *outroot) {
  return take_lock(outroot);
}

int keychain_tmp_open(const char *outroot, char *dir, size_t n) {
  int lk = -1, e = 0;
  if (snprintf(dir, n, "%s/.tmp-keychains", outroot) >= (int)n) { errno = ENAMETOOLONG; return -1; }
  quiet = 1; quiet_errno = 0;
  if (make_root(outroot) || (lk = take_lock(outroot)) < 0) e = quiet_errno ? quiet_errno : EIO;
  else if (rm_tree(dir) != 0) e = quiet_errno ? quiet_errno : EIO;
  else if (mkdir(dir, 0700) != 0 || chmod(dir, 0700) != 0) { e = errno; rmdir(dir); }
  quiet = 0;
  if (e) { if (lk >= 0) close(lk); errno = e; return -1; }
  return lk;
}

void keychain_tmp_close(const char *dir, int lockfd) {
  (void)rm_tree(dir);
  close(lockfd);
}

int keychain_tmp_clear(const char *outroot) {
  char p[PATHLEN]; struct stat st; int lk, rc;
  if (pj(p, "%s/.tmp-keychains", outroot)) return -1;
  if (lstat(p, &st) != 0 && errno == ENOENT) return 0;   /* nothing to clear: no lock, no OUTROOT made */
  if ((lk = take_lock(outroot)) < 0) return -1;
  rc = rm_tree(p);
  close(lk);
  return rc;
}

int remove_uid(const char *outroot, int uid) {
  return remove_uid_if(outroot, uid, NULL, NULL);
}

int uid_dir_name(const char *name, long *uid) {
  const char *s; long v = 0; size_t l = strlen(name);
  if (l > 4 && strcmp(name + l - 4, ".tmp") == 0) return 0;
  if (!*name) return -1;
  for (s = name; *s; s++) if (*s < '0' || *s > '9') return -1;
  if ((name[0] == '0' && name[1]) || l > 10) return 0;
  for (s = name; *s; s++) v = v * 10 + (*s - '0');
  if (v > 2147483647L) return 0;
  *uid = v;
  return 1;
}

int remove_uid_stray(const char *outroot, const char *name) {
  char p[PATHLEN], tmp[PATHLEN]; struct stat st; int lock, rc = -1; long u;
  if (uid_dir_name(name, &u) != 0 || strchr(name, '/')) { errno = EINVAL; return -1; }
  if (stat(outroot, &st) != 0 && errno == ENOENT) return 0;
  if ((lock = take_lock(outroot)) < 0) return -1;
  if (pj(p, "%s/uid/%s", outroot, name)) goto out;
  if (ends_tmp(name)) { rc = rm_tree(p); goto out; }
  if (pj(tmp, "%s/uid/%s.tmp", outroot, name) || rm_tree(tmp)) goto out;
  if (rename(p, tmp) != 0) {
    if (errno == ENOENT) rc = 0;
    else complain("cannot rename", p);
    goto out;
  }
  rc = rm_tree(tmp);
out:
  close(lock);
  return rc;
}

int remove_uid_if(const char *outroot, int uid, int (*still_gone)(long uid, void *ctx), void *ctx) {
  char p[PATHLEN], tmp[PATHLEN]; struct stat st; int lock, rc = -1, g;
  if (stat(outroot, &st) != 0 && errno == ENOENT) return 0;
  if ((lock = take_lock(outroot)) < 0) return -1;
  if (still_gone && (g = still_gone(uid, ctx)) != 1) {   /* decided under the lock */
    if (g != 0) {
      int e = errno;
      fprintf(stderr, "ca-certs-compile: %s/uid/%d: can't tell whether its user still has trust settings (%s); kept\n",
              outroot, uid, strerror(e));
      errno = e;
    }
    rc = g == 0 ? 0 : -1;
    goto out;
  }
  if (pj(p, "%s/uid/%d", outroot, uid) || pj(tmp, "%s/uid/%d.tmp", outroot, uid)) goto out;
  if (rm_tree(tmp)) goto out;  /* left by a crash mid-removal */
  if (rename(p, tmp) != 0) {
    if (errno == ENOENT) rc = 0;
    else complain("cannot rename", p);
    goto out;
  }
  rc = rm_tree(tmp);
out:
  close(lock);
  return rc;
}
