/* The user domain in production: whose a user file is, its contents as XML, and the user's
 * keychains as candidates. Darwin only: the portable builds leave macos_*.c out. Uses only APIs
 * present on 10.9. */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <membership.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>
#include <uuid/uuid.h>
#include <CoreFoundation/CoreFoundation.h>
#include "macos_sec.h"
#include "macos_user.h"
#include "plist_xml.h"
#include "write.h"

static int debugging(void) {
  const char *v = getenv("CA_CERTS_COMPILE_DEBUG");
  return v && strcmp(v, "1") == 0;
}

int user_uuid_to_uid(const uint8_t uuid[16], long *uid) {
  uuid_t u; id_t id; int type, e;
  memcpy(u, uuid, sizeof u);
  if ((e = mbr_uuid_to_id(u, &id, &type)) != 0) {
    if (e == ENOENT) return 1;   /* no such user */
    errno = e; return -1;        /* the lookup failed: say nothing about this user */
  }
  if (type != ID_TYPE_UID) return 1;
  if (id > 2147483647U) return 1;   /* nobody (-2) and the like: no uid/<n> the CLI could name */
  *uid = (long)id;
  return 0;
}

int user_uid_to_uuid(long uid, uint8_t uuid[16]) {
  uuid_t u; int e;
  if (uid < 0 || uid > 2147483647L) return 1;
  if ((e = mbr_uid_to_uuid((uid_t)uid, u)) != 0) {
    if (e == ENOENT) return 1;
    errno = e; return -1;
  }
  memcpy(uuid, u, 16);
  return 0;
}

const uuid_mapper user_mapper = { user_uuid_to_uid, user_uid_to_uuid };

int user_outputs_supported(void) {
  struct utsname u;
  if (uname(&u) != 0) return 0;   /* unknown: fail toward the system output */
  return atoi(u.release) < 20;
}

int user_plist_xml(const char *path, uint8_t **xml, size_t *n, struct stat *st, int *errnum,
                   char *err, size_t errlen) {
  int fd; uint8_t *raw = NULL; size_t len = 0; CFDataRef data = NULL, out = NULL;
  CFPropertyListRef pl = NULL; int rc = -2;
  *xml = NULL; *n = 0; *errnum = 0;
  /* O_NONBLOCK: a FIFO named like a user's plist must not block the open; S_ISREG then refuses it */
  if ((fd = open(path, O_RDONLY | O_NONBLOCK)) < 0 || fstat(fd, st) != 0) {
    *errnum = errno;
    snprintf(err, errlen, "%s", strerror(*errnum));
    if (fd >= 0) close(fd);
    return 0;
  }
  if (!S_ISREG(st->st_mode)) {
    *errnum = S_ISDIR(st->st_mode) ? EISDIR : EFTYPE;
    snprintf(err, errlen, "not a regular file");
    close(fd);
    return 0;
  }
  if ((size_t)st->st_size > PLIST_MAX_BYTES) {
    close(fd);
    snprintf(err, errlen, "larger than %lu bytes", (unsigned long)PLIST_MAX_BYTES);
    return -1;
  }
  if (!(raw = malloc(st->st_size ? (size_t)st->st_size : 1))) { close(fd); return -2; }
  while (len < (size_t)st->st_size) {
    ssize_t r = read(fd, raw + len, (size_t)st->st_size - len);
    if (r < 0 && errno == EINTR) continue;
    if (r < 0) { *errnum = errno; snprintf(err, errlen, "%s", strerror(*errnum)); close(fd); free(raw); return 0; }
    if (r == 0) break;
    len += (size_t)r;
  }
  close(fd);
  if (!(data = CFDataCreate(NULL, raw, (CFIndex)len))) goto out;
  pl = CFPropertyListCreateWithData(NULL, data, kCFPropertyListImmutable, NULL, NULL);
  if (!pl) { snprintf(err, errlen, "not a property list CoreFoundation can read"); rc = -1; goto out; }
  out = CFPropertyListCreateData(NULL, pl, kCFPropertyListXMLFormat_v1_0, 0, NULL);
  if (!out) { snprintf(err, errlen, "a property list CoreFoundation can't write as XML"); rc = -1; goto out; }
  len = (size_t)CFDataGetLength(out);
  if (!(*xml = malloc(len ? len : 1))) goto out;
  memcpy(*xml, CFDataGetBytePtr(out), len);
  *n = len;
  rc = 1;
out:
  if (out) CFRelease(out);
  if (pl) CFRelease(pl);
  if (data) CFRelease(data);
  free(raw);
  return rc;
}

static int cmp_name(const void *a, const void *b) {
  return strcmp(*(char *const *)a, *(char *const *)b);
}

/* cb, for at most KEYCHAIN_CERTS_MAX certificates in all: past that, it stops the keychain's
 * certificates with full set. */
struct capctx { int (*cb)(span der, void *ctx); void *ctx; keychain_budget *b; int full; };
static int cert_cb(span der, void *ctx) {
  struct capctx *c = ctx;
  if (!keychain_budget_cert(c->b)) { c->full = 1; return 1; }
  return c->cb(der, c->ctx);
}

int user_keychain_candidates(long uid, const char *outroot, int (*cb)(span der, void *ctx), void *ctx) {
  struct passwd *pw; const char *home, *hook; char dir[2048], copy[4200], tmp[4096];
  DIR *d; struct dirent *de; char **names = NULL, **nn; int cnt = 0, cap = 0, i, rc = 0, cwd = -1, lk = -1;
  keychain_budget budget; struct capctx certs;
  keychain_budget_init(&budget);
  errno = 0;
  if (!(pw = getpwuid((uid_t)uid)) || !pw->pw_dir || !*pw->pw_dir) {
    if (debugging()) fprintf(stderr, "ca-certs-compile: debug: uid %ld has no home; no keychain candidates\n", uid);
    return 0;
  }
  home = pw->pw_dir;
  /* CA_CERTS_USER_HOME (a test hook) stands in for the user's home. */
  if ((hook = getenv("CA_CERTS_USER_HOME")) && *hook) {
    if (debugging()) fprintf(stderr, "ca-certs-compile: debug: CA_CERTS_USER_HOME=%s (a test hook) stands in for %s\n", hook, home);
    home = hook;
  }
  if (snprintf(dir, sizeof dir, "%s/Library/Keychains", home) >= (int)sizeof dir) return 0;
  /* Each step opened without following a symlink, and checked by the open descriptor, so a swap
   * after a check can send root nowhere else; the keychains are read from root-only copies. */
  if ((cwd = open(".", O_RDONLY)) < 0) {
    fprintf(stderr, "ca-certs-compile: cannot open the current directory: %s; uid %ld's keychains not read\n", strerror(errno), uid);
    return 0;
  }
  if (!user_keychain_dir_enter(home, uid)) {
    if (debugging()) fprintf(stderr, "ca-certs-compile: debug: %s: not a directory of uid %ld's (a symlink on the way, or missing); no keychain candidates\n", dir, uid);
    goto out;
  }
  if (!(d = opendir("."))) {
    if (debugging()) fprintf(stderr, "ca-certs-compile: debug: %s: %s; no keychain candidates\n", dir, strerror(errno));
    goto out;
  }
  while ((de = readdir(d))) {
    size_t l = strlen(de->d_name); char *s;
    if (de->d_name[0] == '.' || l <= 9 || strcmp(de->d_name + l - 9, ".keychain") != 0) continue;
    if (cnt == KEYCHAIN_NAMES_MAX) {
      fprintf(stderr, "ca-certs-compile: %s: over %d keychain names; the rest not read\n", dir, KEYCHAIN_NAMES_MAX);
      break;
    }
    if (cnt == cap) {
      int nc = cap ? cap * 2 : 8;
      if (!(nn = realloc(names, (size_t)nc * sizeof *nn))) { rc = -1; break; }
      names = nn; cap = nc;
    }
    if (!(s = malloc(l + 1))) { rc = -1; break; }
    memcpy(s, de->d_name, l + 1);
    names[cnt++] = s;
  }
  closedir(d);
  if (rc == 0 && cnt) qsort(names, (size_t)cnt, sizeof *names, cmp_name);
  for (i = 0; rc == 0 && i < cnt; i++) {
    struct stat st; int fd;
    /* O_NOFOLLOW and O_NONBLOCK, then fstat: a symlink, a FIFO or another user's file could hang
     * or mislead root */
    fd = open(names[i], O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0 || fstat(fd, &st) != 0 || !user_keychain_ok(&st, uid)) {
      if (debugging()) fprintf(stderr, "ca-certs-compile: debug: %s/%s: not a regular file of uid %ld's; skipped\n", dir, names[i], uid);
      if (fd >= 0) close(fd);
      continue;
    }
    switch (keychain_budget_take(&budget, &st)) {
    case KB_TAKE: break;
    case KB_TOOBIG:
      if (!budget.said_too_big)
        fprintf(stderr, "ca-certs-compile: %s/%s: over %ld MiB; not read\n", dir, names[i], KEYCHAIN_MAX >> 20);
      budget.said_too_big = 1;
      close(fd);
      continue;
    case KB_SEEN:
      if (debugging()) fprintf(stderr, "ca-certs-compile: debug: %s/%s: a keychain already read; skipped\n", dir, names[i]);
      close(fd);
      continue;
    default:
      fprintf(stderr, "ca-certs-compile: %s/%s: past uid %ld's keychain budget (%d files, %ld MiB); it and the rest not read\n",
              dir, names[i], uid, KEYCHAIN_FILES_MAX, KEYCHAIN_MAX >> 20);
      close(fd);
      goto done;
    }
    if (lk < 0 && (lk = keychain_tmp_open(outroot, tmp, sizeof tmp)) < 0) {
      fprintf(stderr, "ca-certs-compile: %s/.tmp-keychains: %s; uid %ld's keychains not read\n", outroot, strerror(errno), uid);
      close(fd);
      break;
    }
    if (keychain_copy(fd, st.st_size, tmp, copy, sizeof copy) != 0) {
      if (debugging()) fprintf(stderr, "ca-certs-compile: debug: %s/%s: could not copy; skipped\n", dir, names[i]);
      close(fd);
      continue;
    }
    close(fd);
    certs.cb = cb; certs.ctx = ctx; certs.b = &budget; certs.full = 0;
    if (sec_keychain_certs(copy, cert_cb, &certs)) {
      if (!certs.full) rc = -1;
      else {
        fprintf(stderr, "ca-certs-compile: uid %ld: past %d certificates in its keychains; the rest not read\n",
                uid, KEYCHAIN_CERTS_MAX);
        unlink(copy);
        goto done;
      }
    }
    unlink(copy);
  }
done:
  for (i = 0; i < cnt; i++) free(names[i]);
  free(names);
out:
  if (lk >= 0) keychain_tmp_close(tmp, lk);
  if (fchdir(cwd) != 0) {
    fprintf(stderr, "ca-certs-compile: cannot return to the current directory: %s\n", strerror(errno));
    rc = 1;
  }
  close(cwd);
  return rc;
}
