/* The user domain's files: which files in the Trust Settings directory are users', and whose. */
#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "userplist.h"
#include "write.h"

static int hexval(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

int user_plist_name(const char *name, uint8_t uuid[16]) {
  static const char form[] = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx.plist";
  uint8_t u[16]; size_t i; int k = 0;
  if (strlen(name) != sizeof form - 1) return 0;
  for (i = 0; i < sizeof form - 1; i++) {
    if (form[i] == 'x') {
      if (hexval(name[i]) < 0) return 0;
    } else if (name[i] != form[i]) {
      return 0;
    }
  }
  for (i = 0; i < 36; i++) {
    if (name[i] == '-') continue;
    if (k % 2) u[k / 2] = (uint8_t)(u[k / 2] | hexval(name[i]));
    else u[k / 2] = (uint8_t)(hexval(name[i]) << 4);
    k++;
  }
  memcpy(uuid, u, 16);
  return 1;
}

static int by_uid_then_path(const void *a, const void *b) {
  const user_plist *x = a, *y = b;
  if (x->uid != y->uid) return x->uid < y->uid ? -1 : 1;
  return strcmp(x->path, y->path);
}

void user_plists_free(user_plist *l, int n) {
  int i;
  for (i = 0; i < n; i++) free(l[i].path);
  free(l);
}

int user_keychain_ok(const struct stat *lst, long uid) {
  return S_ISREG(lst->st_mode) && (long)lst->st_uid == uid;
}

/* Opens name in the current directory without following a symlink, and makes it the current
 * directory when it is a directory uid owns: 1, else 0. (10.9 has no openat, so fchdir it is.) */
static int enter_owned_dir(const char *name, long uid) {
  struct stat st; int fd = open(name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK), ok;
  if (fd < 0) return 0;
  ok = fstat(fd, &st) == 0 && S_ISDIR(st.st_mode) && (long)st.st_uid == uid && fchdir(fd) == 0;
  close(fd);
  return ok;
}

int keychain_too_big(off_t size) {
  return size > (off_t)KEYCHAIN_MAX;
}

void keychain_budget_init(keychain_budget *b) {
  memset(b, 0, sizeof *b);
}

int keychain_budget_take(keychain_budget *b, const struct stat *st) {
  int i;
  for (i = 0; i < b->n; i++)
    if (b->seen[i].dev == st->st_dev && b->seen[i].ino == st->st_ino) return KB_SEEN;
  if (b->n == KEYCHAIN_FILES_MAX) return KB_SPENT;
  if (keychain_too_big(st->st_size)) {
    b->seen[b->n].dev = st->st_dev; b->seen[b->n].ino = st->st_ino; b->n++;
    return KB_TOOBIG;
  }
  if (st->st_size > (off_t)KEYCHAIN_MAX - b->bytes) return KB_SPENT;
  b->seen[b->n].dev = st->st_dev; b->seen[b->n].ino = st->st_ino; b->n++;
  b->bytes += st->st_size;
  return KB_TAKE;
}

int keychain_budget_cert(keychain_budget *b) {
  if (b->certs >= KEYCHAIN_CERTS_MAX) return 0;
  b->certs++;
  return 1;
}

int keychain_copy(int fd, off_t size, const char *dir, char *out, size_t outn) {
  static unsigned serial; static char buf[65536]; int o, rc = 0; off_t left = size;
  if (snprintf(out, outn, "%s/%u.keychain", dir, serial++) >= (int)outn) return -1;
  if ((o = open(out, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600)) < 0) return -1;
  while (left > 0) {
    size_t want = left < (off_t)sizeof buf ? (size_t)left : sizeof buf; ssize_t r, k = 0;
    if ((r = read(fd, buf, want)) < 0) { if (errno == EINTR) continue; rc = -1; break; }
    if (r == 0) break;
    while (k < r) {
      ssize_t w = write(o, buf + k, (size_t)(r - k));
      if (w < 0 && errno == EINTR) continue;
      if (w <= 0) { rc = -1; break; }
      k += w;
    }
    if (rc) break;
    left -= r;
  }
  if (close(o) != 0) rc = -1;
  if (rc) unlink(out);
  return rc;
}

int user_keychain_dir_enter(const char *home, long uid) {
  return chdir(home) == 0 && enter_owned_dir("Library", uid) && enter_owned_dir("Keychains", uid);
}

int user_unreadable_fails(int is_root, int err) {
  if (err == ENOENT) return 0;
  if (err == EACCES && !is_root) return 0;
  return 1;
}

int user_plists_list(const char *dir, const uuid_mapper *map, user_plist **out, int *n) {
  DIR *d; struct dirent *de; user_plist *l = NULL, *nl; int cnt = 0, cap = 0, i, k;
  *out = NULL; *n = 0;
  if (!(d = opendir(dir))) return errno == ENOENT ? 0 : -1;
  for (;;) {
    uint8_t u[16], own[16]; long uid; size_t pn; char *p; int m;
    errno = 0;
    if (!(de = readdir(d))) {
      if (errno) goto fail;   /* a partial listing would make live users look gone */
      break;
    }
    if (!user_plist_name(de->d_name, u)) continue;
    if ((m = map->to_uid(u, &uid)) < 0) goto fail;
    if (m > 0) continue;   /* no such user */
    if ((m = map->to_uuid(uid, own)) < 0) goto fail;
    if (m > 0 || memcmp(own, u, sizeof u) != 0) continue;   /* an alias */
    if (cnt == cap) {
      int nc = cap ? cap * 2 : 8;
      if (!(nl = realloc(l, (size_t)nc * sizeof *nl))) goto oom;
      l = nl; cap = nc;
    }
    pn = strlen(dir) + strlen(de->d_name) + 2;
    if (!(p = malloc(pn))) goto oom;
    snprintf(p, pn, "%s/%s", dir, de->d_name);
    l[cnt].uid = uid; l[cnt].path = p; cnt++;
  }
  closedir(d);
  if (cnt) qsort(l, (size_t)cnt, sizeof *l, by_uid_then_path);
  /* one file per uid: the first by name */
  for (i = 0, k = 0; i < cnt; i++) {
    if (k > 0 && l[k - 1].uid == l[i].uid) { free(l[i].path); continue; }
    l[k++] = l[i];
  }
  *out = l; *n = k;
  return 0;
oom:
  errno = ENOMEM;
fail:
  {
    int e = errno ? errno : EIO;
    closedir(d);
    user_plists_free(l, cnt);
    errno = e;
  }
  return -1;
}

/* still_gone for remove_uid_if: 1 when dir holds no file of uid's, by a fresh listing. */
typedef struct { const char *dir; const uuid_mapper *map; } prune_ctx;
static int no_file_for(long uid, void *ctx) {
  const prune_ctx *c = ctx; user_plist *l; int n, i, gone = 1;
  if (user_plists_list(c->dir, c->map, &l, &n)) return -1;
  for (i = 0; i < n; i++) if (l[i].uid == uid) gone = 0;
  user_plists_free(l, n);
  return gone;
}

int user_outputs_prune(const char *outroot, const char *dir, const uuid_mapper *map, long only) {
  user_plist *l = NULL; long *have = NULL, *nh, u; int n = 0, cnt = 0, cap = 0, i, j, rc = 0, k;
  char *ud; size_t un; DIR *d; struct dirent *de; prune_ctx pc;
  un = strlen(outroot) + 5;
  if (!(ud = malloc(un))) { errno = ENOMEM; return -1; }
  snprintf(ud, un, "%s/uid", outroot);
  d = opendir(ud);
  free(ud);
  if (d) {
    while ((de = readdir(d))) {
      if ((k = uid_dir_name(de->d_name, &u)) < 0) continue;   /* ".", ".." */
      if (k == 0) {   /* a stray: no uid's, so not with --uid */
        if (only < 0 && remove_uid_stray(outroot, de->d_name)) rc = 1;
        continue;
      }
      if (only >= 0 && u != only) continue;
      if (cnt == cap) {
        int nc = cap ? cap * 2 : 8;
        if (!(nh = realloc(have, (size_t)nc * sizeof *nh))) {
          closedir(d); free(have); errno = ENOMEM; return -1;
        }
        have = nh; cap = nc;
      }
      have[cnt++] = u;
    }
    closedir(d);
  }
  /* nothing to prune: no need to list the users */
  if (cnt == 0) { free(have); return rc; }
  if (user_plists_list(dir, map, &l, &n)) { free(have); return -1; }
  /* an incomplete view of out/uid only leaves a dir for the next run */
  pc.dir = dir; pc.map = map;
  for (i = 0; i < cnt; i++) {
    for (j = 0; j < n && l[j].uid != have[i]; j++) {}
    if (j < n) continue;
    if (remove_uid_if(outroot, (int)have[i], no_file_for, &pc)) rc = 1;
  }
  free(have);
  user_plists_free(l, n);
  return rc;
}

