/* The user domain's files: which files in the Trust Settings directory are users', and whose. */
#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "userplist.h"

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

int user_unreadable_voids(int is_root, int err) {
  return is_root || err != EACCES;
}

int user_plists_list(const char *dir, const uuid_mapper *map, user_plist **out, int *n) {
  DIR *d; struct dirent *de; user_plist *l = NULL, *nl; int cnt = 0, cap = 0, i, k;
  *out = NULL; *n = 0;
  if (!(d = opendir(dir))) return errno == ENOENT ? 0 : -1;
  while ((de = readdir(d))) {
    uint8_t u[16], own[16]; long uid; size_t pn; char *p;
    if (!user_plist_name(de->d_name, u) || map->to_uid(u, &uid) != 0) continue;
    if (map->to_uuid(uid, own) != 0 || memcmp(own, u, sizeof u) != 0) continue;   /* an alias */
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
  closedir(d);
  user_plists_free(l, cnt);
  errno = ENOMEM;
  return -1;
}
