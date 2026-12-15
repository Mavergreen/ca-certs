/* --standalone's tree: where it is, and whether it is safe to compile into. Portable. */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include "standalone.h"

int standalone_path_rule(const struct stat *st, int regular, long uid) {
  if (S_ISLNK(st->st_mode)) return SR_SYMLINK;
  if (regular ? !S_ISREG(st->st_mode) : !S_ISDIR(st->st_mode)) return SR_TYPE;
  if (st->st_uid != 0 && (long)st->st_uid != uid) return SR_OWNER;
  if (st->st_mode & (S_IWGRP | S_IWOTH)) return SR_WRITABLE;
  return SR_OK;
}

static char *upto(const char *s, size_t n) {
  char *d = malloc(n + 1);
  if (d) { memcpy(d, s, n); d[n] = '\0'; }
  return d;
}

int standalone_tree_of(const char *exe, char **tree, char **exedir) {
  const char *a, *b;
  *tree = *exedir = NULL;
  if (exe[0] != '/' || !(a = strrchr(exe, '/')) || a == exe) return -1;
  for (b = a - 1; b > exe && *b != '/'; b--) {}
  if (b == exe) return -1;   /* the program's directory is a top-level one: no tree above it */
  if (!(*exedir = upto(exe, (size_t)(a - exe))) || !(*tree = upto(exe, (size_t)(b - exe)))) {
    free(*exedir); free(*tree); *tree = *exedir = NULL;
    return -1;
  }
  return 0;
}

static const char *rule_text(int why, long uid, const struct stat *st, int regular, char *b, size_t n) {
  switch (why) {
  case SR_SYMLINK: return "is a symlink";
  case SR_TYPE: return regular ? "is not a regular file" : "is not a directory";
  case SR_OWNER:
    snprintf(b, n, "is owned by uid %ld, not by root or uid %ld", (long)st->st_uid, uid);
    return b;
  default: return "is group- or world-writable";
  }
}

/* path (TREE/rel, or rel alone when tree is NULL) held to the rule: 0, or -1 with err set. */
static int check(const char *tree, const char *rel, int regular, int optional, long uid, char *err, size_t errlen) {
  char *p; size_t n = (tree ? strlen(tree) + 1 : 0) + strlen(rel) + 1; struct stat st; int why, rc = 0;
  char b[128];
  if (!(p = malloc(n))) { snprintf(err, errlen, "out of memory"); return -1; }
  if (tree) snprintf(p, n, "%s%s%s", tree, *rel ? "/" : "", rel);
  else snprintf(p, n, "%s", rel);
  if (lstat(p, &st) != 0) {
    if (!(optional && errno == ENOENT)) {
      snprintf(err, errlen, "%s: %s", p, strerror(errno));
      rc = -1;
    }
  } else if ((why = standalone_path_rule(&st, regular, uid)) != SR_OK) {
    snprintf(err, errlen, "%s %s", p, rule_text(why, uid, &st, regular, b, sizeof b));
    rc = -1;
  }
  free(p);
  return rc;
}

int standalone_tree_check(const char *tree, const char *exedir, long uid, char *err, size_t errlen) {
  static const struct { const char *rel; int regular, optional; } paths[] = {
    { "", 0, 0 }, { "share", 0, 0 }, { "share/ca-certs", 0, 0 },
    { STANDALONE_FIXTURE, 0, 0 }, { STANDALONE_FIXTURE "/certs", 0, 0 },
    { STANDALONE_FIXTURE "/SystemTrustSettings.plist", 1, 0 },
    { "share/ca-certs/ca-certificates.crt", 1, 1 },
    { "share/ca-certs/distrust", 0, 1 }, { "share/ca-certs/blocked", 0, 1 },
    { "var", 0, 1 }, { "var/trust", 0, 1 }, { "var/trust/uid", 0, 1 },
  };
  char own[64]; int i;
  for (i = 0; i < (int)(sizeof paths / sizeof paths[0]); i++)
    if (check(tree, paths[i].rel, paths[i].regular, paths[i].optional, uid, err, errlen)) return -1;
  if (check(NULL, exedir, 0, 0, uid, err, errlen)) return -1;
  snprintf(own, sizeof own, "var/trust/uid/%ld", uid);
  return check(tree, own, 0, 1, uid, err, errlen);
}

int standalone_export_action(int sec_export_rc) {
  switch (sec_export_rc) {
  case 1: return SX_APPLY;
  case 0: return SX_NONE;
  case -1: return SX_FAIL;
  default: return SX_OOM;
  }
}
