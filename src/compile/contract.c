/* The contract bundle and the receipt's bundle-omitted lines, kept in step with system/current. */
#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include "contract.h"
#include "pem.h"
#include "sha.h"
#include "write.h"

#define PATHLEN 4096
#define OMITTED "bundle-omitted "

static void complain(const char *what, const char *path) {
  fprintf(stderr, "ca-certs-compile: %s %s: %s\n", what, path, strerror(errno));
}

static int pathf(char *b, const char *a, const char *c) {
  int n = snprintf(b, PATHLEN, "%s%s", a, c);
  if (n < 0 || n >= PATHLEN) { fprintf(stderr, "ca-certs-compile: path too long\n"); return -1; }
  return 0;
}

/* --- a growable byte buffer --- */
typedef struct { char *p; size_t n, cap; int oom; } buf;

static void put(buf *b, const void *s, size_t n) {
  if (b->oom) return;
  if (b->n + n + 1 > b->cap) {
    size_t nc = b->cap ? b->cap : 4096; char *np;
    while (nc < b->n + n + 1) nc *= 2;
    if (!(np = realloc(b->p, nc))) { b->oom = 1; return; }
    b->p = np; b->cap = nc;
  }
  memcpy(b->p + b->n, s, n); b->n += n; b->p[b->n] = '\0';
}

/* All of PATH into b. A missing file is *missing = 1 and 0; another failure is -1 with a message. */
static int slurp(const char *path, buf *b, int *missing) {
  char chunk[8192]; int fd; ssize_t r;
  *missing = 0;
  if ((fd = open(path, O_RDONLY)) < 0) {
    if (errno == ENOENT) { *missing = 1; return 0; }
    complain("cannot open", path); return -1;
  }
  for (;;) {
    r = read(fd, chunk, sizeof chunk);
    if (r < 0) {
      if (errno == EINTR) continue;
      complain("cannot read", path); close(fd); return -1;
    }
    if (r == 0) break;
    put(b, chunk, (size_t)r);
  }
  close(fd);
  if (b->oom) { fprintf(stderr, "ca-certs-compile: out of memory\n"); return -1; }
  return 0;
}

/* DATA, whole, to PATH: written to TMP (0644, fsynced), then renamed over PATH. */
static int replace_file(const char *path, const char *tmp, const char *data, size_t n) {
  size_t off = 0; int fd;
  if ((fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0644)) < 0) { complain("cannot create", tmp); return -1; }
  while (off < n) {
    ssize_t w = write(fd, data + off, n - off);
    if (w < 0) {
      if (errno == EINTR) continue;
      complain("cannot write", tmp); goto fail;
    }
    off += (size_t)w;
  }
  if (fchmod(fd, 0644) != 0) { complain("cannot chmod", tmp); goto fail; }
  if (fsync(fd) != 0) { complain("cannot fsync", tmp); goto fail; }
  if (close(fd) != 0) { fd = -1; complain("cannot close", tmp); goto fail; }
  fd = -1;
  if (rename(tmp, path) != 0) { complain("cannot rename", tmp); goto fail; }
  return 0;
fail:
  if (fd >= 0) close(fd);
  unlink(tmp);
  return -1;
}

/* --- SHA-1s, as 40 uppercase hex digits --- */
typedef struct { char (*v)[41]; int n, cap, oom; } hexes;

static int hexes_has(const hexes *h, const char *x, size_t len) {
  int i;
  if (len != 40) return -1;
  for (i = 0; i < h->n; i++) if (memcmp(h->v[i], x, 40) == 0) return i;
  return -1;
}
static int hexes_add_cb(span der, void *ctx) {
  static const char hx[] = "0123456789ABCDEF";
  hexes *h = ctx; uint8_t d[20]; char x[41]; int i;
  sha1(der.p, der.n, d);
  for (i = 0; i < 20; i++) { x[2 * i] = hx[d[i] >> 4]; x[2 * i + 1] = hx[d[i] & 15]; }
  x[40] = '\0';
  if (hexes_has(h, x, 40) >= 0) return 0;
  if (h->n == h->cap) {
    int nc = h->cap ? h->cap * 2 : 64;
    char (*nv)[41] = realloc(h->v, (size_t)nc * sizeof *nv);
    if (!nv) { h->oom = 1; return 1; }
    h->v = nv; h->cap = nc;
  }
  memcpy(h->v[h->n++], x, 41);
  return 0;
}

/* The shipped roots absent from the anchors, in the shipped bundle's order, into omitted. */
typedef struct { const hexes *anchors; hexes *omitted; } omit_ctx;
static int omit_cb(span der, void *ctx) {
  omit_ctx *c = ctx; hexes one = { NULL, 0, 0, 0 }; int rc = 0;
  if (hexes_add_cb(der, &one)) return 1;
  if (hexes_has(c->anchors, one.v[0], 40) < 0 && hexes_has(c->omitted, one.v[0], 40) < 0) rc = hexes_add_cb(der, c->omitted);
  free(one.v);
  return rc;
}

/* OLD's lines with its bundle-omitted lines brought to OMITTED, into b (see contract.h). */
static void receipt_text(const buf *old, const hexes *omitted, buf *b) {
  const char *s = old->p ? old->p : "", *end = s + old->n, *e;
  size_t pl = strlen(OMITTED); char *done = calloc((size_t)omitted->n + 1, 1); int i;
  if (!done) { b->oom = 1; return; }
  for (; s < end; s = e + 1) {
    if (!(e = memchr(s, '\n', (size_t)(end - s)))) e = end;
    if ((size_t)(e - s) >= pl && memcmp(s, OMITTED, pl) == 0) {
      i = hexes_has(omitted, s + pl, (size_t)(e - s) - pl);
      if (i < 0 || done[i]) continue;
      done[i] = 1;
    }
    put(b, s, (size_t)(e - s)); put(b, "\n", 1);
    if (e == end) break;
  }
  for (i = 0; i < omitted->n; i++) {
    if (done[i]) continue;
    put(b, OMITTED, pl); put(b, omitted->v[i], 40); put(b, "\n", 1);
  }
  free(done);
}

/* TREE/../var/ca-certs, the receipt's directory, into vdir. 0, or -1 with a message. */
static int receipt_dir(const char *tree, char *vdir) {
  char t[PATHLEN], *slash; size_t tl;
  if (pathf(t, tree, "")) return -1;
  for (tl = strlen(t); tl > 1 && t[tl - 1] == '/'; tl--) t[tl - 1] = '\0';
  if ((slash = strrchr(t, '/'))) slash[slash == t ? 1 : 0] = '\0';
  else strcpy(t, ".");
  return pathf(vdir, t, "/var/ca-certs");
}

/* What a run that died between writing a .tmp and renaming it left: removed under the lock, so
 * no later reader of the directory finds it. 0, or -1 with a message. */
static int clear_debris(const char *tree) {
  char p[PATHLEN], vdir[PATHLEN]; int i;
  for (i = 0; i < 2; i++) {
    if (i == 0 ? pathf(p, tree, "/etc/openssl/certs/ca-certificates.crt.tmp")
               : receipt_dir(tree, vdir) || pathf(p, vdir, "/receipt.compile.tmp")) return -1;
    if (unlink(p) != 0 && errno != ENOENT && errno != ENOTDIR) { complain("cannot remove", p); return -1; }
  }
  return 0;
}

int publish_contract(const char *outroot, const char *tree, span shipped) {
  char p[PATHLEN], tmp[PATHLEN], vdir[PATHLEN];
  buf anchors = { NULL, 0, 0, 0 }, old = { NULL, 0, 0, 0 }, text = { NULL, 0, 0, 0 };
  hexes have = { NULL, 0, 0, 0 }, omitted = { NULL, 0, 0, 0 };
  int lock, missing, rc = -1, got; struct stat st; span a; omit_ctx oc;

  if ((lock = write_lock(outroot)) < 0) return -1;
  if (clear_debris(tree)) goto out;
  if (pathf(p, outroot, "/system/current/bundle-anchors.pem") || slurp(p, &anchors, &missing)) goto out;
  if (missing) { errno = ENOENT; complain("cannot open", p); goto out; }
  a.p = (const uint8_t *)anchors.p; a.n = anchors.n;
  if ((got = pem_each_cert(a, hexes_add_cb, &have)) < 0 || have.oom) {
    if (have.oom) fprintf(stderr, "ca-certs-compile: out of memory\n");
    else fprintf(stderr, "ca-certs-compile: %s: unreadable\n", p);
    goto out;
  }
  if (got == 0) {   /* never empty the contract bundle */
    const char *dbg = getenv("CA_CERTS_COMPILE_DEBUG");
    if (dbg && strcmp(dbg, "1") == 0)
      fprintf(stderr, "ca-certs-compile: debug: system/current has no bundle anchors; contract bundle kept as it was\n");
    rc = 0; goto out;
  }

  if (pathf(p, tree, "/etc/openssl/certs/ca-certificates.crt") || pathf(tmp, p, ".tmp")
      || replace_file(p, tmp, anchors.p, anchors.n)) goto out;

  oc.anchors = &have; oc.omitted = &omitted;
  if (shipped.n && (pem_each_cert(shipped, omit_cb, &oc) < 0 || omitted.oom)) {
    fprintf(stderr, "ca-certs-compile: out of memory\n"); goto out;
  }
  /* the receipt lives beside the tree: TREE/../var/ca-certs/receipt */
  if (receipt_dir(tree, p)) goto out;
  if (stat(p, &st) != 0) {
    if (errno == ENOENT) { rc = 0; goto out; }
    complain("cannot stat", p); goto out;
  }
  strcpy(vdir, p);
  if (pathf(p, vdir, "/receipt") || pathf(tmp, vdir, "/receipt.compile.tmp") || slurp(p, &old, &missing)) goto out;
  receipt_text(&old, &omitted, &text);
  if (text.oom) { fprintf(stderr, "ca-certs-compile: out of memory\n"); goto out; }
  if (missing ? text.n == 0 : (text.n == old.n && (text.n == 0 || memcmp(text.p, old.p, text.n) == 0))) {
    rc = 0; goto out;
  }
  rc = replace_file(p, tmp, text.p ? text.p : "", text.n);
out:
  close(lock);
  free(anchors.p); free(old.p); free(text.p); free(have.v); free(omitted.v);
  return rc;
}
