/* PEM certificate iterator. Lenient about line endings (LF or CRLF) and about text outside
 * blocks; strict about what is inside a CERTIFICATE block. */
#include <stdlib.h>
#include <string.h>
#include "pem.h"

static const char BEGIN[] = "-----BEGIN CERTIFICATE-----";
static const char END[] = "-----END CERTIFICATE-----";

static int is_ws(uint8_t c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }

static int b64val(uint8_t c) {
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return c - 'a' + 26;
  if (c >= '0' && c <= '9') return c - '0' + 52;
  if (c == '+') return 62;
  if (c == '/') return 63;
  return -1;
}

/* Does the line [p, p+n) consist of marker, surrounded only by whitespace? */
static int is_marker(const uint8_t *p, size_t n, const char *m) {
  size_t ml = strlen(m);
  while (n && is_ws(p[0])) { p++; n--; }
  while (n && is_ws(p[n - 1])) n--;
  return n == ml && memcmp(p, m, ml) == 0;
}

/* Decodes [p, p+n) into out (size >= n); returns length or -1. */
static long decode(const uint8_t *p, size_t n, uint8_t *out) {
  size_t i, o = 0; uint32_t acc = 0; int q = 0, pad = 0;
  for (i = 0; i < n; i++) {
    int v;
    if (is_ws(p[i])) continue;
    if (p[i] == '=') { pad++; if (pad > 2) return -1; continue; }
    if (pad) return -1;               /* data after padding */
    v = b64val(p[i]);
    if (v < 0) return -1;
    acc = (acc << 6) | (uint32_t)v;
    if (++q == 4) {
      out[o++] = (uint8_t)(acc >> 16); out[o++] = (uint8_t)(acc >> 8); out[o++] = (uint8_t)acc;
      q = 0; acc = 0;
    }
  }
  if (q == 0 && pad) return -1;
  if (q == 1) return -1;
  if (q == 2) { if (pad != 2) return -1; out[o++] = (uint8_t)(acc >> 4); }
  else if (q == 3) { if (pad != 1) return -1; out[o++] = (uint8_t)(acc >> 10); out[o++] = (uint8_t)(acc >> 2); }
  return (long)o;
}

int pem_each_cert(span text, int (*cb)(span der, void *ctx), void *ctx) {
  size_t pos = 0, n = text.n; int count = 0;
  while (pos < n) {
    size_t ls = pos, le = pos;
    while (le < n && text.p[le] != '\n') le++;
    pos = le < n ? le + 1 : le;
    if (is_marker(text.p + ls, le - ls, BEGIN)) {
      size_t bs = pos, be = 0; int found = 0; uint8_t *buf; long dn; span d;
      while (pos < n) {
        size_t s2 = pos, e2 = pos;
        while (e2 < n && text.p[e2] != '\n') e2++;
        pos = e2 < n ? e2 + 1 : e2;
        if (is_marker(text.p + s2, e2 - s2, END)) { be = s2; found = 1; break; }
      }
      if (!found) return -1;
      buf = malloc(be - bs + 1);
      if (!buf) return -1;
      dn = decode(text.p + bs, be - bs, buf);
      if (dn <= 0) { free(buf); return -1; }
      d.p = buf; d.n = (size_t)dn;
      if (cb(d, ctx) != 0) { free(buf); return -1; }
      free(buf);
      count++;
    }
  }
  return count;
}
