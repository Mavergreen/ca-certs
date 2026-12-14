/* Minimal definite-length DER walker for X.509 certificates. */
#include <stdlib.h>
#include <string.h>
#include "der.h"

/* Reads one TLV at in->p. On success sets *tag, *val (contents) and *tlv (whole TLV),
 * and advances in past it. */
static int tlv(span *in, uint8_t *tag, span *val, span *whole) {
  const uint8_t *p = in->p; size_t n = in->n, hl, len = 0, i;
  if (n < 2 || (p[0] & 0x1f) == 0x1f) return -1;
  if (p[1] < 0x80) { len = p[1]; hl = 2; }
  else {
    size_t k = p[1] & 0x7f;
    if (k == 0 || k > 4 || n < 2 + k) return -1;
    if (p[2] == 0) return -1;                 /* DER: no leading zero length byte */
    for (i = 0; i < k; i++) len = (len << 8) | p[2 + i];
    if (len < 0x80) return -1;                /* DER: the short form, when it fits */
    hl = 2 + k;
  }
  if (len > n - hl) return -1;
  *tag = p[0];
  val->p = p + hl; val->n = len;
  whole->p = p; whole->n = hl + len;
  in->p = p + hl + len; in->n = n - hl - len;
  return 0;
}

static int want(span *in, uint8_t tag, span *val, span *whole) {
  uint8_t t; span w;
  if (tlv(in, &t, val, whole ? whole : &w) != 0 || t != tag) return -1;
  return 0;
}

int der_cert_fields(span cert, span *issuer, span *subject, span *serial) {
  span in = cert, body, tbs, x, tail, ver;
  uint8_t t;
  if (want(&in, 0x30, &body, NULL) != 0 || in.n != 0) return -1;
  if (want(&body, 0x30, &tbs, NULL) != 0) return -1;
  /* signatureAlgorithm, then signatureValue */
  if (want(&body, 0x30, &x, NULL) != 0 || want(&body, 0x03, &x, NULL) != 0 || body.n != 0) return -1;
  if (tbs.n > 0 && tbs.p[0] == 0xa0) {
    span w;
    if (tlv(&tbs, &t, &tail, &w) != 0) return -1;
    ver = tail;
    if (want(&ver, 0x02, &x, NULL) != 0 || ver.n != 0 || x.n != 1 || x.p[0] > 2) return -1;
  }
  if (want(&tbs, 0x02, serial, NULL) != 0 || serial->n == 0) return -1;
  if (want(&tbs, 0x30, &x, NULL) != 0) return -1;             /* signature algorithm */
  if (want(&tbs, 0x30, &x, issuer) != 0) return -1;
  if (want(&tbs, 0x30, &x, NULL) != 0) return -1;             /* validity */
  if (want(&tbs, 0x30, &x, subject) != 0) return -1;
  return 0;
}

int der_self_signed(span cert) {
  span i, s, ser;
  if (der_cert_fields(cert, &i, &s, &ser) != 0) return -1;
  if (i.n != s.n) return 0;
  for (size_t k = 0; k < i.n; k++) if (i.p[k] != s.p[k]) return 0;
  return 1;
}

static int c_space(uint8_t c) { return c == ' ' || (c >= '\t' && c <= '\r'); }

/* CL_normalizeString, on [p, p+n) into out (n bytes at least); the new length. */
static size_t norm_printable(const uint8_t *p, size_t n, uint8_t *out) {
  size_t s = 0, e = n, k = 0;
  while (e > 0 && p[e - 1] == 0) e--;
  while (e > 0 && c_space(p[e - 1])) e--;
  while (s < e && c_space(p[s])) s++;
  while (s < e) {
    uint8_t c = p[s++];
    out[k++] = c >= 'a' && c <= 'z' ? (uint8_t)(c - 'a' + 'A') : c;
    if (c_space(c)) while (s < e && c_space(p[s])) s++;
  }
  return k;
}

/* One attribute value of each name: equal as the normalization has it? 1, 0, or -1 (no memory). */
static int values_equal(uint8_t ta, span va, uint8_t tb, span vb) {
  uint8_t *x, *y; size_t xn, yn; int eq;
  if (ta != tb) return 0;
  if (ta != 0x13) return va.n == vb.n && (va.n == 0 || memcmp(va.p, vb.p, va.n) == 0);
  if (!(x = malloc(va.n + 1)) || !(y = malloc(vb.n + 1))) { free(x); return -1; }
  xn = norm_printable(va.p, va.n, x); yn = norm_printable(vb.p, vb.n, y);
  eq = xn == yn && (xn == 0 || memcmp(x, y, xn) == 0);
  free(x); free(y);
  return eq;
}

int der_names_equal_normalized(span a, span b) {
  span na, nb, ra, rb, xa, xb, oa, ob, va, vb, w; uint8_t ta, tb; int eq;
  if (want(&a, 0x30, &na, NULL) != 0 || a.n != 0 || want(&b, 0x30, &nb, NULL) != 0 || b.n != 0) return -1;
  while (na.n && nb.n) {
    if (want(&na, 0x31, &ra, NULL) != 0 || want(&nb, 0x31, &rb, NULL) != 0) return -1;
    while (ra.n && rb.n) {
      if (want(&ra, 0x30, &xa, NULL) != 0 || want(&rb, 0x30, &xb, NULL) != 0) return -1;
      if (want(&xa, 0x06, &oa, NULL) != 0 || want(&xb, 0x06, &ob, NULL) != 0) return -1;
      if (tlv(&xa, &ta, &va, &w) != 0 || xa.n != 0 || tlv(&xb, &tb, &vb, &w) != 0 || xb.n != 0) return -1;
      if (oa.n != ob.n || memcmp(oa.p, ob.p, oa.n) != 0) return 0;
      if ((eq = values_equal(ta, va, tb, vb)) != 1) return eq;
    }
    if (ra.n || rb.n) return 0;
  }
  return na.n == 0 && nb.n == 0;
}

int der_is_root_cert(span cert) {
  span i, s, ser;
  if (der_cert_fields(cert, &i, &s, &ser) != 0) return -1;
  return der_names_equal_normalized(i, s);
}
