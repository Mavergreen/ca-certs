/* Minimal definite-length DER walker for X.509 certificates. */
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
