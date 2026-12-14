#ifndef COMPILE_DER_H
#define COMPILE_DER_H
#include "span.h"
/* 0 on success, -1 if cert is not a parseable X.509 v1-v3 certificate. Lengths must be DER's:
 * definite and minimal (the short form below 128, else the fewest bytes, no leading zero). issuer
 * and subject are full TLVs; serial is the INTEGER contents. */
int der_cert_fields(span cert, span *issuer, span *subject, span *serial);
/* 1 if issuer bytes equal subject bytes, 0 if not, -1 if unparseable. */
int der_self_signed(span cert);
#endif
