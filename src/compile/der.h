#ifndef COMPILE_DER_H
#define COMPILE_DER_H
#include "span.h"
/* 0 on success, -1 if cert is not a parseable X.509 v1-v3 certificate. Lengths must be DER's:
 * definite and minimal (the short form below 128, else the fewest bytes, no leading zero). issuer
 * and subject are full TLVs; serial is the INTEGER contents. */
int der_cert_fields(span cert, span *issuer, span *subject, span *serial);
/* The tbsCertificate TLV as the certificate's bytes hold it, header included: what format 2's
 * tbs-sha256 hashes. Lenient, like a consumer lifting it: BER lengths and trailing bytes after the
 * certificate are accepted, so a re-encoded copy of a denied certificate still yields its tbs.
 * 0, or -1 when the bytes hold no outer SEQUENCE whose first element is a SEQUENCE. */
int der_tbs(span cert, span *tbs);
/* 1 if issuer bytes equal subject bytes, 0 if not, -1 if unparseable. The spec's self-signed
 * test, which anchoring uses. */
int der_self_signed(span cert);
/* Apple's isRootCert, which decides whether a domain's default-root record reaches a certificate:
 * on 10.9 the TP compares the CL's normalized issuer and subject names byte for byte
 * (TPCertInfo.cpp, CLFieldsCommon.cpp getField_normRDN_NSS, clNameUtils.cpp
 * CL_normalizeX509NameNSS). The CL decodes BER, so here, unlike everywhere else, a length may use
 * more bytes than it needs. 1 if they match, 0 if not, -1 if unparseable. */
int der_is_root_cert(span cert);
/* Two Name TLVs, compared as that normalization has it: RDN by RDN and attribute by attribute,
 * in the order written, each type's OID and value tag byte for byte, and each value's contents
 * byte for byte, except a PrintableString's, which loses its trailing NULs and its leading and
 * trailing whitespace, is upper-cased, and has each run of whitespace cut to the run's first
 * character (ASCII, as the C locale has it). 1 equal, 0 not, -1 when either is malformed; it allocates
 * nothing, so it can't run out of memory. */
int der_names_equal_normalized(span a, span b);
#endif
