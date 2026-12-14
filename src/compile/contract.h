#ifndef COMPILE_CONTRACT_H
#define COMPILE_CONTRACT_H
#include "span.h"

/* The design's "The contract bundle": after a system build, under OUTROOT's lock, so it is
 * system/current that it copies, whichever compile published last:
 * - TREE/etc/openssl/certs/ca-certificates.crt becomes OUTROOT/system/current/bundle-anchors.pem,
 *   written whole to a .tmp beside it (0644, fsynced) and renamed over it;
 * - the receipt, TREE/../var/ca-certs/receipt, gets one "bundle-omitted <SHA-1, uppercase>" line per
 *   root of the shipped bundle (SHIPPED, its PEM text) absent from those anchors, as ca-certs-apply
 *   wrote them: a line that still holds stays where it is, a stale one goes, a new one is appended,
 *   every other line is kept as it is. It is replaced by rename, only when it changes, and never
 *   created to say nothing. With no var/ca-certs directory there is no receipt to keep.
 * First, under the lock, a ca-certificates.crt.tmp or receipt.compile.tmp a dying run left goes.
 * No bundle anchors at all (a bad shipped bundle, or every root denied) leaves both as they are,
 * as the shell filter did: the contract bundle is never emptied.
 * 0, or -1 with a message on stderr. */
int publish_contract(const char *outroot, const char *tree, span shipped);
#endif
