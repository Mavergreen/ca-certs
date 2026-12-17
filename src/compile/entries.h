#ifndef COMPILE_ENTRIES_H
#define COMPILE_ENTRIES_H
#include <stddef.h>
#include <stdint.h>
#include "span.h"

/* D_USER, D_ADMIN: those domains' trust records. D_SYSTEM: a certificate of the system root store
 * (SystemRootCertificates; --entries' "system"), TrustRoot unless a domain above decides. D_SYSREC:
 * the system domain's own trust records (SystemTrustSettings.plist). D_CAND: a keychain
 * certificate with no record (a candidate), which only a default-root record can reach. */
enum domain { D_USER, D_ADMIN, D_SYSTEM, D_SYSREC, D_CAND, D_NDOMAINS };
/* Apple's numbering. A numeric Result may hold any SInt32; one outside 0..4 is kept as it is. */
enum result { R_INVALID = 0, R_TRUST_ROOT = 1, R_TRUST_AS_ROOT = 2, R_DENY = 3, R_UNSPECIFIED = 4 };

typedef struct {
  int policy_ssl;       /* meaningful when policy_present */
  int policy_present;
  int has_policystring;
  char host[254];       /* canonical ASCII host, empty for unsupported PolicyStrings */
  int result_present;
  int result_numeric;   /* 0 when the Result is not a number */
  int result;           /* enum result, when result_numeric */
} tsdict;

typedef struct {
  enum domain dom;
  span der;             /* der.n == 0 for a missing:<sha1> cert; memory owned by entries */
  int der_parseable;
  uint8_t sha1[20];
  int have_sha1;        /* set for missing:<sha1> */
  tsdict *dicts;
  int ndicts;
  int empty_array;
  int default_root;     /* the domain's kSecTrustRecordDefaultRootCert record: no der, no sha1 */
} entry;

typedef struct { entry *e; int n; int domain_fails[D_NDOMAINS]; } entries;

/* Parses an --entries file; cert paths are relative to casedir. A line holds at most 8191 bytes,
 * its newline aside, and no NUL byte; LF or CRLF ends it, and spaces or tabs separate its fields.
 * 0 on success, -1 on error with a message (naming the 1-based line) in err. Free with
 * entries_free, also after failure. */
int entries_parse_file(const char *path, const char *casedir, entries *out, char *err, size_t errlen);
void entries_free(entries *e);
/* Frees every entry from index n on, leaving the first n (and the array) as they were. */
void entries_truncate(entries *e, int n);

/* Building entries in memory (the Security.framework reader). entries_add_der appends an entry
 * of domain d holding a copy of the n bytes at der (owned by the entries), with der_parseable
 * set and no settings; entry_add_dict appends a zeroed dict to e. Each returns NULL on
 * allocation failure, leaving the entries freeable. A returned pointer is valid until the next
 * call that adds to the same entries (or entry). Start from a zeroed entries. */
entry *entries_add_der(entries *es, enum domain d, const uint8_t *der, size_t n);
tsdict *entry_add_dict(entry *e);

/* Keep the constraint even when the string cannot name a host. */
void tsdict_policystring(tsdict *d, const uint8_t *s, size_t n);
int tsdicts_host_match(const entry *e, const char *host, enum result *r);

/* Resolution step 1: a record's result for TLS, as Apple's TrustSettings::evaluateCert
 * (TrustSettings.cpp:653-751) has it. An empty array is TrustRoot. Otherwise the dicts are scanned
 * in order, skipping one constrained to a policy other than SSL or carrying a PolicyString
 * (unless tsdicts_host_match names it). The first that applies sets the result (TrustRoot when it has no Result), and while that result is
 * still Invalid (0) or Unspecified (4) a later one may replace it; any other value, in range or
 * not, is final. No applicable dict: Unspecified. (A non-numeric Result, the --entries seam's
 * "bogus", is Invalid, exactly as a Result 0: a later applicable dict replaces it. A real plist
 * never gets here with one: validation voids its domain.) */
enum result tsdicts_ssl_result(const entry *e);
/* The same result into *r; and 1 when some dict applied (Apple's foundSettings), 0 when none did
 * (then *r is Unspecified). A record that applies with Result Invalid is not the same as no
 * match: it ends the search (resolve.c cert_result). */
int tsdicts_ssl_match(const entry *e, enum result *r);
#endif
