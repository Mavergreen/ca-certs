#ifndef COMPILE_ENTRIES_H
#define COMPILE_ENTRIES_H
#include <stddef.h>
#include <stdint.h>
#include "span.h"

enum domain { D_USER, D_ADMIN, D_SYSTEM };
/* Apple's numbering. */
enum result { R_INVALID = 0, R_TRUST_ROOT = 1, R_TRUST_AS_ROOT = 2, R_DENY = 3, R_UNSPECIFIED = 4 };

typedef struct {
  int policy_ssl;       /* meaningful when policy_present */
  int policy_present;
  int has_policystring;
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
} entry;

typedef struct { entry *e; int n; int domain_fails[3]; } entries;

/* Parses an --entries file; cert paths are relative to casedir. 0 on success, -1 on error with a
 * message (naming the 1-based line) in err. Free with entries_free, also after failure. */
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

/* Resolution step 1: a domain's result for TLS from this entry's settings array. */
enum result tsdicts_ssl_result(const entry *e);
#endif
