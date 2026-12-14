#ifndef COMPILE_RESOLVE_H
#define COMPILE_RESOLVE_H
#include "span.h"
#include "entries.h"

/* The compiled trust. keychain spans borrow the DER held by the input entries, so a resolved
 * must not outlive them; bundle spans and deny lines belong to the resolved (resolved_free).
 * deny lines are "sha256 <64 hex>" or "sha1 <40 hex>", lowercase, strcmp-sorted, unique. */
typedef struct { span *keychain; int nk; span *bundle; int nb; char **deny; int nd; } resolved;

/* The spec's "Resolution". bundle_ok==0 means present but bad: nb=0 (as also when bundle_text
 * fails to parse). ca_deny_certs (ca-certs' distrust and blocked) deny by both hashes.
 * include_user==0 ignores D_USER entries (the system output). Domains in in->domain_fails are
 * skipped. 0 on success, -1 on allocation failure (out is then freed and empty). */
int resolve(const entries *in, span bundle_text, int bundle_ok, span *ca_deny_certs, int nca,
            int include_user, resolved *out);
void resolved_free(resolved *r);
#endif
