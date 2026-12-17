#ifndef TRUST_PROBE_H
#define TRUST_PROBE_H
#include <stddef.h>

#define PATH_LIMIT 16
struct der_span { const unsigned char *bytes; size_t length; };
enum trust_mode { LOCAL_DEFAULT = 1, EXPLICIT_POOL };
struct trust_request {
    const struct der_span *peer, *caller, *anchors;
    size_t peer_count, caller_count, anchor_count;
    const char *const *names;
    size_t name_count;
    const char *sni;
    enum trust_mode mode;
};
enum decision { UNTRUSTED, DENY, ALLOW };
struct chain { char sha256[PATH_LIMIT][65]; size_t count; };
struct evaluation {
    int result, error;
    struct chain path;
};
struct verdict {
    enum decision decision;
    const char *reason;
    struct chain caller;
    struct evaluation local, explicit_pool;
};
/* Borrowed input, leaf first. One DNS reference name, optional matching SNI.
 * The caller supplies a complete selected chain in explicit mode.
 * Only a zero return AND decision == ALLOW may authorize a connection. */
int verify_peer(const struct trust_request *, struct verdict *);
int canonical_dns(const char *, char [254]);
#endif
