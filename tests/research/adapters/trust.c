/* Experimental client-side adapter. No implicit alternate store. */
#include "../trust_probe.h"
#include <Security/Security.h>
#include <CommonCrypto/CommonDigest.h>
#include <string.h>

int canonical_dns(const char *s, char out[254]) {
    if (!s) return -1;
    size_t n = strlen(s), label = 0;
    if (n && s[n-1] == '.') --n;
    if (!n || n > 253) return -1;
    int alphabetic = 0;
    for (size_t i=0; i<n; i++) {
        char c = s[i];
        if (c >= 'A' && c <= 'Z') c += 'a'-'A';
        if (c == '.') {
            if (!label || s[i-1] == '-') return -1;
            label = 0;
        } else {
            if (c >= 'a' && c <= 'z') alphabetic = 1;
            else if (!(c >= '0' && c <= '9') && !(label && c == '-')) return -1;
            if (++label > 63) return -1;
        }
        out[i] = c;
    }
    out[n] = 0;
    return label && alphabetic && s[n-1] != '-' ? 0 : -1;
}

static void digest(const unsigned char *p, size_t n, char hex[65]) {
    unsigned char hash[CC_SHA256_DIGEST_LENGTH];
    const char alphabet[] = "0123456789abcdef";
    CC_SHA256(p, (CC_LONG)n, hash);
    for (size_t i=0; i<sizeof hash; i++) {
        hex[2*i] = alphabet[hash[i] >> 4];
        hex[2*i+1] = alphabet[hash[i] & 15];
    }
    hex[64] = 0;
}

static CFArrayRef certificates(const struct der_span *input, size_t n) {
    if (!input || !n || n > PATH_LIMIT) return NULL;
    CFMutableArrayRef a = CFArrayCreateMutable(NULL,0,&kCFTypeArrayCallBacks);
    if (!a) return NULL;
    for (size_t i=0; i<n; i++) {
        if (!input[i].bytes || !input[i].length || input[i].length > 65535) goto fail;
        CFDataRef data = CFDataCreate(NULL,input[i].bytes,input[i].length);
        if (!data) goto fail;
        SecCertificateRef c = SecCertificateCreateWithData(NULL,data);
        CFRelease(data);
        if (!c) goto fail;
        CFArrayAppendValue(a,c);
        CFRelease(c);
    }
    return a;
fail:
    CFRelease(a);
    return NULL;
}

static int evaluate(SecPolicyRef policy, CFArrayRef input, CFArrayRef pool,
                    struct evaluation *e) {
    int rc = -1;
    SecTrustRef trust = NULL;
    SecTrustResultType result;
    OSStatus code;
#define STATUS(call) do { if ((e->error = (call)) != 0) goto done; } while (0)
    STATUS(SecTrustCreateWithCertificates(input,policy,&trust));
    STATUS(SecTrustSetNetworkFetchAllowed(trust,false));
    if (pool) {
        STATUS(SecTrustSetAnchorCertificates(trust,pool));
        STATUS(SecTrustSetAnchorCertificatesOnly(trust,true));
    }
    STATUS(SecTrustEvaluate(trust,&result));
    e->result = result;
    STATUS(SecTrustGetCssmResultCode(trust,&code));
    e->error = code;
    CFIndex count = SecTrustGetCertificateCount(trust);
    if (count < 1 || count > PATH_LIMIT) goto done;
    for (CFIndex i=0; i<count; i++) {
        SecCertificateRef cert = SecTrustGetCertificateAtIndex(trust,i);
        if (!cert) goto done;
        CFDataRef data = SecCertificateCopyData(cert);
        if (!data) goto done;
        digest(CFDataGetBytePtr(data),CFDataGetLength(data),e->path.sha256[i]);
        CFRelease(data);
        e->path.count++;
    }
    if (result == kSecTrustResultProceed || result == kSecTrustResultUnspecified ||
        result == kSecTrustResultDeny || result == kSecTrustResultRecoverableTrustFailure ||
        result == kSecTrustResultFatalTrustFailure) rc = 0;
done:
    if (trust) CFRelease(trust);
    return rc;
#undef STATUS
}

static int matches(const struct chain *a, const struct chain *b) {
    return a->count == b->count &&
           !memcmp(a->sha256,b->sha256,a->count * sizeof a->sha256[0]);
}

static int trusted(const struct evaluation *e) {
    return e->result == kSecTrustResultProceed || e->result == kSecTrustResultUnspecified;
}

int verify_peer(const struct trust_request *r, struct verdict *v) {
    if (!v) return -1;
    *v = (struct verdict){ .reason = "unsupported" };
    char host[254], sni[254];
    if (!r || (r->mode != LOCAL_DEFAULT && r->mode != EXPLICIT_POOL) ||
        (r->mode == LOCAL_DEFAULT && r->anchor_count) ||
        (r->mode == EXPLICIT_POOL && (!r->anchor_count || !r->caller_count)) ||
        r->name_count != 1 || !r->names || canonical_dns(r->names[0],host) ||
        (r->sni && (canonical_dns(r->sni,sni) || strcmp(sni,host)))) return -1;

    int rc = -1;
    CFArrayRef peer = certificates(r->peer,r->peer_count);
    CFArrayRef caller = certificates(r->caller,r->caller_count);
    CFArrayRef pool = certificates(r->anchors,r->anchor_count);
    CFStringRef name = CFStringCreateWithCString(NULL,host,kCFStringEncodingASCII);
    SecPolicyRef policy = name ? SecPolicyCreateSSL(true,name) : NULL;
    v->reason = "input";
    if (!peer || !policy || (r->caller_count && !caller) || (r->anchor_count && !pool)) goto done;
    if (caller) {
        if (r->peer[0].length != r->caller[0].length ||
            memcmp(r->peer[0].bytes,r->caller[0].bytes,r->peer[0].length)) goto done;
        v->caller.count = r->caller_count;
        for (size_t i=0; i<r->caller_count; i++)
            digest(r->caller[i].bytes,r->caller[i].length,v->caller.sha256[i]);
    }
    v->reason = "native-api";
    /* Explicit positives require the caller's selected anchor and Apple's
     * explicit evaluation. A separate live evaluation checks for local vetoes
     * on that same path, even when the peer omitted its root. */
    if (pool && evaluate(policy,caller,pool,&v->explicit_pool)) goto done;
    if (evaluate(policy,pool ? caller : peer,NULL,&v->local)) goto done;
    rc = 0;
    if (v->local.result == kSecTrustResultDeny || v->explicit_pool.result == kSecTrustResultDeny) {
        v->decision = DENY;
        v->reason = "native-deny";
    } else if (caller && (!matches(&v->caller,&v->local.path) ||
                          (pool && !matches(&v->caller,&v->explicit_pool.path)))) {
        v->decision = DENY;
        v->reason = "path-substitution";
    } else if (!trusted(&v->local) &&
               !(pool && v->local.result == kSecTrustResultRecoverableTrustFailure &&
                 v->local.error == CSSMERR_TP_NOT_TRUSTED)) {
        v->reason = "local-untrusted";
    } else if (pool && !trusted(&v->explicit_pool)) {
        v->reason = "pool-untrusted";
    } else {
        v->decision = ALLOW;
        v->reason = "verified";
    }
done:
    if (name) CFRelease(name);
    if (policy) CFRelease(policy);
    if (pool) CFRelease(pool);
    if (caller) CFRelease(caller);
    if (peer) CFRelease(peer);
    return rc;
}
