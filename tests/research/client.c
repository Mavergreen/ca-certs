/* Single-use, loopback-only SSL_CTX client. argv: mode host port */
#include "trust_probe.h"
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <openssl/err.h>
#include <mach/mach_time.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>

struct trial {
    const char *mode, *name;
    char canonical[254];
    int called, failed, veto;
    struct verdict v;
};
#define MODE(s) (strcmp(t->mode,s)==0)

static X509 *fixture(const char *path) {
    FILE *f = fopen(path,"r");
    X509 *cert = f ? PEM_read_X509(f,NULL,NULL,NULL) : NULL;
    if (f) fclose(f);
    if (!cert) exit(2);
    return cert;
}

static struct der_span encode(X509 *x) {
    unsigned char *p = NULL;
    int n = i2d_X509(x,&p);
    if (n <= 0) exit(2);
    return (struct der_span){p,(size_t)n};
}

static int append_path(struct der_span *out, STACK_OF(X509) *stack) {
    int n = sk_X509_num(stack);
    if (n < 1 || n > PATH_LIMIT) exit(2);
    for (int i=0; i<n; i++) out[i] = encode(sk_X509_value(stack,i));
    return n;
}

static int same_key(X509 *leaf, const char *path) {
    X509 *pin = fixture(path);
    int ok = EVP_PKEY_eq(X509_get0_pubkey(leaf),X509_get0_pubkey(pin)) == 1;
    X509_free(pin);
    return ok;
}

static int override(int ok, X509_STORE_CTX *store) {
    (void)ok; (void)store;
    return 1;
}

static int hook(X509_STORE_CTX *s, void *arg) {
    struct trial *t = arg;
    SSL *ssl = X509_STORE_CTX_get_ex_data(s,SSL_get_ex_data_X509_STORE_CTX_idx());
    X509 *leaf = X509_STORE_CTX_get0_cert(s);
    t->called++;
    if (!ssl || SSL_is_server(ssl) || SSL_get_verify_callback(ssl) ||
        MODE("dane") || t->called != 1) {
        t->v.reason = "unsupported-context";
        goto reject;
    }
    struct der_span peer[PATH_LIMIT], selected[PATH_LIMIT], anchor;
    const char *names[] = {t->name,"allowed.test"};
    struct trust_request r = {
        .peer=peer, .peer_count=append_path(peer,X509_STORE_CTX_get0_untrusted(s)),
        .names=names, .name_count=1, .mode=LOCAL_DEFAULT,
        .sni=SSL_get_servername(ssl,TLSEXT_NAMETYPE_host_name)
    };
    if (X509_cmp(leaf,sk_X509_value(X509_STORE_CTX_get0_untrusted(s),0))) exit(2);
    if (MODE("multiple")) r.name_count = 2;
    if (MODE("nameless")) r.name_count = 0;
    if (MODE("invalid-mode")) r.mode = (enum trust_mode)99;
    if (MODE("explicit") || MODE("pin") || MODE("bad-pin") || MODE("callback")) {
        X509 *root = fixture("fixtures/root.pem");
        anchor = encode(root);
        X509_free(root);
        r.mode = EXPLICIT_POOL;
        r.anchors = &anchor;
        r.anchor_count = 1;
        if (X509_verify_cert(s) != 1) {
            t->v.reason = "openssl-reject";
            t->failed = X509_STORE_CTX_get_error(s) == X509_V_OK;
            goto release;
        }
        r.caller = selected;
        r.caller_count = append_path(selected,X509_STORE_CTX_get0_chain(s));
    }
    if (verify_peer(&r,&t->v)) {
        t->failed = strcmp(t->v.reason,"unsupported") != 0;
    } else if (t->v.decision == ALLOW) {
        if (MODE("callback")) {
            t->veto = 1;
            t->v.reason = "callback-veto";
        } else if ((MODE("pin") || MODE("bad-pin")) &&
                   !same_key(leaf,MODE("pin") ? "fixtures/leaf.pem" : "fixtures/issuer.pem")) {
            t->veto = 1;
            t->v.reason = "pin-veto";
        }
    }
release:
    for (size_t i=0;i<r.peer_count;i++) OPENSSL_free((void *)peer[i].bytes);
    for (size_t i=0;i<r.caller_count;i++) OPENSSL_free((void *)selected[i].bytes);
    if (r.anchor_count) OPENSSL_free((void *)anchor.bytes);
    if (t->v.decision == ALLOW && !t->veto && !t->failed) {
        X509_STORE_CTX_set_error(s,X509_V_OK);
        return 1;
    }
reject:
    X509_STORE_CTX_set_error(s,X509_V_ERR_APPLICATION_VERIFICATION);
    return 0;
}

static void print_chain(const char *name, const struct chain *c) {
    if (c->count) printf(",%s=",name);
    for (size_t i=0;i<c->count;i++) printf("%s%s",i?"/":"",c->sha256[i]);
}

/* Model an application that selected leaf/issuer/root while the server
 * also supplied a cross-signature leading to alt. */
static int alternate(struct trial *t) {
    const char *paths[] = {"fixtures/leaf.pem","fixtures/cross.pem","fixtures/alt.pem",
                           "fixtures/issuer.pem","fixtures/root.pem"};
    struct der_span all[5];
    for (int i=0;i<5;i++) {
        X509 *x = fixture(paths[i]);
        all[i] = encode(x);
        X509_free(x);
    }
    struct der_span original[] = {all[0],all[3],all[4]};
    struct trust_request r = {
        .peer=all,.peer_count=5,.caller=original,.caller_count=3,
        .names=&t->name,.name_count=1,.mode=LOCAL_DEFAULT
    };
    if (MODE("selected-alt")) r.caller = all;
    t->failed = verify_peer(&r,&t->v);
    for (int i=0;i<5;i++) OPENSSL_free((void *)all[i].bytes);
    return t->failed ? 2 : t->v.decision == ALLOW ? 0 : 1;
}

static int handshake(struct trial *t, int port, int *reused, long *error) {
    int control = MODE("pem") || MODE("shipped");
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) return 2;
    SSL_CTX_set_verify(ctx,SSL_VERIFY_PEER,MODE("override") ? override : NULL);
    if (MODE("shipped")) {
        if (!SSL_CTX_set_default_verify_paths(ctx)) return 2;
    } else if (MODE("explicit") || MODE("pem") || MODE("pin") || MODE("bad-pin") || MODE("callback")) {
        if (!SSL_CTX_load_verify_locations(ctx,"fixtures/root.pem",NULL)) return 2;
    }
    if (!control) SSL_CTX_set_cert_verify_callback(ctx,hook,t);
    if (MODE("dane") && SSL_CTX_dane_enable(ctx) <= 0) return 2;
    SSL *ssl = SSL_new(ctx);
    if (!ssl) return 2;
    if (MODE("dane") && SSL_dane_enable(ssl,t->canonical) <= 0) return 2;
    const char *sni = MODE("conflict") ? "allowed.test" : t->name;
    if (!MODE("nameless") && !SSL_set_tlsext_host_name(ssl,sni)) return 2;
    if (!MODE("sni") && !MODE("nameless") && !SSL_set1_host(ssl,t->canonical)) return 2;
    char endpoint[48];
    snprintf(endpoint,sizeof endpoint,"127.0.0.1:%d",port);
    BIO *bio = BIO_new_connect(endpoint);
    if (!bio || BIO_do_connect(bio) <= 0) return 2;
    SSL_set_bio(ssl,bio,bio);
    int ok = SSL_connect(ssl);
    *error = SSL_get_verify_result(ssl);
    *reused = SSL_session_reused(ssl);
    int rc = 2;
    if (ok == 1 && !*reused && *error == X509_V_OK &&
        (control || (t->called == 1 && t->v.decision == ALLOW && !t->veto && !t->failed))) {
        /* A caller doing its own name check must still pass policy. */
        int match = X509_check_host(SSL_get0_peer_certificate(ssl),t->canonical,0,0,NULL);
        rc = match == 1 ? 0 : match == 0 ? 1 : 2;
        if (match != 1) t->v.reason = "post-name";
        SSL_shutdown(ssl);
    } else if (ok != 1 && *error != X509_V_OK && !t->failed) rc = 1;
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return rc;
}

int main(int argc,char **argv) {
    if (argc != 4) return 2;
    signal(SIGPIPE,SIG_IGN);
    alarm(8);
    struct trial trial = {.mode=argv[1],.name=argv[2]};
    struct trial *t = &trial;
    if (canonical_dns(t->name,t->canonical)) return 2;
    mach_timebase_info_data_t scale;
    if (mach_timebase_info(&scale)) return 2;
    uint64_t start = mach_absolute_time();
    int reuse = -1;
    long error = -1;
    int rc = MODE("selected-alt") || MODE("selected-root") ?
        alternate(t) : handshake(t,atoi(argv[3]),&reuse,&error);
    uint64_t us = (mach_absolute_time()-start)*scale.numer/scale.denom/1000;
    struct verdict *v = &t->v;
    printf("%s\t%s,ssl=%ld,hook=%d,local=%d/%d,pool=%d/%d",
        rc == 0 ? "allow" : rc == 1 ? "deny" : "error",
        v->reason ? v->reason : t->called ? "hook" : "openssl",
        error,t->called,v->local.result,v->local.error,v->explicit_pool.result,v->explicit_pool.error);
    print_chain("caller",&v->caller);
    print_chain("native",&v->local.path);
    print_chain("explicit",&v->explicit_pool.path);
    printf("\t%s\t%llu\n",reuse < 0 ? "NA" : reuse ? "1" : "0",(unsigned long long)us);
    if (rc == 2) ERR_print_errors_fp(stderr);
    return rc;
}
