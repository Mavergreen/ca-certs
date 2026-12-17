#include <Security/Security.h>
#include <sys/time.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static double now(void) {
    struct timeval t;
    gettimeofday(&t,NULL);
    return t.tv_sec + t.tv_usec/1e6;
}
static OSStatus event(SecKeychainEvent e, SecKeychainCallbackInfo *i, void *ctx) {
    fprintf(stderr,"%.6f\t%d\n",now(),(int)e);
    return 0;
}
static SecCertificateRef load(const char *path) {
    FILE *f=fopen(path,"rb");
    unsigned char buf[8192];
    if(!f) return NULL;
    size_t n=fread(buf,1,sizeof buf,f);
    int valid=n && feof(f) && !ferror(f);
    fclose(f);
    if(!valid) return NULL;
    CFDataRef d=CFDataCreate(NULL,buf,n);
    SecCertificateRef cert=SecCertificateCreateWithData(NULL,d);
    CFRelease(d);
    return cert;
}
int main(int argc,char **argv) {
    if(argc!=2) return 2;
    alarm(180);
    int loop=!strcmp(argv[1],"loop");
    if(strcmp(argv[1],"fresh") && strcmp(argv[1],"plain") &&
       SecKeychainAddCallback(event,kSecTrustSettingsChangedEventMask,NULL)) return 2;
    const void *certs[]={load("fixtures/leaf.der"),load("fixtures/issuer.der")};
    if(!certs[0] || !certs[1]) return 2;
    CFArrayRef chain=CFArrayCreate(NULL,certs,2,&kCFTypeArrayCallBacks);
    setbuf(stdout,NULL);
    setbuf(stdin,NULL);
    printf("ready %u %u\n",getuid(),geteuid());
    for(;;) {
        if(loop) {
            CFRunLoopRunInMode(kCFRunLoopDefaultMode,.001,false);
            fd_set fds;
            FD_ZERO(&fds);
            FD_SET(0,&fds);
            struct timeval tv={0,0};
            if(!select(1,&fds,NULL,NULL,&tv)) continue;
        }
        int host=getchar();
        if(host==EOF) return 0;
        double start=now();
        SecPolicyRef policy=SecPolicyCreateSSL(true,host=='a'?CFSTR("allowed.test"):
                                                 host=='l'?CFSTR("localhost"):CFSTR("wrong.invalid"));
        SecTrustRef trust=NULL;
        SecTrustResultType result=kSecTrustResultInvalid;
        OSStatus rc=SecTrustCreateWithCertificates(chain,policy,&trust);
        if(!rc) rc=SecTrustSetNetworkFetchAllowed(trust,false);
        if(!rc) rc=SecTrustEvaluate(trust,&result);
        printf("%.6f\t%.6f\t%d\t%d\n",start,now(),(int)rc,(int)result);
        if(trust) CFRelease(trust);
        CFRelease(policy);
    }
}
