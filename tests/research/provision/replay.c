#include <Security/Security.h>
#include <CommonCrypto/CommonDigest.h>
#include <mach/mach_time.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>

#define CHECK(x) do { OSStatus status=(x); if(status) { \
    printf("stage=%s error=%d\n",#x,(int)status); return 2; } } while (0)

static void digest(CFDataRef data) {
    unsigned char sha[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(CFDataGetBytePtr(data),(CC_LONG)CFDataGetLength(data),sha);
    for(size_t i=0;i<sizeof sha;i++) printf("%02x",sha[i]);
}

int main(int argc, char **argv) {
    if(argc<4 || !*argv[2]) return 2;
    long epoch=strtol(argv[1],NULL,10);
    if(epoch<1700000000) return 2;
    argc--;
    argv++;
    mach_timebase_info_data_t scale;
    CHECK(mach_timebase_info(&scale));
    printf("uid=%u euid=%u inputs=",getuid(),geteuid());
    CFMutableArrayRef chain=CFArrayCreateMutable(NULL,0,&kCFTypeArrayCallBacks);
    if(!chain) return 2;
    uint64_t usec0=mach_absolute_time();
    for(int i=2;i<argc;i++) {
        unsigned char buf[65536];
        FILE *file=fopen(argv[i],"rb");
        if(!file) { puts(" stage=open"); return 2; }
        size_t n=fread(buf,1,sizeof buf,file);
        int valid=n && n<sizeof buf && feof(file) && !ferror(file);
        fclose(file);
        if(!valid) { puts(" stage=read"); return 2; }
        CFDataRef data=CFDataCreate(NULL,buf,n);
        if(!data) return 2;
        if(i>2) putchar(',');
        digest(data);
        SecCertificateRef cert=SecCertificateCreateWithData(NULL,data);
        CFRelease(data);
        if(!cert) { printf(" stage=parse index=%d\n",i-2); return 2; }
        CFArrayAppendValue(chain,cert);
        CFRelease(cert);
    }
    putchar(' ');
    CFStringRef host=NULL;
    if(strcmp(argv[1],"-")) {
        host=CFStringCreateWithCString(NULL,argv[1],kCFStringEncodingUTF8);
        if(!host) return 2;
    }
    SecPolicyRef policy=SecPolicyCreateSSL(true,host);
    if(!policy) return 2;
    SecTrustRef trust;
    SecTrustResultType result;
    CHECK(SecTrustCreateWithCertificates(chain,policy,&trust));
    CHECK(SecTrustSetNetworkFetchAllowed(trust,false));
    CFDateRef date=CFDateCreate(NULL,(double)epoch-kCFAbsoluteTimeIntervalSince1970);
    if(!date) return 2;
    CHECK(SecTrustSetVerifyDate(trust,date));
    printf("epoch=%ld fetch=off ",epoch);
    CHECK(SecTrustEvaluate(trust,&result));
    double us=(mach_absolute_time()-usec0)*1e-3*scale.numer/scale.denom;
    OSStatus code=0;
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    OSStatus diagnostic=SecTrustGetCssmResultCode(trust,&code);
    printf("result=%d error=%d diagnostic=%d us=%.3f path=", (int)result,(int)code,(int)diagnostic,us);
    CFIndex count=SecTrustGetCertificateCount(trust);
    for(CFIndex i=0;i<count;i++) {
        SecCertificateRef cert=SecTrustGetCertificateAtIndex(trust,i);
        if(!cert) return 2;
        CFDataRef data=SecCertificateCopyData(cert);
        if(!data) return 2;
        if(i) putchar(',');
        digest(data);
        CFRelease(data);
    }
    putchar('\n');
    if(count<1 || result==kSecTrustResultInvalid || result==kSecTrustResultOtherError) return 2;
    return (result==kSecTrustResultProceed || result==kSecTrustResultUnspecified) ? 0 : 1;
}
