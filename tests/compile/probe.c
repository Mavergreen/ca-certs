#include <Security/Security.h>
#include <sys/time.h>
#include <stdio.h>
#include <unistd.h>
#include <string.h>
static void stamp(int e) {
 struct timeval t; gettimeofday(&t,NULL);
 printf("%ld.%06d %d\n",(long)t.tv_sec,(int)t.tv_usec,e); fflush(stdout);
}
static OSStatus report(SecKeychainEvent e,SecKeychainCallbackInfo *info,void *ctx){
 stamp(e); return 0;
}
int main(int argc,char **argv){
 if(argc!=2)return 1;
 alarm(90);
 OSStatus s=SecKeychainAddCallback(report,kSecTrustSettingsChangedEventMask,NULL);
 if(s)return 2;
 stamp(0);
 for(;;){
  if(!strcmp(argv[1],"idle"))sleep(1);
  else CFRunLoopRunInMode(kCFRunLoopDefaultMode,0.05,false);
 }
}
