#include "icmp.h"
#include <assert.h>
#include <stdio.h>
int main(void) {
    unsigned char raw[80]={0},request[11]={8,0,0,0,0x12,0x34,0xab,0xcd,1,2,3};
    unsigned char target[4]={192,0,2,1};
    raw[0]=0x46; raw[8]=57; raw[9]=1;
    memcpy(raw+12,target,4);
    memcpy(raw+24,request,sizeof request); raw[24]=0;
    unsigned c=icmp_checksum(raw+24,sizeof request);
    raw[26]=(unsigned char)(c>>8); raw[27]=(unsigned char)c;
    const unsigned char *icmp; int ttl;
    assert(!echo_reply(raw,35,target,request,sizeof request,&icmp,&ttl));
    assert(icmp==raw+24&&ttl==57);
    for(size_t i=0;i<35;i++)assert(echo_reply(raw,i,target,request,sizeof request,&icmp,&ttl));
    assert(echo_reply(raw,36,target,request,sizeof request,&icmp,&ttl));
    size_t bad[]={0,9,12,24,25,26,28,30,34};
    for(size_t i=0;i<sizeof bad/sizeof bad[0];i++) {
        raw[bad[i]]^=1;
        assert(echo_reply(raw,35,target,request,sizeof request,&icmp,&ttl));
        raw[bad[i]]^=1;
    }
    raw[0]=0x44; assert(echo_reply(raw,35,target,request,sizeof request,&icmp,&ttl));
    raw[0]=0x4f; assert(echo_reply(raw,35,target,request,sizeof request,&icmp,&ttl));
    puts("Raw IPv4/ICMP: options, TTL, odd-length checksum, truncation and rejection checks passed");
}
