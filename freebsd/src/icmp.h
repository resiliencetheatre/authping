#ifndef AUTHPING_ICMP_H
#define AUTHPING_ICMP_H
#include <stddef.h>
#include <string.h>
/* Bytewise parsing avoids platform struct layout, alignment and IP length
 * byte-order differences on raw sockets. The receive length is authoritative. */
static unsigned icmp_checksum(const unsigned char *p, size_t n) {
    unsigned s=0;
    for(;n>1;n-=2,p+=2)s+=p[0]*256u+p[1];
    if(n)s+=p[0]*256u;
    while(s>>16)s=(s&65535)+(s>>16);
    return (~s)&65535;
}
static int echo_reply(const unsigned char *raw,size_t len,
                      const unsigned char *target,const unsigned char *request,
                      size_t request_len,const unsigned char **icmp,int *ttl) {
    if(len<20||(raw[0]>>4)!=4||raw[9]!=1)return -1;
    size_t h=(raw[0]&15u)*4u;
    if(h<20||h>len||len-h!=request_len||request_len<8)return -1;
    if(memcmp(raw+12,target,4))return -1;
    const unsigned char *p=raw+h;
    if(p[0]!=0||p[1]!=0||memcmp(p+4,request+4,4)||
       icmp_checksum(p,request_len))return -1;
    *icmp=p; *ttl=raw[8];
    return 0;
}
#endif
