#include "mdpx.h"
#include <sodium.h>
#include <assert.h>
#include <stdio.h>
#include <string.h>
int main(void) {
    assert(sodium_init()>=0);
    unsigned char seed[32],pk[32],sk[64],sid[16],b[CAP],saved[CAP];
    for(int i=0;i<32;i++)seed[i]=(unsigned char)i;
    for(int i=0;i<16;i++)sid[i]=(unsigned char)(0xa0+i);
    crypto_sign_seed_keypair(pk,sk,seed);
    struct workspace w; size_t n;
    unsigned char payload[]={0,1,2,3};
    assert(!encode(&w,b,&n,payload,4,"HOST-A",pk,sk,sid,0x18bcfe56800ULL,0x0102030405060708ULL));
    FILE *f=fopen("tests/fixture.hex","r"); assert(f);
    char hex[1024]; assert(fgets(hex,sizeof hex,f)); fclose(f);
    unsigned char expected[512]; size_t len;
    assert(!sodium_hex2bin(expected,sizeof expected,hex,strlen(hex),"\r\n",&len,NULL));
    assert(n==len&&!memcmp(b,expected,n));
    struct packet p; assert(!decode(b,n,&p)&&!verify(&w,&p,pk));
    memcpy(saved,b,n);
    for(size_t i=0;i<n;i++) {
        b[i]^=1;
        assert(decode(b,n,&p)||verify(&w,&p,pk));
        b[i]^=1;
    }
    for(size_t i=0;i<n;i++)assert(decode(b,i,&p));
    b[n]=0; assert(decode(b,n+1,&p));
    assert(!memcmp(b,saved,n));
    assert(!encode(&w,b,&n,payload,0,"A",pk,sk,sid,1,0));
    assert(!decode(b,n,&p)&&!verify(&w,&p,pk));
    assert(encode(&w,b,&n,payload,4,"bad id",pk,sk,sid,1,0));
    puts("MDPX fixture, every-byte tamper, truncation and empty-payload checks passed");
    sodium_memzero(sk,sizeof sk);
}
