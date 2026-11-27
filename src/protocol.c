#include "mdpx.h"
#include <sodium.h>
#include <string.h>
uint64_t get64(const unsigned char *p)  {
    uint64_t x=0;
    for(int i=0;i<8;i++) x=x*256+p[i];
    return x;
}
void put64(unsigned char *p,uint64_t x)  {
    for(int i=7;i>=0;i--)  {
        p[i]=(unsigned char)x;
        x>>=8;
    }
}
static unsigned get16(const unsigned char *p)  {
    return (unsigned)p[0]*256+p[1];
}
static void put16(unsigned char *p,size_t x)  {
    p[0]=(unsigned char)(x>>8);
    p[1]=(unsigned char)x;
}
int label_valid(const unsigned char *s,size_t n)  {
    if(!n||n>63)return 0;
    for(size_t i=0;i<n;i++) if(!((s[i]>='A'&&s[i]<='Z')||(s[i]>='a'&&s[i]<='z')||(s[i]>='0'&&s[i]<='9')||s[i]=='.'||s[i]=='_'||s[i]=='-'))return 0;
    return 1;
}
void key_id(unsigned char *id,const unsigned char *pk)  {
    unsigned char h[32];
    crypto_hash_sha256(h,pk,32);
    memcpy(id,h,8);
}
int decode(const unsigned char *b,size_t n,struct packet *p)  {
    if(n<5||n>CAP||memcmp(b,"MDPX",4))return MDPX_MALFORMED;
    if(b[4]!=1&&b[4]!=2)return MDPX_UNSUPPORTED;
    size_t prefix=b[4]==2?53:51;
    if(n<prefix+65||b[5])return MDPX_MALFORMED;
    if(b[4]==2&&b[51]!=MDPX_P256)return MDPX_UNSUPPORTED;
    size_t l=b[8],h=prefix+64+l,z=get16(b+9);
    if(h!=get16(b+6)||h>n||z!=n-h||!label_valid(b+prefix,l))
        return MDPX_MALFORMED;
    if(b[4]==2&&(b[52]||z!=12||memcmp(b+h,"APNG",4)))
        return MDPX_MALFORMED;
    memset(p,0,sizeof(*p));
    p->algorithm=b[4]==2?MDPX_P256:MDPX_ED25519;
    p->raw=b;
    p->length=n;
    p->label_length=l;
    memcpy(p->label,b+prefix,l);
    p->payload=b+h;
    p->payload_length=z;
    p->signature=b+prefix+l;
    p->id=b+11;
    p->timestamp=get64(b+19);
    p->session=b+27;
    p->sequence=get64(b+43);
    return 0;
}
size_t message(struct workspace *w,const struct packet *p)  {
    int v2=p->algorithm==MDPX_P256;
    const char *domain=v2?"authping/mdpx/v2":"metadata-proxy/v1";
    size_t d=strlen(domain),h=(v2?53:51)+p->label_length;
    memcpy(w->message,domain,d);
    memcpy(w->message+d,p->raw,h);
    memcpy(w->message+d+h,p->payload,p->payload_length);
    return d+h+p->payload_length;
}
int verify(struct workspace *w,const struct packet *p,const unsigned char *pk)  {
    if(p->algorithm!=MDPX_ED25519)return -1;
    size_t n=message(w,p);
    return crypto_sign_verify_detached(p->signature,w->message,n,pk);
}
int encode(struct workspace *w,unsigned char *b,size_t *n,const unsigned char *payload,size_t z,const char *label,const unsigned char *pk,const unsigned char *sk,const unsigned char *sid,uint64_t ts,uint64_t seq)  {
    size_t l=strlen(label),h=115+l;
    if(!label_valid((const unsigned char *)label,l)||h>CAP||z>CAP-h)return -1;
    memcpy(b,"MDPX",4);
    b[4]=1;
    b[5]=0;
    put16(b+6,h);
    b[8]=(unsigned char)l;
    put16(b+9,z);
    key_id(b+11,pk);
    put64(b+19,ts);
    memcpy(b+27,sid,16);
    put64(b+43,seq);
    memcpy(b+51,label,l);
    memcpy(b+h,payload,z);
    *n=h+z;
    struct packet p;
    if(decode(b,*n,&p))return -1;
    size_t m=message(w,&p);
    return crypto_sign_detached(b+51+l,NULL,w->message,m,sk);
}

void p256_key_id(unsigned char *id,const unsigned char *point)
{
    unsigned char hash[32];
    crypto_hash_sha256(hash,point,65);
    memcpy(id,hash,8);
}

int encode_v2(struct workspace *w,unsigned char *b,size_t *n,
              const unsigned char *payload,size_t z,const char *label,
              const struct p256_signer *signer,const unsigned char *sid,
              uint64_t ts,uint64_t seq)
{
    size_t l=strlen(label),h=117+l;
    if(!label_valid((const unsigned char *)label,l)||z!=12||memcmp(payload,"APNG",4))
        return -1;
    memcpy(b,"MDPX",4);
    b[4]=2;
    b[5]=0;
    put16(b+6,h);
    b[8]=(unsigned char)l;
    put16(b+9,z);
    p256_key_id(b+11,signer->point);
    put64(b+19,ts);
    memcpy(b+27,sid,16);
    put64(b+43,seq);
    b[51]=MDPX_P256;
    b[52]=0;
    memcpy(b+53,label,l);
    memcpy(b+h,payload,z);
    struct packet p;
    if(decode(b,h+z,&p))return -1;
    unsigned char digest[32];
    size_t m=message(w,&p);
    unsigned int digest_length;
    if(EVP_Digest(w->message,m,digest,&digest_length,EVP_sha256(),NULL)!=1||
       digest_length!=sizeof digest)return -1;
    if(signer->sign_digest(signer->context,digest,b+53+l))return -1;
    *n=h+z;
    return 0;
}
