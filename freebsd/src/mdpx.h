#ifndef MDPX_H
#define MDPX_H
#include <stdint.h>
#include <stddef.h>
#include <openssl/evp.h>
enum mdpx_algorithm { MDPX_ED25519 = 0, MDPX_P256 = 1 };
enum mdpx_parse { MDPX_MALFORMED = -1, MDPX_UNSUPPORTED = -2 };
struct p256_signer {
    void *context;
    /* Sign a 32-byte SHA-256 digest and return 64 bytes of raw r || s. */
    int (*sign_digest)(void *, const unsigned char *, unsigned char *);
    unsigned char point[65];
};
#define CAP 65507
#define TRUST_CAP 4096
struct workspace  {
    unsigned char message[CAP+17];
};
struct packet  {
    const unsigned char *raw,*payload,*signature,*session,*id;
    size_t length, payload_length, label_length;
    enum mdpx_algorithm algorithm;
    char label[64];
    uint64_t timestamp,sequence;
};
struct identity  {
    unsigned char pk[65],id[8];
    enum mdpx_algorithm algorithm;
    char label[64];
};
struct trust  {
    struct identity entries[TRUST_CAP];
    size_t count;
};
int label_valid(const unsigned char *,size_t);
void key_id(unsigned char *,const unsigned char *);
uint64_t get64(const unsigned char *);
void put64(unsigned char *,uint64_t);
int encode(struct workspace *,unsigned char *,size_t *,const unsigned char *,size_t,const char *,const unsigned char *,const unsigned char *,const unsigned char *,uint64_t,uint64_t);
int decode(const unsigned char *,size_t,struct packet *);
size_t message(struct workspace *,const struct packet *);
int verify(struct workspace *,const struct packet *,const unsigned char *);
void p256_key_id(unsigned char *, const unsigned char *);
EVP_PKEY *p256_public(const unsigned char *);
int p256_verify(struct workspace *, const struct packet *, const unsigned char *);
int encode_v2(struct workspace *, unsigned char *, size_t *, const unsigned char *,
              size_t, const char *, const struct p256_signer *,
              const unsigned char *, uint64_t, uint64_t);
int p256_keygen(const char *, const char *);
int p256_load(const char *, const char *, struct p256_signer *);
int p256_point(EVP_PKEY *, unsigned char *);
int p256_file_sign(void *, const unsigned char *, unsigned char *);
int p256_print_public(const char *);
int trust_load(const char *,struct trust *);
int secret_load(const char *,unsigned char *,unsigned char *);
int keygen(const char *,const char *);
#endif
