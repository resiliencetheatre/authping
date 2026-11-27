#include "mdpx.h"
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/params.h>
#include <openssl/objects.h>
#include <sodium.h>
#include <string.h>

EVP_PKEY *p256_public(const unsigned char *point)
{
    if (point[0] != 4) return NULL;
    unsigned char encoded[65];
    memcpy(encoded, point, sizeof encoded);
    char group[] = "prime256v1";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group, 0),
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, encoded, sizeof encoded),
        OSSL_PARAM_construct_end()
    };
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *import = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    int imported = import && EVP_PKEY_fromdata_init(import) == 1 &&
        EVP_PKEY_fromdata(import, &key, EVP_PKEY_PUBLIC_KEY, params) == 1;
    EVP_PKEY_CTX_free(import);
    if (!imported) {
        EVP_PKEY_free(key);
        return NULL;
    }
    EVP_PKEY_CTX *check = EVP_PKEY_CTX_new(key, NULL);
    int valid = check && EVP_PKEY_public_check(check) == 1;
    EVP_PKEY_CTX_free(check);
    if (valid) return key;
    EVP_PKEY_free(key);
    return NULL;
}

int p256_point(EVP_PKEY *key, unsigned char *point)
{
    char group[32];
    size_t length;
    if (!key || !EVP_PKEY_is_a(key, "EC") ||
        !EVP_PKEY_get_group_name(key, group, sizeof group, NULL) ||
        OBJ_txt2nid(group) != NID_X9_62_prime256v1 ||
        !EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY,
                                        point, 65, &length) ||
        length != 65 || point[0] != 4) return -1;
    EVP_PKEY *public = p256_public(point);
    if (!public) return -1;
    EVP_PKEY_free(public);
    return 0;
}

int p256_file_sign(void *key, const unsigned char *digest, unsigned char *raw)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(key, NULL);
    unsigned char der[80];
    size_t length = sizeof der;
    int ok = ctx && EVP_PKEY_sign_init(ctx) == 1 &&
        EVP_PKEY_CTX_set_signature_md(ctx, EVP_sha256()) == 1 &&
        EVP_PKEY_sign(ctx, der, &length, digest, 32) == 1;
    EVP_PKEY_CTX_free(ctx);
    if (!ok) return -1;
    const unsigned char *next = der;
    ECDSA_SIG *sig = d2i_ECDSA_SIG(NULL, &next, (long)length);
    ok = sig && next == der + length &&
        BN_bn2binpad(ECDSA_SIG_get0_r(sig), raw, 32) == 32 &&
        BN_bn2binpad(ECDSA_SIG_get0_s(sig), raw + 32, 32) == 32;
    ECDSA_SIG_free(sig);
    return ok ? 0 : -1;
}

/* Two positive P-256 integers require at most 72 bytes in DER. */
static int signature_der(EVP_PKEY *key, const unsigned char *raw, unsigned char *der)
{
    BIGNUM *r = BN_bin2bn(raw, 32, NULL);
    BIGNUM *s = BN_bin2bn(raw + 32, 32, NULL);
    BIGNUM *order = NULL;
    ECDSA_SIG *sig = ECDSA_SIG_new();
    int length = -1;
    if (r && s && sig && EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_EC_ORDER, &order) &&
        !BN_is_zero(r) && !BN_is_zero(s) && BN_cmp(r, order) < 0 &&
        BN_cmp(s, order) < 0 && ECDSA_SIG_set0(sig, r, s)) {
        r = s = NULL;
        length = i2d_ECDSA_SIG(sig, &der);
    }
    BN_free(r);
    BN_free(s);
    BN_free(order);
    ECDSA_SIG_free(sig);
    return length;
}

int p256_verify(struct workspace *w, const struct packet *p, const unsigned char *point)
{
    unsigned char id[8], der[80];
    if (p->algorithm != MDPX_P256) return -1;
    p256_key_id(id, point);
    if (sodium_memcmp(p->id, id, sizeof id)) return -1;
    EVP_PKEY *key = p256_public(point);
    if (!key) return -1;
    int length = signature_der(key, p->signature, der);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    size_t m = message(w, p);
    int ok = length > 0 && ctx &&
        EVP_DigestVerifyInit(ctx, NULL, EVP_sha256(), NULL, key) == 1 &&
        EVP_DigestVerify(ctx, der, (size_t)length, w->message, m) == 1;
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(key);
    return ok ? 0 : -1;
}
