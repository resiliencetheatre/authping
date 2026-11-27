#define _POSIX_C_SOURCE 200809L
#include "mdpx.h"
#include <assert.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static struct trust trust;
static struct workspace work;

int main(int argc, char **argv)
{
    assert(sodium_init() >= 0);
    assert(!trust_load("tests/trust-fixture.txt", &trust));
    assert(trust.count == 2 && trust.entries[0].algorithm == MDPX_ED25519 &&
           trust.entries[1].algorithm == MDPX_P256);
    const unsigned char *point = trust.entries[1].pk;
    FILE *fixture = fopen("tests/fixture-v2.hex", "r");
    assert(fixture);
    char hex[512];
    assert(fgets(hex, sizeof hex, fixture) && !fclose(fixture));
    unsigned char bytes[CAP + 1];
    size_t n;
    assert(!sodium_hex2bin(bytes, sizeof bytes, hex, strlen(hex), "\r\n", &n, NULL));

    struct packet packet;
    assert(!decode(bytes, n, &packet) && !p256_verify(&work, &packet, point));
    assert(verify(&work, &packet, trust.entries[0].pk));
    for (size_t i = 0; i < n; i++) {
        bytes[i] ^= 1;
        assert(decode(bytes, n, &packet) || p256_verify(&work, &packet, point));
        bytes[i] ^= 1;
    }
    for (size_t i = 0; i < n; i++) assert(decode(bytes, i, &packet));
    bytes[n] = 0;
    assert(decode(bytes, n + 1, &packet) && decode(bytes, sizeof bytes, &packet));
    bytes[4] = 3;
    assert(decode(bytes, n, &packet) == MDPX_UNSUPPORTED);
    bytes[4] = 2;
    bytes[51] = 0;
    assert(decode(bytes, n, &packet) == MDPX_UNSUPPORTED);
    bytes[51] = 1;
    assert(!decode(bytes, n, &packet));
    size_t offset = (size_t)(packet.signature - bytes);
    const unsigned char bad_scalars[] = {0x00, 0xff};
    for (size_t i = 0; i < sizeof bad_scalars; i++) {
        for (size_t j = 0; j <= 32; j += 32) {
            unsigned char saved[32];
            memcpy(saved, bytes + offset + j, sizeof saved);
            memset(bytes + offset + j, bad_scalars[i], sizeof saved);
            assert(p256_verify(&work, &packet, point));
            memcpy(bytes + offset + j, saved, sizeof saved);
        }
    }
    unsigned char invalid[65] = {4};
    assert(!p256_public(invalid));
    memcpy(invalid, point, sizeof invalid);
    invalid[0] = 2;
    assert(!p256_public(invalid));

    char dir[] = "/tmp/authping-p256-XXXXXX";
    assert(mkdtemp(dir));
    char secret[128], public[128], wrong[128];
    snprintf(secret, sizeof secret, "%s/secret", dir);
    snprintf(public, sizeof public, "%s/public", dir);
    snprintf(wrong, sizeof wrong, "%s/wrong", dir);
    struct p256_signer signer;
    assert(p256_load(secret, NULL, &signer));
    assert(!p256_keygen(secret, public) && p256_keygen(secret, public));
    struct stat st;
    assert(!stat(secret, &st) && (st.st_mode & 0777) == 0600);
    assert(p256_load(secret, wrong, &signer));
    assert(!symlink(secret, wrong) && p256_load(wrong, NULL, &signer) && !unlink(wrong));
    assert(!chmod(secret, 0644) && p256_load(secret, NULL, &signer));
    assert(!chmod(secret, 0600));
    assert(p256_load(secret, "tests/p256-public.pem", &signer));
    assert(!p256_load(secret, public, &signer));
    const unsigned char sid[16] = {0}, payload[12] = "APNG";
    assert(!encode_v2(&work, bytes, &n, payload, sizeof payload, "HOST-A", &signer, sid, 1, 0));
    assert(!decode(bytes, n, &packet) && !p256_verify(&work, &packet, signer.point));
    assert(p256_verify(&work, &packet, point));
    EVP_PKEY_free(signer.context);

    if (argc == 3) {
        FILE *out = fopen(argv[1], "wb");
        assert(out && fwrite(bytes, 1, n, out) == n && !fclose(out));
        FILE *in = fopen(public, "r");
        out = fopen(argv[2], "w");
        assert(in && out);
        int c;
        while ((c = fgetc(in)) != EOF) assert(fputc(c, out) != EOF);
        assert(!ferror(in) && !fclose(in) && !fclose(out));
    }
    assert(!unlink(secret) && !unlink(public) && !rmdir(dir));
    puts("P-256 fixture, tamper, lengths, scalars and generated file keys passed");
}
