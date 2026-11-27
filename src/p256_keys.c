#define _POSIX_C_SOURCE 200809L
#include "mdpx.h"
#include <openssl/pem.h>
#include <sodium.h>
#include <fcntl.h>
#include <stdio.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

static int no_password(char *buffer, int size, int writing, void *data)
{
    (void)buffer;
    (void)size;
    (void)writing;
    (void)data;
    return 0;
}

static EVP_PKEY *read_key(const char *path, int private)
{
    if (strncasecmp(path, "pkcs11:", 7) == 0) return NULL;
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC |
                        (private ? O_NOFOLLOW : 0));
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) ||
        (private && (st.st_uid != geteuid() || (st.st_mode & 077)))) {
        close(fd);
        return NULL;
    }
    FILE *file = fdopen(fd, "r");
    if (!file) {
        close(fd);
        return NULL;
    }
    EVP_PKEY *key = private ? PEM_read_PrivateKey(file, NULL, no_password, NULL)
                            : PEM_read_PUBKEY(file, NULL, no_password, NULL);
    if (fclose(file)) {
        EVP_PKEY_free(key);
        return NULL;
    }
    return key;
}

int p256_load(const char *private_path, const char *public_path, struct p256_signer *signer)
{
    EVP_PKEY *key = read_key(private_path, 1);
    EVP_PKEY_CTX *check = key ? EVP_PKEY_CTX_new(key, NULL) : NULL;
    int ok = check && !p256_point(key, signer->point) &&
        EVP_PKEY_private_check(check) == 1 && EVP_PKEY_pairwise_check(check) == 1;
    EVP_PKEY_CTX_free(check);
    if (ok && public_path) {
        EVP_PKEY *public = read_key(public_path, 0);
        unsigned char point[65];
        ok = !p256_point(public, point) && !sodium_memcmp(point, signer->point, sizeof point);
        EVP_PKEY_free(public);
    }
    if (!ok) {
        EVP_PKEY_free(key);
        return -1;
    }
    signer->context = key;
    signer->sign_digest = p256_file_sign;
    return 0;
}

static int write_key(const char *path, EVP_PKEY *key, int private)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, private ? 0600 : 0644);
    if (fd < 0) return -1;
    FILE *file = fdopen(fd, "w");
    if (!file) {
        close(fd);
        return -1;
    }
    int ok = private ? PEM_write_PKCS8PrivateKey(file, key, NULL, NULL, 0, NULL, NULL)
                     : PEM_write_PUBKEY(file, key);
    if (fclose(file)) ok = 0;
    return ok == 1 ? 0 : -1;
}

int p256_keygen(const char *private_path, const char *public_path)
{
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "prime256v1");
    mode_t previous = umask(077);
    int result = key ? write_key(private_path, key, 1) : -1;
    umask(previous);
    if (!result) result = write_key(public_path, key, 0);
    EVP_PKEY_free(key);
    return result;
}

int p256_print_public(const char *path)
{
    EVP_PKEY *key = read_key(path, 0);
    unsigned char point[65];
    int result = p256_point(key, point);
    EVP_PKEY_free(key);
    if (result) return -1;
    char hex[131];
    sodium_bin2hex(hex, sizeof hex, point, sizeof point);
    return puts(hex) == EOF || fflush(stdout) ? -1 : 0;
}
