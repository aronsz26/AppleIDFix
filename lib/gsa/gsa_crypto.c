// Copyright (c) 2026 aronsz26 / Classic Project. All rights reserved.
// Source available, see LICENSE: read only, no copying or changing without permission.
#include "gsa_crypto.h"

#include <stdlib.h>
#include <string.h>

#include "mbedtls/base64.h"
#include "mbedtls/cipher.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"
#include "mbedtls/gcm.h"
#include "mbedtls/md.h"
#include "mbedtls/pkcs5.h"
#include "mbedtls/sha256.h"

#if defined(GSA_IOS6)
#include <sys/time.h>
#include "mbedtls/platform_time.h"
mbedtls_ms_time_t mbedtls_ms_time(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (mbedtls_ms_time_t)tv.tv_sec * 1000 + tv.tv_usec / 1000;
}
#endif

static mbedtls_entropy_context g_ent;
static mbedtls_ctr_drbg_context g_drbg;
static int g_rng_ok;

int gsa_random(void *out, size_t n) {
    if (!g_rng_ok) {
        mbedtls_entropy_init(&g_ent);
        mbedtls_ctr_drbg_init(&g_drbg);
        if (mbedtls_ctr_drbg_seed(&g_drbg, mbedtls_entropy_func, &g_ent,
                                  (const unsigned char *)"gsa", 3) != 0)
            return -1;
        g_rng_ok = 1;
    }
    return mbedtls_ctr_drbg_random(&g_drbg, out, n) ? -1 : 0;
}

int gsa_sha256(const void *in, size_t n, uint8_t out[32]) {
    return mbedtls_sha256(in, n, out, 0) ? -1 : 0;
}

int gsa_hmac_sha256(const void *key, size_t klen, const void *in, size_t n, uint8_t out[32]) {
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    return mbedtls_md_hmac(md, key, klen, in, n, out) ? -1 : 0;
}

int gsa_pbkdf2_sha256(const void *pw, size_t pwlen, const void *salt, size_t slen,
                      unsigned iters, uint8_t *out, size_t outlen) {
    return mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA256, pw, pwlen, salt, slen, iters,
                                         (uint32_t)outlen, out) ? -1 : 0;
}

static int cbc(int enc, const uint8_t key[32], const uint8_t iv[16],
               const uint8_t *in, size_t inlen, uint8_t *out, size_t *outlen) {
    mbedtls_cipher_context_t c;
    size_t n = 0, fin = 0;
    int r = -1;
    mbedtls_cipher_init(&c);
    if (mbedtls_cipher_setup(&c, mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_256_CBC)))
        goto out;
    if (mbedtls_cipher_setkey(&c, key, 256, enc ? MBEDTLS_ENCRYPT : MBEDTLS_DECRYPT))
        goto out;
    if (mbedtls_cipher_set_padding_mode(&c, MBEDTLS_PADDING_PKCS7))
        goto out;
    if (mbedtls_cipher_set_iv(&c, iv, 16) || mbedtls_cipher_reset(&c))
        goto out;
    if (mbedtls_cipher_update(&c, in, inlen, out, &n))
        goto out;
    if (mbedtls_cipher_finish(&c, out + n, &fin))
        goto out;
    *outlen = n + fin;
    r = 0;
out:
    mbedtls_cipher_free(&c);
    return r;
}

int gsa_aes256_cbc_decrypt(const uint8_t key[32], const uint8_t iv[16],
                           const uint8_t *in, size_t inlen, uint8_t *out, size_t *outlen) {
    if (inlen == 0 || inlen % 16)
        return -1;
    return cbc(0, key, iv, in, inlen, out, outlen);
}

int gsa_aes256_cbc_encrypt(const uint8_t key[32], const uint8_t iv[16],
                           const uint8_t *in, size_t inlen, uint8_t *out, size_t *outlen) {
    return cbc(1, key, iv, in, inlen, out, outlen);
}

int gsa_aes256_gcm_decrypt(const uint8_t key[32], const uint8_t *iv, size_t ivlen,
                           const uint8_t *aad, size_t aadlen,
                           const uint8_t *in, size_t inlen, const uint8_t tag[16], uint8_t *out) {
    mbedtls_gcm_context g;
    int r;
    mbedtls_gcm_init(&g);
    r = mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, key, 256);
    if (!r)
        r = mbedtls_gcm_auth_decrypt(&g, inlen, iv, ivlen, aad, aadlen, tag, 16, in, out);
    mbedtls_gcm_free(&g);
    return r ? -1 : 0;
}

int gsa_aes256_gcm_encrypt(const uint8_t key[32], const uint8_t *iv, size_t ivlen,
                           const uint8_t *aad, size_t aadlen,
                           const uint8_t *in, size_t inlen, uint8_t tag[16], uint8_t *out) {
    mbedtls_gcm_context g;
    int r;
    mbedtls_gcm_init(&g);
    r = mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, key, 256);
    if (!r)
        r = mbedtls_gcm_crypt_and_tag(&g, MBEDTLS_GCM_ENCRYPT, inlen, iv, ivlen, aad, aadlen,
                                      in, out, 16, tag);
    mbedtls_gcm_free(&g);
    return r ? -1 : 0;
}

char *gsa_b64_encode(const void *in, size_t n) {
    size_t olen = 0;
    char *out;
    mbedtls_base64_encode(NULL, 0, &olen, in, n);
    out = malloc(olen + 1);
    if (!out || mbedtls_base64_encode((unsigned char *)out, olen + 1, &olen, in, n)) {
        free(out);
        return NULL;
    }
    out[olen] = 0;
    return out;
}

uint8_t *gsa_b64_decode(const char *in, size_t *outlen) {
    size_t olen = 0, n = strlen(in);
    uint8_t *out;
    mbedtls_base64_decode(NULL, 0, &olen, (const unsigned char *)in, n);
    out = malloc(olen + 1);
    if (!out || mbedtls_base64_decode(out, olen + 1, &olen, (const unsigned char *)in, n)) {
        free(out);
        return NULL;
    }
    *outlen = olen;
    return out;
}

void gsa_hex(const uint8_t *in, size_t n, char *out) {
    static const char d[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2 * i] = d[in[i] >> 4];
        out[2 * i + 1] = d[in[i] & 15];
    }
    out[2 * n] = 0;
}
