// Copyright (c) 2026 aronsz26 / Classic Project. All rights reserved.
// Source available, see LICENSE: read only, no copying or changing without permission.
#ifndef GSA_CRYPTO_H
#define GSA_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

int gsa_random(void *out, size_t n);
int gsa_sha256(const void *in, size_t n, uint8_t out[32]);
int gsa_hmac_sha256(const void *key, size_t klen, const void *in, size_t n, uint8_t out[32]);
int gsa_pbkdf2_sha256(const void *pw, size_t pwlen, const void *salt, size_t slen,
                      unsigned iters, uint8_t *out, size_t outlen);
// strips pkcs7, out must hold inlen bytes
int gsa_aes256_cbc_decrypt(const uint8_t key[32], const uint8_t iv[16],
                           const uint8_t *in, size_t inlen, uint8_t *out, size_t *outlen);
int gsa_aes256_cbc_encrypt(const uint8_t key[32], const uint8_t iv[16],
                           const uint8_t *in, size_t inlen, uint8_t *out, size_t *outlen);
int gsa_aes256_gcm_decrypt(const uint8_t key[32], const uint8_t *iv, size_t ivlen,
                           const uint8_t *aad, size_t aadlen,
                           const uint8_t *in, size_t inlen, const uint8_t tag[16], uint8_t *out);
int gsa_aes256_gcm_encrypt(const uint8_t key[32], const uint8_t *iv, size_t ivlen,
                           const uint8_t *aad, size_t aadlen,
                           const uint8_t *in, size_t inlen, uint8_t tag[16], uint8_t *out);
// malloc'd, caller frees
char *gsa_b64_encode(const void *in, size_t n);
uint8_t *gsa_b64_decode(const char *in, size_t *outlen);
void gsa_hex(const uint8_t *in, size_t n, char *out); // lowercase, out = 2n+1

#ifdef __cplusplus
}
#endif
#endif
