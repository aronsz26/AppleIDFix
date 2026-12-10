// Copyright (c) 2026 aronsz26 / Classic Project. All rights reserved.
// Source available, see LICENSE: read only, no copying or changing without permission.
#ifndef GSA_SRP_H
#define GSA_SRP_H

#include <stddef.h>
#include <stdint.h>

#include "mbedtls/bignum.h"
#include "mbedtls/md.h"

#ifdef __cplusplus
extern "C" {
#endif

// SRP-6a client. apple flavour: rfc5054 2048 group, sha256, no username in x,
// u/k padded like rfc5054, K = H(S) unpadded, M1 = H(H(N)^H(g)|H(I)|s|A|B|K)
typedef struct {
    mbedtls_md_type_t md;
    size_t hlen, nlen;
    int user_in_x;
    mbedtls_mpi N, g, a, A, B, k, x, u, S;
    uint8_t K[64], M1[64], M2[64];
} gsa_srp;

void gsa_srp_init_apple(gsa_srp *s);
int gsa_srp_init_custom(gsa_srp *s, mbedtls_md_type_t md, const char *N_hex, int g, int user_in_x);
void gsa_srp_free(gsa_srp *s);

// a == NULL -> random a (retries until A has full length)
int gsa_srp_start(gsa_srp *s, const uint8_t *a, size_t alen);
int gsa_srp_get_A(gsa_srp *s, uint8_t *out, size_t *olen); // out >= nlen
int gsa_srp_process(gsa_srp *s, const char *user, const uint8_t *pw, size_t pwlen,
                    const uint8_t *salt, size_t slen, const uint8_t *B, size_t blen);
int gsa_srp_verify_m2(gsa_srp *s, const uint8_t *m2, size_t len);

// pbkdf2(sha256(pw)) for "s2k", pbkdf2(hex(sha256(pw))) for "s2k_fo"
int gsa_password_key(const char *pw, const char *proto, const uint8_t *salt, size_t slen,
                     unsigned iters, uint8_t out[32]);

#ifdef __cplusplus
}
#endif
#endif
