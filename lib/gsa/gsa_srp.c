// Copyright (c) 2026 aronsz26 / Classic Project. All rights reserved.
// Source available, see LICENSE: read only, no copying or changing without permission.
#include "gsa_srp.h"

#include <stdlib.h>
#include <string.h>

#include "gsa_crypto.h"

static const char N2048[] =
    "AC6BDB41324A9A9BF166DE5E1389582FAF72B6651987EE07FC3192943DB56050"
    "A37329CBB4A099ED8193E0757767A13DD52312AB4B03310DCD7F48A9DA04FD50"
    "E8083969EDB767B0CF6095179A163AB3661A05FBD5FAAAE82918A9962F0B93B8"
    "55F97993EC975EEAA80D740ADBF4FF747359D041D5C33EA71D281E446B14773B"
    "CA97B43A23FB801676BD207A436C6481F1D2B9078717461A5B9D32E688F87748"
    "544523B524B0D57D5EA77A2775D2ECFA032CFBDBF52FB3786160279004E57AE6"
    "AF874E7303CE53299CCC041C7BC308D82A5698F3A8D0C38271AE35F8E9DBFBB6"
    "94B5C803D89F7AE435DE236D525F54759B65E372FCD68EF20FA7111F9E4AFF73";

#define CHK(x) do { if ((x) != 0) { r = -1; goto out; } } while (0)

// little hash helper: feed parts, each either raw or an mpi (unpadded / padded to nlen)
typedef struct {
    mbedtls_md_context_t c;
} hctx;

static int h_begin(gsa_srp *s, hctx *h) {
    mbedtls_md_init(&h->c);
    if (mbedtls_md_setup(&h->c, mbedtls_md_info_from_type(s->md), 0))
        return -1;
    return mbedtls_md_starts(&h->c) ? -1 : 0;
}

static int h_raw(hctx *h, const void *p, size_t n) {
    return mbedtls_md_update(&h->c, p, n) ? -1 : 0;
}

static int h_mpi(hctx *h, const mbedtls_mpi *m, size_t pad) {
    size_t n = pad ? pad : mbedtls_mpi_size(m);
    uint8_t *b = malloc(n ? n : 1);
    int r;
    if (!b)
        return -1;
    r = mbedtls_mpi_write_binary(m, b, n) ? -1 : h_raw(h, b, n);
    free(b);
    return r;
}

static int h_end(hctx *h, uint8_t *out) {
    int r = mbedtls_md_finish(&h->c, out) ? -1 : 0;
    mbedtls_md_free(&h->c);
    return r;
}

static int init_common(gsa_srp *s, mbedtls_md_type_t md, const char *nhex, int g, int uix) {
    memset(s, 0, sizeof(*s));
    s->md = md;
    s->hlen = mbedtls_md_get_size(mbedtls_md_info_from_type(md));
    s->user_in_x = uix;
    mbedtls_mpi_init(&s->N); mbedtls_mpi_init(&s->g); mbedtls_mpi_init(&s->a);
    mbedtls_mpi_init(&s->A); mbedtls_mpi_init(&s->B); mbedtls_mpi_init(&s->k);
    mbedtls_mpi_init(&s->x); mbedtls_mpi_init(&s->u); mbedtls_mpi_init(&s->S);
    if (mbedtls_mpi_read_string(&s->N, 16, nhex) || mbedtls_mpi_lset(&s->g, g))
        return -1;
    s->nlen = mbedtls_mpi_size(&s->N);
    return 0;
}

void gsa_srp_init_apple(gsa_srp *s) {
    init_common(s, MBEDTLS_MD_SHA256, N2048, 2, 0);
}

int gsa_srp_init_custom(gsa_srp *s, mbedtls_md_type_t md, const char *nhex, int g, int uix) {
    return init_common(s, md, nhex, g, uix);
}

void gsa_srp_free(gsa_srp *s) {
    mbedtls_mpi_free(&s->N); mbedtls_mpi_free(&s->g); mbedtls_mpi_free(&s->a);
    mbedtls_mpi_free(&s->A); mbedtls_mpi_free(&s->B); mbedtls_mpi_free(&s->k);
    mbedtls_mpi_free(&s->x); mbedtls_mpi_free(&s->u); mbedtls_mpi_free(&s->S);
    memset(s->K, 0, sizeof s->K);
}

int gsa_srp_start(gsa_srp *s, const uint8_t *a, size_t alen) {
    uint8_t rnd[32];
    int r = 0;
    for (int tries = 0; tries < 16; tries++) {
        if (a) {
            CHK(mbedtls_mpi_read_binary(&s->a, a, alen));
        } else {
            CHK(gsa_random(rnd, sizeof rnd));
            CHK(mbedtls_mpi_read_binary(&s->a, rnd, sizeof rnd));
        }
        CHK(mbedtls_mpi_exp_mod(&s->A, &s->g, &s->a, &s->N, NULL));
        // keep A full width so padded and unpadded forms agree
        if (a || mbedtls_mpi_size(&s->A) == s->nlen)
            break;
    }
out:
    memset(rnd, 0, sizeof rnd);
    return r;
}

int gsa_srp_get_A(gsa_srp *s, uint8_t *out, size_t *olen) {
    size_t n = mbedtls_mpi_size(&s->A);
    if (mbedtls_mpi_write_binary(&s->A, out, n))
        return -1;
    *olen = n;
    return 0;
}

int gsa_srp_process(gsa_srp *s, const char *user, const uint8_t *pw, size_t pwlen,
                    const uint8_t *salt, size_t slen, const uint8_t *B, size_t blen) {
    uint8_t t[64], hn[64], hg[64], hu[64];
    mbedtls_mpi tmp, base, ex, zero;
    hctx h;
    int r = 0;
    mbedtls_mpi_init(&tmp); mbedtls_mpi_init(&base); mbedtls_mpi_init(&ex); mbedtls_mpi_init(&zero);

    CHK(mbedtls_mpi_read_binary(&s->B, B, blen));
    CHK(mbedtls_mpi_mod_mpi(&tmp, &s->B, &s->N));
    if (mbedtls_mpi_cmp_int(&tmp, 0) == 0) { r = -2; goto out; }

    // k = H(N | PAD(g))
    CHK(h_begin(s, &h)); CHK(h_mpi(&h, &s->N, s->nlen)); CHK(h_mpi(&h, &s->g, s->nlen)); CHK(h_end(&h, t));
    CHK(mbedtls_mpi_read_binary(&s->k, t, s->hlen));

    // x = H(s | H(I? | ":" | p))
    CHK(h_begin(s, &h));
    if (s->user_in_x)
        CHK(h_raw(&h, user, strlen(user)));
    CHK(h_raw(&h, ":", 1)); CHK(h_raw(&h, pw, pwlen)); CHK(h_end(&h, t));
    CHK(h_begin(s, &h)); CHK(h_raw(&h, salt, slen)); CHK(h_raw(&h, t, s->hlen)); CHK(h_end(&h, t));
    CHK(mbedtls_mpi_read_binary(&s->x, t, s->hlen));

    // u = H(PAD(A) | PAD(B))
    CHK(h_begin(s, &h)); CHK(h_mpi(&h, &s->A, s->nlen)); CHK(h_mpi(&h, &s->B, s->nlen)); CHK(h_end(&h, t));
    CHK(mbedtls_mpi_read_binary(&s->u, t, s->hlen));
    if (mbedtls_mpi_cmp_int(&s->u, 0) == 0) { r = -2; goto out; }

    // S = (B - k*g^x) ^ (a + u*x) mod N
    CHK(mbedtls_mpi_exp_mod(&tmp, &s->g, &s->x, &s->N, NULL));
    CHK(mbedtls_mpi_mul_mpi(&tmp, &tmp, &s->k));
    CHK(mbedtls_mpi_mod_mpi(&tmp, &tmp, &s->N));
    CHK(mbedtls_mpi_sub_mpi(&base, &s->B, &tmp));
    CHK(mbedtls_mpi_mod_mpi(&base, &base, &s->N));
    CHK(mbedtls_mpi_mul_mpi(&ex, &s->u, &s->x));
    CHK(mbedtls_mpi_add_mpi(&ex, &ex, &s->a));
    CHK(mbedtls_mpi_exp_mod(&s->S, &base, &ex, &s->N, NULL));

    // K = H(S)
    CHK(h_begin(s, &h)); CHK(h_mpi(&h, &s->S, 0)); CHK(h_end(&h, s->K));

    // M1 = H(H(N) xor H(PAD(g)) | H(I) | s | A | B | K)
    CHK(h_begin(s, &h)); CHK(h_mpi(&h, &s->N, 0)); CHK(h_end(&h, hn));
    CHK(h_begin(s, &h)); CHK(h_mpi(&h, &s->g, s->nlen)); CHK(h_end(&h, hg));
    for (size_t i = 0; i < s->hlen; i++)
        hn[i] ^= hg[i];
    CHK(h_begin(s, &h)); CHK(h_raw(&h, user, strlen(user))); CHK(h_end(&h, hu));
    CHK(h_begin(s, &h));
    CHK(h_raw(&h, hn, s->hlen)); CHK(h_raw(&h, hu, s->hlen)); CHK(h_raw(&h, salt, slen));
    CHK(h_mpi(&h, &s->A, 0)); CHK(h_mpi(&h, &s->B, 0)); CHK(h_raw(&h, s->K, s->hlen));
    CHK(h_end(&h, s->M1));

    // M2 = H(A | M1 | K)
    CHK(h_begin(s, &h)); CHK(h_mpi(&h, &s->A, 0)); CHK(h_raw(&h, s->M1, s->hlen));
    CHK(h_raw(&h, s->K, s->hlen)); CHK(h_end(&h, s->M2));
out:
    mbedtls_mpi_free(&tmp); mbedtls_mpi_free(&base); mbedtls_mpi_free(&ex); mbedtls_mpi_free(&zero);
    memset(t, 0, sizeof t);
    return r;
}

int gsa_srp_verify_m2(gsa_srp *s, const uint8_t *m2, size_t len) {
    uint8_t d = 0;
    if (len != s->hlen)
        return -1;
    for (size_t i = 0; i < len; i++)
        d |= m2[i] ^ s->M2[i];
    return d ? -1 : 0;
}

int gsa_password_key(const char *pw, const char *proto, const uint8_t *salt, size_t slen,
                     unsigned iters, uint8_t out[32]) {
    uint8_t h[32];
    char hex[65];
    int r;
    if (gsa_sha256(pw, strlen(pw), h))
        return -1;
    if (proto && strcmp(proto, "s2k_fo") == 0) {
        gsa_hex(h, 32, hex);
        r = gsa_pbkdf2_sha256(hex, 64, salt, slen, iters, out, 32);
    } else if (!proto || strcmp(proto, "s2k") == 0) {
        r = gsa_pbkdf2_sha256(h, 32, salt, slen, iters, out, 32);
    } else {
        r = -2;
    }
    memset(h, 0, sizeof h);
    memset(hex, 0, sizeof hex);
    return r;
}
