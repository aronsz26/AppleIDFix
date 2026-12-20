// Copyright (c) 2026 aronsz26 / Classic Project. All rights reserved.
// Source available, see LICENSE: read only, no copying or changing without permission.
#include "gsa_http.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"
#include "mbedtls/net_sockets.h"
#include "mbedtls/ssl.h"
#include "mbedtls/x509_crt.h"
#include "psa/crypto.h"

#include "gsa_ca.h"

static int g_allow_apple;
static unsigned g_timeout = 20000;
static char *g_extra_ca;

void gsa_http_allow_apple(int on) { g_allow_apple = on; }
int gsa_http_apple_allowed(void) { return g_allow_apple; }
void gsa_http_set_timeout(unsigned ms) { g_timeout = ms; }

void gsa_http_set_extra_ca(const char *pem) {
    free(g_extra_ca);
    g_extra_ca = pem ? strdup(pem) : NULL;
}

void gsa_http_resp_free(gsa_http_resp *r) {
    if (r->headers) CFRelease(r->headers);
    if (r->body) CFRelease(r->body);
    r->headers = NULL;
    r->body = NULL;
}

typedef struct {
    int tls;
    char host[256];
    char port[8];
    const char *path;
} url_t;

static int parse_url(const char *u, url_t *o) {
    const char *p, *h, *e, *c;
    size_t n;
    memset(o, 0, sizeof *o);
    if (!strncmp(u, "https://", 8)) { o->tls = 1; p = u + 8; }
    else if (!strncmp(u, "http://", 7)) { p = u + 7; }
    else return -1;
    h = p;
    e = strchr(h, '/');
    if (!e) e = h + strlen(h);
    c = memchr(h, ':', e - h);
    n = (c ? c : e) - h;
    if (n == 0 || n >= sizeof o->host) return -1;
    memcpy(o->host, h, n);
    if (c) {
        n = e - c - 1;
        if (n == 0 || n >= sizeof o->port) return -1;
        memcpy(o->port, c + 1, n);
    } else {
        strcpy(o->port, o->tls ? "443" : "80");
    }
    o->path = *e ? e : "/";
    return 0;
}

static int ends_with(const char *s, const char *t) {
    size_t a = strlen(s), b = strlen(t);
    return a >= b && !strcasecmp(s + a - b, t) && (a == b || s[a - b - 1] == '.');
}

int gsa_http_is_apple_host(const char *url) {
    url_t u;
    if (parse_url(url, &u)) return 0;
    return ends_with(u.host, "apple.com") || ends_with(u.host, "icloud.com") ||
           ends_with(u.host, "mzstatic.com") || ends_with(u.host, "apple-cloudkit.com");
}

// growable buffer
typedef struct { uint8_t *p; size_t n, cap; } buf_t;

static int bput(buf_t *b, const void *d, size_t n) {
    if (b->n + n + 1 > b->cap) {
        size_t c = b->cap ? b->cap : 4096;
        while (c < b->n + n + 1) c *= 2;
        uint8_t *q = realloc(b->p, c);
        if (!q) return -1;
        b->p = q; b->cap = c;
    }
    memcpy(b->p + b->n, d, n);
    b->n += n;
    b->p[b->n] = 0;
    return 0;
}

static int bputs(buf_t *b, const char *s) { return bput(b, s, strlen(s)); }

static void put_cfstr(buf_t *b, CFStringRef s) {
    char tmp[2048];
    if (CFStringGetCString(s, tmp, sizeof tmp, kCFStringEncodingUTF8)) bputs(b, tmp);
}

typedef struct {
    int tls;
    mbedtls_net_context net;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_x509_crt ca;
    mbedtls_entropy_context ent;
    mbedtls_ctr_drbg_context drbg;
} conn_t;

static int c_write(conn_t *c, const uint8_t *p, size_t n) {
    while (n) {
        int r = c->tls ? mbedtls_ssl_write(&c->ssl, p, n) : mbedtls_net_send(&c->net, p, n);
        if (r == MBEDTLS_ERR_SSL_WANT_WRITE || r == MBEDTLS_ERR_SSL_WANT_READ) continue;
        if (r <= 0) return -1;
        p += r; n -= r;
    }
    return 0;
}

static int c_read(conn_t *c, uint8_t *p, size_t n) {
    for (;;) {
        int r = c->tls ? mbedtls_ssl_read(&c->ssl, p, n)
                       : mbedtls_net_recv_timeout(&c->net, p, n, g_timeout);
        if (r == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE) continue;
        if (r == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY || r == 0) return 0;
        return r;
    }
}

static CFStringRef cfs(const char *s, size_t n) {
    return CFStringCreateWithBytes(NULL, (const UInt8 *)s, n, kCFStringEncodingUTF8, false);
}

// split raw response into status/headers/body, handles content-length and chunked
static int parse_resp(buf_t *b, gsa_http_resp *out) {
    char *s = (char *)b->p, *he, *line, *nl;
    CFMutableDictionaryRef hd;
    int chunked = 0;
    long clen = -1;
    if (!s) return -1;
    he = strstr(s, "\r\n\r\n");
    if (!he || strncmp(s, "HTTP/1.", 7)) return -1;
    out->status = atoi(s + 9);
    hd = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    line = strstr(s, "\r\n") + 2;
    while (line < he) {
        char *colon;
        nl = strstr(line, "\r\n");
        colon = memchr(line, ':', nl - line);
        if (colon) {
            char *v = colon + 1;
            while (*v == ' ') v++;
            for (char *q = line; q < colon; q++) *q = (char)tolower((unsigned char)*q);
            CFStringRef k = cfs(line, colon - line), val = cfs(v, nl - v);
            if (k && val) {
                // keep first set-cookie etc. simple: join duplicates with ", "
                CFStringRef old = CFDictionaryGetValue(hd, k);
                if (old) {
                    CFStringRef j = CFStringCreateWithFormat(NULL, NULL, CFSTR("%@, %@"), old, val);
                    CFDictionarySetValue(hd, k, j);
                    CFRelease(j);
                } else {
                    CFDictionarySetValue(hd, k, val);
                }
            }
            if (k) CFRelease(k);
            if (val) CFRelease(val);
            if (!strncmp(line, "transfer-encoding", 17) && strcasestr(v, "chunked")) chunked = 1;
            if (!strncmp(line, "content-length", 14)) clen = atol(v);
        }
        line = nl + 2;
    }
    out->headers = hd;
    uint8_t *body = (uint8_t *)he + 4;
    size_t blen = b->n - (body - b->p);
    if (chunked) {
        buf_t o = {0};
        uint8_t *p = body, *end = body + blen;
        while (p < end) {
            char *e;
            unsigned long n = strtoul((char *)p, &e, 16);
            char *crlf = strstr((char *)p, "\r\n");
            if (!crlf) break;
            p = (uint8_t *)crlf + 2;
            if (n == 0 || p + n > end) break;
            bput(&o, p, n);
            p += n + 2;
        }
        out->body = CFDataCreate(NULL, o.p ? o.p : (const uint8_t *)"", o.n);
        free(o.p);
    } else {
        if (clen >= 0 && (size_t)clen < blen) blen = clen;
        out->body = CFDataCreate(NULL, body, blen);
    }
    return 0;
}

static void hdr_cb(const void *k, const void *v, void *ctx) {
    buf_t *b = ctx;
    put_cfstr(b, k);
    bputs(b, ": ");
    put_cfstr(b, v);
    bputs(b, "\r\n");
}

int gsa_http_send(void *ctx, const gsa_http_req *req, gsa_http_resp *resp) {
    url_t u;
    conn_t c;
    buf_t rq = {0}, rs = {0};
    uint8_t tmp[8192];
    int r = -1, n;
    char line[64];

    memset(resp, 0, sizeof *resp);
    if (parse_url(req->url, &u)) return -10;
    if (gsa_http_is_apple_host(req->url) && !g_allow_apple) {
        fprintf(stderr, "gsa_http: refusing %s (apple host, not allowed)\n", u.host);
        return -11;
    }

    memset(&c, 0, sizeof c);
    c.tls = u.tls;
    mbedtls_net_init(&c.net);
    mbedtls_ssl_init(&c.ssl);
    mbedtls_ssl_config_init(&c.conf);
    mbedtls_x509_crt_init(&c.ca);
    mbedtls_entropy_init(&c.ent);
    mbedtls_ctr_drbg_init(&c.drbg);

    if (mbedtls_net_connect(&c.net, u.host, u.port, MBEDTLS_NET_PROTO_TCP)) { r = -12; goto out; }
    if (u.tls) {
        psa_crypto_init();
        if (mbedtls_ctr_drbg_seed(&c.drbg, mbedtls_entropy_func, &c.ent, (const unsigned char *)"gsa-tls", 7)) goto out;
        if (mbedtls_x509_crt_parse(&c.ca, (const unsigned char *)gsa_ca_pem, sizeof gsa_ca_pem) < 0) goto out;
        if (g_extra_ca) mbedtls_x509_crt_parse(&c.ca, (const unsigned char *)g_extra_ca, strlen(g_extra_ca) + 1);
        if (mbedtls_ssl_config_defaults(&c.conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT)) goto out;
        mbedtls_ssl_conf_authmode(&c.conf, MBEDTLS_SSL_VERIFY_REQUIRED);
        mbedtls_ssl_conf_ca_chain(&c.conf, &c.ca, NULL);
        mbedtls_ssl_conf_rng(&c.conf, mbedtls_ctr_drbg_random, &c.drbg);
        mbedtls_ssl_conf_read_timeout(&c.conf, g_timeout);
        // tls 1.2 only, 1.3 needs psa init and buys us nothing here
        mbedtls_ssl_conf_max_tls_version(&c.conf, MBEDTLS_SSL_VERSION_TLS1_2);
        if (mbedtls_ssl_setup(&c.ssl, &c.conf)) goto out;
        if (mbedtls_ssl_set_hostname(&c.ssl, u.host)) goto out;
        mbedtls_ssl_set_bio(&c.ssl, &c.net, mbedtls_net_send, mbedtls_net_recv, mbedtls_net_recv_timeout);
        while ((n = mbedtls_ssl_handshake(&c.ssl)) != 0) {
            if (n != MBEDTLS_ERR_SSL_WANT_READ && n != MBEDTLS_ERR_SSL_WANT_WRITE) { r = -13; goto out; }
        }
        if (mbedtls_ssl_get_verify_result(&c.ssl) != 0) { r = -14; goto out; }
    }

    bputs(&rq, req->method); bputs(&rq, " "); bputs(&rq, u.path); bputs(&rq, " HTTP/1.1\r\nHost: ");
    bputs(&rq, u.host);
    if (strcmp(u.port, u.tls ? "443" : "80")) { bputs(&rq, ":"); bputs(&rq, u.port); }
    bputs(&rq, "\r\nConnection: close\r\n");
    if (req->headers) CFDictionaryApplyFunction(req->headers, hdr_cb, &rq);
    if (req->body) {
        snprintf(line, sizeof line, "Content-Length: %ld\r\n", (long)CFDataGetLength(req->body));
        bputs(&rq, line);
    } else if (!strcmp(req->method, "POST") || !strcmp(req->method, "PUT")) {
        bputs(&rq, "Content-Length: 0\r\n");
    }
    bputs(&rq, "\r\n");
    if (req->body) bput(&rq, CFDataGetBytePtr(req->body), CFDataGetLength(req->body));
    if (c_write(&c, rq.p, rq.n)) { r = -15; goto out; }

    while ((n = c_read(&c, tmp, sizeof tmp)) > 0)
        if (bput(&rs, tmp, n)) goto out;
    // server closed without sending anything: nothing to parse (rs.p is still NULL)
    if (rs.n == 0) { r = -16; goto out; }
    r = parse_resp(&rs, resp) ? -17 : 0;
out:
    if (u.tls) mbedtls_ssl_close_notify(&c.ssl);
    mbedtls_net_free(&c.net);
    mbedtls_ssl_free(&c.ssl);
    mbedtls_ssl_config_free(&c.conf);
    mbedtls_x509_crt_free(&c.ca);
    mbedtls_ctr_drbg_free(&c.drbg);
    mbedtls_entropy_free(&c.ent);
    if (rq.p) { memset(rq.p, 0, rq.n); free(rq.p); }
    free(rs.p);
    return r;
}
