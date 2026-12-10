// Copyright (c) 2026 aronsz26 / Classic Project. All rights reserved.
// Source available, see LICENSE: read only, no copying or changing without permission.
#ifndef GSA_HTTP_H
#define GSA_HTTP_H

#include <CoreFoundation/CoreFoundation.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    const char *method;
    const char *url;
    CFDictionaryRef headers; // CFString -> CFString, may be NULL
    CFDataRef body;          // may be NULL
} gsa_http_req;

typedef struct {
    int status;
    CFDictionaryRef headers; // lowercased keys
    CFDataRef body;
} gsa_http_resp;

// returns 0 on transport success (any http status), <0 on error
typedef int (*gsa_transport_fn)(void *ctx, const gsa_http_req *req, gsa_http_resp *resp);

void gsa_http_resp_free(gsa_http_resp *r);

// built-in transport (mbedtls for https). ctx unused.
int gsa_http_send(void *ctx, const gsa_http_req *req, gsa_http_resp *resp);

// safety switch: real requests to *.apple.com / *.icloud.com are refused unless enabled
void gsa_http_allow_apple(int on);
int gsa_http_apple_allowed(void);
int gsa_http_is_apple_host(const char *url);

void gsa_http_set_timeout(unsigned ms);
// extra PEM roots (appended to the built-in ones), NULL clears
void gsa_http_set_extra_ca(const char *pem);

#ifdef __cplusplus
}
#endif
#endif
