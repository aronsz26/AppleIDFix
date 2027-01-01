// Copyright (c) 2026 aronsz26 / Classic Project. All rights reserved.
// Source available, see LICENSE: read only, no copying or changing without permission.
#ifndef GSA_H
#define GSA_H

#include <CoreFoundation/CoreFoundation.h>

#include "gsa_http.h"

#ifdef __cplusplus
extern "C" {
#endif

enum {
    GSA_OK = 0,
    GSA_NEED_2FA_DEVICE = 1, // au = trustedDeviceSecondaryAuth
    GSA_NEED_2FA_SMS = 2,    // au = secondaryAuth
    GSA_NEED_OTHER = 3,      // some other au, see gsa_au()
    GSA_ERR = -1,
    GSA_ERR_TRANSPORT = -2,
    GSA_ERR_SERVER = -3,     // ec/em from apple, see gsa_last_ec()
    GSA_ERR_PROTO = -4,
    GSA_ERR_M2 = -5,         // server proof wrong -> not apple / mitm
    GSA_ERR_ANISETTE = -6,
    GSA_ERR_HTTP = -7,       // unexpected http status
    GSA_ERR_STOPPED = -8,    // trace hook said stop (dry run)
};

#define GSA_PET_APP "com.apple.gs.idms.pet"

// returns +1 dict of anisette headers (X-Apple-I-MD etc.)
typedef CFDictionaryRef (*gsa_anisette_fn)(void *ctx);
// called before every request; return nonzero to stop (dry run)
typedef int (*gsa_trace_fn)(void *ctx, const char *step, const gsa_http_req *req);

typedef struct gsa_session gsa_session;

gsa_session *gsa_session_create(const char *username);
void gsa_session_free(gsa_session *s);
void gsa_session_set_transport(gsa_session *s, gsa_transport_fn fn, void *ctx);
void gsa_session_set_anisette(gsa_session *s, gsa_anisette_fn fn, void *ctx);
void gsa_session_set_base(gsa_session *s, const char *base); // default https://gsa.apple.com
void gsa_session_set_trace(gsa_session *s, gsa_trace_fn fn, void *ctx);
// default: akd UA, or AuthKitWin UA when the anisette client info is a windows one
void gsa_session_set_user_agent(gsa_session *s, const char *ua);
// which app signs in, and the serial number: "" leaves it out, "-" takes the one from the anisette service
void gsa_session_set_client(gsa_session *s, const char *name, const char *bundle, const char *serial);
void gsa_session_set_app_info(gsa_session *s, const char *app_info); // X-Apple-App-Info for 2fa

// 0 if the client info would get dropped by apple (xcode) or is missing
int gsa_client_info_ok(CFDictionaryRef anisette);

int gsa_login(gsa_session *s, const char *password);

// trusted device: push, then code from the device
int gsa_2fa_request_push(gsa_session *s);
int gsa_2fa_submit_code(gsa_session *s, const char *code);
// sms: list numbers (array of dicts with id/numberWithDialCode), send, verify
int gsa_sms_phones(gsa_session *s, CFArrayRef *out);
int gsa_sms_request(gsa_session *s, int phone_id);
int gsa_sms_submit(gsa_session *s, int phone_id, const char *code);
// all in one: asks /auth which number it is, then sends the code there. phone_id goes to gsa_sms_submit.
// on GSA_ERR_HTTP gsa_last_em() has the http status and apple's text
int gsa_sms_start(gsa_session *s, int *phone_id);
// seconds before the 2nd try when apple is busy (503), doubled for the 3rd. default 2
void gsa_set_retry_delay(unsigned s);

int gsa_app_token(gsa_session *s, const char *app, CFStringRef *token);

CFDictionaryRef gsa_spd(gsa_session *s);  // decrypted spd, borrowed
CFStringRef gsa_pet(gsa_session *s);       // borrowed
CFStringRef gsa_adsid(gsa_session *s);
CFStringRef gsa_dsid(gsa_session *s);      // DsPrsId as string, +1
CFStringRef gsa_idms_token(gsa_session *s);
const char *gsa_au(gsa_session *s);
long gsa_last_ec(gsa_session *s);
const char *gsa_last_em(gsa_session *s);
const char *gsa_strerror(int r);

// "password123456" -> ("password", "123456") if the tail is 6 digits. caller frees.
int gsa_split_appended_code(const char *typed, char **pw, char **code);

int gsa_parse_auth_page(const char *p, size_t n); // phone id from the /auth answer (html or json), 0 = none
// X-Apple-Identity-Token value: base64(adsid ":" GsIdmsToken), +1
CFStringRef gsa_identity_token(CFStringRef adsid, CFStringRef idms);

// exposed for tests
CFDictionaryRef gsa_parse_response(CFDataRef body, long *ec, char *em, size_t emlen); // +1 Response dict
CFDictionaryRef gsa_decrypt_spd(const uint8_t *K, size_t klen, CFDataRef spd);       // +1
CFDictionaryRef gsa_decrypt_et(CFDataRef sk, CFDataRef et);                          // +1
CFDataRef gsa_apptoken_checksum(CFDataRef sk, CFStringRef adsid, const char *app);  // +1

// anisette over http(s).
// device[0] == 0: anisette-v3-server style url, GET returns json (one shared identity).
// device set (32 lowercase hex, made up once per device): our per-device service
// (/v1/anisette/<d>, /v1/provision/<d>). if the device has no identity yet it provisions one by
// relaying two requests to gsa.apple.com (needs gsa_http_allow_apple(1)), so the service never
// talks to apple itself.
typedef struct {
    char url[512];
    char device[33];
    gsa_transport_fn transport;
    void *tctx;
    int last_status; // http status of the last call to the service, 0 = no answer
    int client;      // our own version number, sent as X-AIF-Client (0 = not sent)
} gsa_anisette_url;
CFDictionaryRef gsa_anisette_from_url(void *ctx); // ctx = gsa_anisette_url*

#ifdef __cplusplus
}
#endif
#endif
