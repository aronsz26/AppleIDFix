// Copyright (c) 2026 aronsz26 / Classic Project. All rights reserved.
// Source available, see LICENSE: read only, no copying or changing without permission.
#include "gsa.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "gsa_crypto.h"
#include "gsa_json.h"
#include "gsa_srp.h"

// user agent has to match the anisette source: akd on mac, AuthKitWin on windows.
// never put com.apple.dt.Xcode in the client info, apple drops that since aug 2026
#define UA_MAC "akd/1.0 CFNetwork/978.0.7 Darwin/18.7.0"
#define UA_WIN "com.apple.AuthKitWin/7.3"

// since end of 2026 apple wants to know which app signs in. without it: -20970 "entered incorrectly", whatever the
// password is. same app as in our client info (iCloud for Windows)
#define APP_NAME "iCloud"
#define APP_BUNDLE "com.apple.iCloud"

struct gsa_session {
    char *user;
    char base[256];
    gsa_transport_fn transport;
    void *tctx;
    gsa_anisette_fn anisette;
    void *actx;
    gsa_trace_fn trace;
    void *trctx;
    char ua[128];
    char app_info[128];
    char app_name[64], app_bundle[96], serial[32];  // serial: "" leaves it out, "-" as the service sent it
    CFDictionaryRef spd;
    char au[64];
    long ec;
    char em[256];
    char cookie[600];  // "aa" from /auth, the sms calls want it back
};

static unsigned g_retry = 2;
void gsa_set_retry_delay(unsigned s) { g_retry = s; }

static CFStringRef S(const char *s) { return CFStringCreateWithCString(NULL, s, kCFStringEncodingUTF8); }

static void dset(CFMutableDictionaryRef d, const char *k, CFTypeRef v) {
    CFStringRef ks = S(k);
    CFDictionarySetValue(d, ks, v);
    CFRelease(ks);
}

static void dset_s(CFMutableDictionaryRef d, const char *k, const char *v) {
    CFStringRef vs = S(v);
    dset(d, k, vs);
    CFRelease(vs);
}

static CFTypeRef dget(CFDictionaryRef d, const char *k) {
    if (!d) return NULL;
    CFStringRef ks = S(k);
    CFTypeRef v = CFDictionaryGetValue(d, ks);
    CFRelease(ks);
    return v;
}

static CFMutableDictionaryRef mdict(void) {
    return CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
}

static int cstr(CFTypeRef v, char *out, size_t n) {
    if (!v || CFGetTypeID(v) != CFStringGetTypeID()) return -1;
    return CFStringGetCString(v, out, n, kCFStringEncodingUTF8) ? 0 : -1;
}

gsa_session *gsa_session_create(const char *username) {
    gsa_session *s = calloc(1, sizeof *s);
    // apple counts with the id in small letters. it also goes into the password proof, so "Name@..." looked like a wrong
    // password (-22406, 42 of 42 logins). spaces around it come from autocorrect
    while (isspace((unsigned char)*username)) username++;
    s->user = strdup(username);
    size_t n = strlen(s->user);
    while (n && isspace((unsigned char)s->user[n - 1])) s->user[--n] = 0;
    for (char *c = s->user; *c; c++) if (*c >= 'A' && *c <= 'Z') *c += 32;
    strcpy(s->base, "https://gsa.apple.com");
    strcpy(s->app_info, "com.apple.gs.xcode.auth");
    gsa_session_set_client(s, APP_NAME, APP_BUNDLE, "-");
    s->transport = gsa_http_send;
    return s;
}

void gsa_session_free(gsa_session *s) {
    if (!s) return;
    if (s->spd) CFRelease(s->spd);
    free(s->user);
    free(s);
}

void gsa_session_set_transport(gsa_session *s, gsa_transport_fn fn, void *ctx) { s->transport = fn; s->tctx = ctx; }
void gsa_session_set_anisette(gsa_session *s, gsa_anisette_fn fn, void *ctx) { s->anisette = fn; s->actx = ctx; }
void gsa_session_set_trace(gsa_session *s, gsa_trace_fn fn, void *ctx) { s->trace = fn; s->trctx = ctx; }
void gsa_session_set_base(gsa_session *s, const char *b) { snprintf(s->base, sizeof s->base, "%s", b); }
void gsa_session_set_user_agent(gsa_session *s, const char *ua) { snprintf(s->ua, sizeof s->ua, "%s", ua ? ua : ""); }
void gsa_session_set_client(gsa_session *s, const char *name, const char *bundle, const char *serial) {
    snprintf(s->app_name, sizeof s->app_name, "%s", name);
    snprintf(s->app_bundle, sizeof s->app_bundle, "%s", bundle);
    snprintf(s->serial, sizeof s->serial, "%s", serial);
}
void gsa_session_set_app_info(gsa_session *s, const char *ai) { snprintf(s->app_info, sizeof s->app_info, "%s", ai ? ai : ""); }

CFDictionaryRef gsa_spd(gsa_session *s) { return s->spd; }
const char *gsa_au(gsa_session *s) { return s->au; }
long gsa_last_ec(gsa_session *s) { return s->ec; }
const char *gsa_last_em(gsa_session *s) { return s->em; }
CFStringRef gsa_adsid(gsa_session *s) { return dget(s->spd, "adsid"); }
CFStringRef gsa_idms_token(gsa_session *s) { return dget(s->spd, "GsIdmsToken"); }

CFStringRef gsa_dsid(gsa_session *s) {
    CFTypeRef v = dget(s->spd, "DsPrsId");
    if (!v) return NULL;
    if (CFGetTypeID(v) == CFStringGetTypeID()) return CFRetain(v);
    if (CFGetTypeID(v) == CFNumberGetTypeID()) {
        long long n;
        CFNumberGetValue(v, kCFNumberLongLongType, &n);
        return CFStringCreateWithFormat(NULL, NULL, CFSTR("%lld"), n);
    }
    return NULL;
}

CFStringRef gsa_pet(gsa_session *s) {
    CFDictionaryRef t = dget(s->spd, "t");
    CFDictionaryRef p = t ? dget(t, GSA_PET_APP) : NULL;
    return p ? dget(p, "token") : NULL;
}

const char *gsa_strerror(int r) {
    switch (r) {
    case GSA_OK: return "ok";
    case GSA_NEED_2FA_DEVICE: return "needs code from trusted device";
    case GSA_NEED_2FA_SMS: return "needs sms code";
    case GSA_NEED_OTHER: return "needs extra step";
    case GSA_ERR_TRANSPORT: return "network error";
    case GSA_ERR_SERVER: return "server error";
    case GSA_ERR_PROTO: return "unexpected answer";
    case GSA_ERR_M2: return "server proof wrong";
    case GSA_ERR_ANISETTE: return "no anisette data";
    case GSA_ERR_HTTP: return "http error";
    case GSA_ERR_STOPPED: return "stopped before sending";
    default: return "error";
    }
}

// --- anisette / headers ---

static CFDictionaryRef get_anisette(gsa_session *s) {
    return s->anisette ? s->anisette(s->actx) : NULL;
}

static CFMutableDictionaryRef make_cpd(gsa_session *s, CFDictionaryRef an) {
    CFMutableDictionaryRef c = mdict();
    CFIndex n = CFDictionaryGetCount(an);
    const void **k = malloc(sizeof(void *) * n), **v = malloc(sizeof(void *) * n);
    CFDictionaryGetKeysAndValues(an, k, v);
    for (CFIndex i = 0; i < n; i++) {
        // client info goes in the http header, not cpd
        if (CFStringCompare(k[i], CFSTR("X-MMe-Client-Info"), kCFCompareCaseInsensitive) == 0) continue;
        if (s->serial[0] != '-' && CFStringCompare(k[i], CFSTR("X-Apple-I-SRL-NO"), kCFCompareCaseInsensitive) == 0) continue;
        CFDictionarySetValue(c, k[i], v[i]);
    }
    free(k); free(v);
    if (s->serial[0] && s->serial[0] != '-') dset_s(c, "X-Apple-I-SRL-NO", s->serial);
    dset(c, "bootstrap", kCFBooleanTrue);
    dset(c, "icscrec", kCFBooleanTrue);
    dset(c, "pbe", kCFBooleanFalse);
    dset(c, "prkgen", kCFBooleanTrue);
    dset_s(c, "svct", "iCloud");
    if (s->app_name[0]) dset_s(c, "capp", s->app_name);
    CFTypeRef loc = dget(an, "X-Apple-Locale");
    if (loc) dset(c, "loc", loc);
    return c;
}

static CFTypeRef an_get_ci(CFDictionaryRef an, const char *key) {
    CFIndex n = CFDictionaryGetCount(an);
    CFTypeRef r = NULL;
    const void **k = malloc(sizeof(void *) * n), **v = malloc(sizeof(void *) * n);
    CFStringRef ks = S(key);
    CFDictionaryGetKeysAndValues(an, k, v);
    for (CFIndex i = 0; i < n; i++)
        if (CFStringCompare(k[i], ks, kCFCompareCaseInsensitive) == 0) r = v[i];
    CFRelease(ks);
    free(k); free(v);
    return r;
}

// pick the UA from the client info unless set by hand
static const char *pick_ua(gsa_session *s, CFDictionaryRef an) {
    char ci[512];
    if (s->ua[0]) return s->ua;
    if (cstr(an_get_ci(an, "X-MMe-Client-Info"), ci, sizeof ci) == 0 && strstr(ci, "AuthKitWin")) return UA_WIN;
    return UA_MAC;
}

int gsa_client_info_ok(CFDictionaryRef an) {
    char ci[512];
    if (cstr(an_get_ci(an, "X-MMe-Client-Info"), ci, sizeof ci)) return 0;
    return strstr(ci, "com.apple.dt.Xcode") == NULL;
}

static CFMutableDictionaryRef gs_headers(gsa_session *s, CFDictionaryRef an) {
    CFMutableDictionaryRef h = mdict();
    dset_s(h, "Content-Type", "text/x-xml-plist");
    dset_s(h, "Accept", "*/*");
    dset_s(h, "User-Agent", pick_ua(s, an));
    CFTypeRef ci = an_get_ci(an, "X-MMe-Client-Info");
    if (ci) dset(h, "X-MMe-Client-Info", ci);
    if (s->app_name[0]) dset_s(h, "X-Apple-Client-App-Name", s->app_name);
    if (s->app_bundle[0]) dset_s(h, "X-Apple-I-Client-Bundle-Id", s->app_bundle);
    if (s->serial[0] && s->serial[0] != '-') dset_s(h, "X-Apple-I-SRL-NO", s->serial);
    return h;
}

CFStringRef gsa_identity_token(CFStringRef adsid, CFStringRef idms) {
    char a[256], t[2048], j[2400];
    if (cstr(adsid, a, sizeof a) || cstr(idms, t, sizeof t)) return NULL;
    snprintf(j, sizeof j, "%s:%s", a, t);
    char *b = gsa_b64_encode(j, strlen(j));
    memset(j, 0, sizeof j);
    CFStringRef r = b ? S(b) : NULL;
    free(b);
    return r;
}

static CFMutableDictionaryRef tfa_headers(gsa_session *s, CFDictionaryRef an, int sms) {
    CFMutableDictionaryRef h = mdict();
    CFIndex n = CFDictionaryGetCount(an);
    const void **k = malloc(sizeof(void *) * n), **v = malloc(sizeof(void *) * n);
    CFDictionaryGetKeysAndValues(an, k, v);
    for (CFIndex i = 0; i < n; i++) {
        if (CFStringCompare(k[i], CFSTR("X-MMe-Client-Info"), kCFCompareCaseInsensitive) == 0) continue;
        CFDictionarySetValue(h, k[i], v[i]);
    }
    free(k); free(v);
    CFTypeRef ci = an_get_ci(an, "X-MMe-Client-Info");
    if (ci) dset(h, "X-MMe-Client-Info", ci);
    if (s->app_info[0]) dset_s(h, "X-Apple-App-Info", s->app_info);
    if (!sms) {
        dset_s(h, "Content-Type", "text/x-xml-plist");
        dset_s(h, "Accept", "text/x-xml-plist");
    } else {
        dset_s(h, "Content-Type", "application/json");
        dset_s(h, "Accept", "application/json");
    }
    dset_s(h, "User-Agent", pick_ua(s, an));
    dset_s(h, "Accept-Language", "en-us");
    CFTypeRef loc = an_get_ci(an, "X-Apple-Locale");
    if (loc) dset(h, "Loc", loc);
    CFStringRef it = gsa_identity_token(gsa_adsid(s), gsa_idms_token(s));
    if (it) { dset(h, "X-Apple-Identity-Token", it); CFRelease(it); }
    return h;
}

// --- requests ---

static int send(gsa_session *s, const char *step, gsa_http_req *rq, gsa_http_resp *rs) {
    memset(rs, 0, sizeof *rs);
    if (s->trace && s->trace(s->trctx, step, rq)) return GSA_ERR_STOPPED;
    return s->transport(s->tctx, rq, rs) ? GSA_ERR_TRANSPORT : 0;
}

CFDictionaryRef gsa_parse_response(CFDataRef body, long *ec, char *em, size_t emlen) {
    CFPropertyListRef pl;
    CFDictionaryRef r, st;
    *ec = -1;
    if (em && emlen) em[0] = 0;
    if (!body) return NULL;
    pl = CFPropertyListCreateWithData(NULL, body, kCFPropertyListImmutable, NULL, NULL);
    if (!pl || CFGetTypeID(pl) != CFDictionaryGetTypeID()) { if (pl) CFRelease(pl); return NULL; }
    r = dget(pl, "Response");
    if (!r || CFGetTypeID(r) != CFDictionaryGetTypeID()) r = pl; // validate answers come bare
    CFRetain(r);
    CFRelease(pl);
    st = dget(r, "Status");
    if (!st) st = r;
    CFNumberRef n = dget(st, "ec");
    if (n && CFGetTypeID(n) == CFNumberGetTypeID()) CFNumberGetValue(n, kCFNumberLongType, ec);
    if (em) cstr(dget(st, "em"), em, emlen);
    return r;
}

static CFDataRef plist_body(CFDictionaryRef req) {
    CFMutableDictionaryRef top = mdict(), hdr = mdict();
    dset_s(hdr, "Version", "1.0.1");
    dset(top, "Header", hdr);
    dset(top, "Request", req);
    CFDataRef d = CFPropertyListCreateData(NULL, top, kCFPropertyListXMLFormat_v1_0, 0, NULL);
    CFRelease(top); CFRelease(hdr);
    return d;
}

static int gs_post(gsa_session *s, const char *step, CFDictionaryRef an, CFDictionaryRef req, CFDictionaryRef *resp) {
    char url[300];
    gsa_http_req rq = {0};
    gsa_http_resp rs;
    int r;
    snprintf(url, sizeof url, "%s/grandslam/GsService2", s->base);
    CFDataRef body = plist_body(req);
    if (!gsa_client_info_ok(an)) return GSA_ERR_ANISETTE;
    CFMutableDictionaryRef h = gs_headers(s, an);
    rq.method = "POST"; rq.url = url; rq.headers = h; rq.body = body;
    r = send(s, step, &rq, &rs);
    // busy: apple didn't look at the request, the same one goes through a moment later
    for (unsigned i = 0, d = g_retry; !r && i < 2 && (rs.status == 502 || rs.status == 503 || rs.status == 504); i++, d *= 2) {
        gsa_http_resp_free(&rs);
        sleep(d);
        r = send(s, step, &rq, &rs);
    }
    CFRelease(h); CFRelease(body);
    if (r) return r;
    *resp = gsa_parse_response(rs.body, &s->ec, s->em, sizeof s->em);
    if (!*resp) {
        // not a plist (rate limit page, 5xx, empty): keep the http status so the log says what came back
        snprintf(s->em, sizeof s->em, "http %d, %ld bytes", rs.status, rs.body ? (long)CFDataGetLength(rs.body) : 0L);
        gsa_http_resp_free(&rs);
        return GSA_ERR_PROTO;
    }
    gsa_http_resp_free(&rs);
    if (s->ec != 0) { CFRelease(*resp); *resp = NULL; return GSA_ERR_SERVER; }
    return GSA_OK;
}

static CFDataRef data_of(CFTypeRef v) {
    return (v && CFGetTypeID(v) == CFDataGetTypeID()) ? v : NULL;
}

CFDictionaryRef gsa_decrypt_spd(const uint8_t *K, size_t klen, CFDataRef spd) {
    uint8_t key[32], iv[32];
    size_t n = CFDataGetLength(spd), olen = 0;
    uint8_t *out = malloc(n + 16);
    CFDictionaryRef d = NULL;
    static const char hdr[] = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n";
    gsa_hmac_sha256(K, klen, "extra data key:", 15, key);
    gsa_hmac_sha256(K, klen, "extra data iv:", 14, iv);
    if (gsa_aes256_cbc_decrypt(key, iv, CFDataGetBytePtr(spd), n, out, &olen) == 0) {
        CFMutableDataRef x = CFDataCreateMutable(NULL, 0);
        // spd comes without the xml prolog
        if (olen < 5 || (memcmp(out, "<?xml", 5) && memcmp(out, "bplis", 5)))
            CFDataAppendBytes(x, (const UInt8 *)hdr, strlen(hdr));
        CFDataAppendBytes(x, out, olen);
        CFPropertyListRef pl = CFPropertyListCreateWithData(NULL, x, kCFPropertyListImmutable, NULL, NULL);
        CFRelease(x);
        if (pl && CFGetTypeID(pl) == CFDictionaryGetTypeID()) d = pl;
        else if (pl) CFRelease(pl);
    }
    memset(key, 0, sizeof key);
    memset(out, 0, n + 16);
    free(out);
    return d;
}

int gsa_login(gsa_session *s, const char *password) {
    gsa_srp srp;
    uint8_t A[256], pk[32];
    size_t alen;
    char sp[16], c[1024];
    long iters = 0;
    int r;
    CFDictionaryRef an = NULL, resp = NULL;
    CFMutableDictionaryRef req = NULL;

    s->au[0] = 0;
    gsa_srp_init_apple(&srp);
    if (gsa_srp_start(&srp, NULL, 0) || gsa_srp_get_A(&srp, A, &alen)) { r = GSA_ERR; goto out; }

    // step 1: init
    if (!(an = get_anisette(s))) { r = GSA_ERR_ANISETTE; goto out; }
    req = mdict();
    CFDataRef Ad = CFDataCreate(NULL, A, alen);
    dset(req, "A2k", Ad); CFRelease(Ad);
    CFMutableDictionaryRef cpd = make_cpd(s, an);
    dset(req, "cpd", cpd); CFRelease(cpd);
    dset_s(req, "o", "init");
    CFStringRef ps[2] = {CFSTR("s2k"), CFSTR("s2k_fo")};
    CFArrayRef psa = CFArrayCreate(NULL, (const void **)ps, 2, &kCFTypeArrayCallBacks);
    dset(req, "ps", psa); CFRelease(psa);
    dset_s(req, "u", s->user);
    r = gs_post(s, "init", an, req, &resp);
    CFRelease(req); req = NULL;
    CFRelease(an); an = NULL;
    if (r) goto out;

    CFDataRef salt = data_of(dget(resp, "s")), B = data_of(dget(resp, "B"));
    CFNumberRef in = dget(resp, "i");
    if (!salt || !B || !in || cstr(dget(resp, "sp"), sp, sizeof sp) || cstr(dget(resp, "c"), c, sizeof c)) {
        r = GSA_ERR_PROTO; goto out;
    }
    CFNumberGetValue(in, kCFNumberLongType, &iters);
    if (iters <= 0 || iters > 10000000) { r = GSA_ERR_PROTO; goto out; }
    if (gsa_password_key(password, sp, CFDataGetBytePtr(salt), CFDataGetLength(salt), (unsigned)iters, pk)) {
        r = GSA_ERR_PROTO; goto out;
    }
    r = gsa_srp_process(&srp, s->user, pk, 32, CFDataGetBytePtr(salt), CFDataGetLength(salt),
                        CFDataGetBytePtr(B), CFDataGetLength(B));
    memset(pk, 0, sizeof pk);
    CFRelease(resp); resp = NULL;
    if (r) { r = GSA_ERR_PROTO; goto out; }

    // step 2: complete
    if (!(an = get_anisette(s))) { r = GSA_ERR_ANISETTE; goto out; }
    req = mdict();
    dset_s(req, "c", c);
    CFDataRef M1 = CFDataCreate(NULL, srp.M1, srp.hlen);
    dset(req, "M1", M1); CFRelease(M1);
    cpd = make_cpd(s, an);
    dset(req, "cpd", cpd); CFRelease(cpd);
    dset_s(req, "o", "complete");
    dset_s(req, "u", s->user);
    r = gs_post(s, "complete", an, req, &resp);
    CFRelease(req); req = NULL;
    CFRelease(an); an = NULL;
    if (r) goto out;

    CFDataRef M2 = data_of(dget(resp, "M2")), spd = data_of(dget(resp, "spd"));
    if (!M2 || !spd) { r = GSA_ERR_PROTO; goto out; }
    if (gsa_srp_verify_m2(&srp, CFDataGetBytePtr(M2), CFDataGetLength(M2))) { r = GSA_ERR_M2; goto out; }
    CFDictionaryRef d = gsa_decrypt_spd(srp.K, srp.hlen, spd);
    if (!d) { r = GSA_ERR_PROTO; goto out; }
    if (s->spd) CFRelease(s->spd);
    s->spd = d;

    CFDictionaryRef st = dget(resp, "Status");
    if (st && cstr(dget(st, "au"), s->au, sizeof s->au) == 0 && s->au[0]) {
        if (!strcmp(s->au, "trustedDeviceSecondaryAuth")) r = GSA_NEED_2FA_DEVICE;
        else if (!strcmp(s->au, "secondaryAuth")) r = GSA_NEED_2FA_SMS;
        else r = GSA_NEED_OTHER;
    } else {
        r = GSA_OK;
    }
out:
    if (an) CFRelease(an);
    if (req) CFRelease(req);
    if (resp) CFRelease(resp);
    gsa_srp_free(&srp);
    return r;
}

static int tfa_request(gsa_session *s, const char *step, const char *method, const char *path,
                       int sms, const char *code, CFDataRef body, gsa_http_resp *rs) {
    char url[300];
    gsa_http_req rq = {0};
    int r;
    if (!s->spd) return GSA_ERR;
    CFDictionaryRef an = get_anisette(s);
    if (!an) return GSA_ERR_ANISETTE;
    CFMutableDictionaryRef h = tfa_headers(s, an, sms);
    CFRelease(an);
    if (code) dset_s(h, "security-code", code);
    if (sms && s->cookie[0]) dset_s(h, "Cookie", s->cookie);
    snprintf(url, sizeof url, "%s%s", s->base, path);
    rq.method = method; rq.url = url; rq.headers = h; rq.body = body;
    r = send(s, step, &rq, rs);
    CFRelease(h);
    return r;
}

// http status + apple's own text for the log and the alert
static int http_result(gsa_session *s, gsa_http_resp *rs) {
    int ok = rs->status >= 200 && rs->status < 300;
    if (!ok) {
        char msg[160] = "";
        CFTypeRef j = rs->body ? gsa_json_parse((const char *)CFDataGetBytePtr(rs->body), CFDataGetLength(rs->body)) : NULL;
        if (j && CFGetTypeID(j) == CFDictionaryGetTypeID()) {
            CFTypeRef e = dget(j, "serviceErrors");
            if (!e) e = dget(j, "service_errors");
            if (e && CFGetTypeID(e) == CFArrayGetTypeID() && CFArrayGetCount(e) > 0) {
                CFTypeRef f = CFArrayGetValueAtIndex(e, 0);
                if (CFGetTypeID(f) == CFDictionaryGetTypeID()) cstr(dget(f, "message"), msg, sizeof msg);
            }
        }
        if (j) CFRelease(j);
        snprintf(s->em, sizeof s->em, "http %d, %ld bytes%s%s", rs->status, rs->body ? (long)CFDataGetLength(rs->body) : 0L, msg[0] ? ": " : "", msg);
    }
    gsa_http_resp_free(rs);
    return ok ? GSA_OK : GSA_ERR_HTTP;
}

int gsa_2fa_request_push(gsa_session *s) {
    gsa_http_resp rs;
    int r = tfa_request(s, "2fa-push", "GET", "/auth/verify/trusteddevice", 0, NULL, NULL, &rs);
    return r ? r : http_result(s, &rs);
}

int gsa_2fa_submit_code(gsa_session *s, const char *code) {
    gsa_http_resp rs;
    int r = tfa_request(s, "2fa-validate", "GET", "/grandslam/GsService2/validate", 0, code, NULL, &rs);
    if (r) return r;
    CFDictionaryRef d = gsa_parse_response(rs.body, &s->ec, s->em, sizeof s->em);
    gsa_http_resp_free(&rs);
    if (!d) return GSA_ERR_PROTO;
    CFRelease(d);
    return s->ec == 0 ? GSA_OK : GSA_ERR_SERVER;
}

int gsa_sms_phones(gsa_session *s, CFArrayRef *out) {
    gsa_http_resp rs;
    *out = NULL;
    int r = tfa_request(s, "sms-phones", "GET", "/auth", 1, NULL, NULL, &rs);
    if (r) return r;
    CFTypeRef j = rs.body ? gsa_json_parse((const char *)CFDataGetBytePtr(rs.body), CFDataGetLength(rs.body)) : NULL;
    gsa_http_resp_free(&rs);
    if (!j || CFGetTypeID(j) != CFDictionaryGetTypeID()) { if (j) CFRelease(j); return GSA_ERR_PROTO; }
    CFArrayRef a = dget(j, "trustedPhoneNumbers");
    if (a && CFGetTypeID(a) == CFArrayGetTypeID()) *out = CFRetain(a);
    CFRelease(j);
    return *out ? GSA_OK : GSA_ERR_PROTO;
}

static CFDataRef sms_body(int phone_id, const char *code) {
    CFMutableDictionaryRef b = mdict(), ph = mdict();
    CFNumberRef id = CFNumberCreate(NULL, kCFNumberIntType, &phone_id);
    dset(ph, "id", id); CFRelease(id);
    dset(b, "phoneNumber", ph); CFRelease(ph);
    dset_s(b, "mode", "sms");
    if (code) {
        CFMutableDictionaryRef sc = mdict();
        dset_s(sc, "code", code);
        dset(b, "securityCode", sc); CFRelease(sc);
    }
    CFDataRef d = gsa_json_write(b);
    CFRelease(b);
    return d;
}

int gsa_sms_request(gsa_session *s, int phone_id) {
    gsa_http_resp rs;
    CFDataRef b = sms_body(phone_id, NULL);
    int r = tfa_request(s, "sms-send", "PUT", "/auth/verify/phone/", 1, NULL, b, &rs);
    CFRelease(b);
    return r ? r : http_result(s, &rs);
}

static int phone_id_of(CFTypeRef d) {
    CFTypeRef v = d && CFGetTypeID(d) == CFDictionaryGetTypeID() ? dget(d, "id") : NULL;
    int id = 0;
    char b[16];
    if (v && CFGetTypeID(v) == CFNumberGetTypeID()) CFNumberGetValue(v, kCFNumberIntType, &id);
    else if (cstr(v, b, sizeof b) == 0) id = atoi(b);
    return id;
}

// the number apple wants to use, wherever it sits in the answer
static int find_phone(CFTypeRef o, int depth) {
    int id = 0;
    if (!o || depth > 6) return 0;
    if (CFGetTypeID(o) == CFArrayGetTypeID()) {
        for (CFIndex i = 0; i < CFArrayGetCount(o) && !id; i++) id = find_phone(CFArrayGetValueAtIndex(o, i), depth + 1);
    } else if (CFGetTypeID(o) == CFDictionaryGetTypeID()) {
        if ((id = phone_id_of(dget(o, "trustedPhoneNumber")))) return id;
        CFTypeRef a = dget(o, "trustedPhoneNumbers");
        if (a && CFGetTypeID(a) == CFArrayGetTypeID() && CFArrayGetCount(a) > 0 && (id = phone_id_of(CFArrayGetValueAtIndex(a, 0)))) return id;
        CFIndex n = CFDictionaryGetCount(o);
        const void **v = malloc(sizeof(void *) * (n ? n : 1));
        CFDictionaryGetKeysAndValues(o, NULL, v);
        for (CFIndex i = 0; i < n && !id; i++) id = find_phone(v[i], depth + 1);
        free(v);
    }
    return id;
}

// /auth answers with a web page, its state is json in <script class="boot_args">. some clients get plain json
int gsa_parse_auth_page(const char *p, size_t n) {
    char *t = malloc(n + 1), *b, *e;
    memcpy(t, p, n); t[n] = 0;
    b = strstr(t, "boot_args");
    if (b && (b = strchr(b, '>')) && (e = strstr(b, "</script>"))) { b++; *e = 0; }
    else b = t;
    CFTypeRef j = gsa_json_parse(b, strlen(b));
    int id = j ? find_phone(j, 0) : 0;
    if (j) CFRelease(j);
    free(t);
    return id;
}

static void keep_cookie(gsa_session *s, CFDictionaryRef headers) {
    char c[4096];
    s->cookie[0] = 0;
    if (cstr(dget(headers, "set-cookie"), c, sizeof c)) return;
    for (char *p = c; (p = strstr(p, "aa=")); p += 3) {
        if (p != c && p[-1] != ' ' && p[-1] != ',' && p[-1] != ';') continue;
        size_t n = strcspn(p, ";, ");
        if (n > 3 && n < sizeof s->cookie) { memcpy(s->cookie, p, n); s->cookie[n] = 0; }
        return;
    }
}

int gsa_sms_start(gsa_session *s, int *phone_id) {
    gsa_http_resp rs;
    *phone_id = 0;
    int r = tfa_request(s, "sms-page", "GET", "/auth", 0, NULL, NULL, &rs);
    if (r) return r;
    if (rs.status >= 200 && rs.status < 300) {
        keep_cookie(s, rs.headers);
        if (rs.body) *phone_id = gsa_parse_auth_page((const char *)CFDataGetBytePtr(rs.body), CFDataGetLength(rs.body));
    }
    gsa_http_resp_free(&rs);
    if (!*phone_id) *phone_id = 1;  // most accounts have one number
    CFDataRef b = sms_body(*phone_id, NULL);
    r = tfa_request(s, "sms-put", "POST", "/auth/verify/phone/put?referrer=/auth", 1, NULL, b, &rs);
    CFRelease(b);
    if (!r) r = http_result(s, &rs);
    // the older call, in case the web one is refused
    return r == GSA_ERR_HTTP ? gsa_sms_request(s, *phone_id) : r;
}

int gsa_sms_submit(gsa_session *s, int phone_id, const char *code) {
    gsa_http_resp rs;
    CFDataRef b = sms_body(phone_id, code);
    int r = tfa_request(s, "sms-verify", "POST", "/auth/verify/phone/securitycode?referrer=/auth", 1, NULL, b, &rs);
    CFRelease(b);
    return r ? r : http_result(s, &rs);
}

CFDataRef gsa_apptoken_checksum(CFDataRef sk, CFStringRef adsid, const char *app) {
    char a[256], buf[600];
    uint8_t mac[32];
    if (cstr(adsid, a, sizeof a)) return NULL;
    snprintf(buf, sizeof buf, "apptokens%s%s", a, app);
    gsa_hmac_sha256(CFDataGetBytePtr(sk), CFDataGetLength(sk), buf, strlen(buf), mac);
    return CFDataCreate(NULL, mac, 32);
}

CFDictionaryRef gsa_decrypt_et(CFDataRef sk, CFDataRef et) {
    const uint8_t *p = CFDataGetBytePtr(et);
    size_t n = CFDataGetLength(et);
    CFDictionaryRef d = NULL;
    // "XYZ" | iv(16) | ct | tag(16), aad = "XYZ"
    if (n < 3 + 16 + 16 || memcmp(p, "XYZ", 3) || CFDataGetLength(sk) != 32) return NULL;
    size_t ctlen = n - 35;
    uint8_t *out = malloc(ctlen + 1);
    if (gsa_aes256_gcm_decrypt(CFDataGetBytePtr(sk), p + 3, 16, p, 3, p + 19, ctlen, p + n - 16, out) == 0) {
        CFDataRef x = CFDataCreate(NULL, out, ctlen);
        CFPropertyListRef pl = CFPropertyListCreateWithData(NULL, x, kCFPropertyListImmutable, NULL, NULL);
        CFRelease(x);
        if (pl && CFGetTypeID(pl) == CFDictionaryGetTypeID()) d = pl;
        else if (pl) CFRelease(pl);
    }
    memset(out, 0, ctlen);
    free(out);
    return d;
}

int gsa_app_token(gsa_session *s, const char *app, CFStringRef *token) {
    CFDataRef sk = data_of(dget(s->spd, "sk")), c = data_of(dget(s->spd, "c"));
    CFStringRef adsid = gsa_adsid(s), idms = gsa_idms_token(s);
    CFDictionaryRef an, resp = NULL;
    int r;
    *token = NULL;
    if (!sk || !c || !adsid || !idms) return GSA_ERR;
    if (!(an = get_anisette(s))) return GSA_ERR_ANISETTE;
    CFMutableDictionaryRef req = mdict();
    CFStringRef as = S(app);
    CFArrayRef apps = CFArrayCreate(NULL, (const void **)&as, 1, &kCFTypeArrayCallBacks);
    dset(req, "app", apps); CFRelease(apps);
    dset(req, "c", c);
    CFDataRef ck = gsa_apptoken_checksum(sk, adsid, app);
    dset(req, "checksum", ck); CFRelease(ck);
    CFMutableDictionaryRef cpd = make_cpd(s, an);
    dset(req, "cpd", cpd); CFRelease(cpd);
    dset_s(req, "o", "apptokens");
    dset(req, "t", idms);
    dset(req, "u", adsid);
    r = gs_post(s, "apptokens", an, req, &resp);
    CFRelease(req); CFRelease(an);
    if (r) { CFRelease(as); return r; }
    CFDataRef et = data_of(dget(resp, "et"));
    CFDictionaryRef d = et ? gsa_decrypt_et(sk, et) : NULL;
    CFRelease(resp);
    if (!d) { CFRelease(as); return GSA_ERR_PROTO; }
    CFDictionaryRef t = dget(d, "t");
    CFDictionaryRef one = t ? CFDictionaryGetValue(t, as) : NULL;
    CFStringRef tok = one ? dget(one, "token") : NULL;
    if (tok) *token = CFRetain(tok);
    CFRelease(d);
    CFRelease(as);
    return *token ? GSA_OK : GSA_ERR_PROTO;
}

int gsa_split_appended_code(const char *typed, char **pw, char **code) {
    size_t n = strlen(typed);
    *pw = NULL; *code = NULL;
    if (n <= 6) return 0;
    for (size_t i = n - 6; i < n; i++)
        if (!isdigit((unsigned char)typed[i])) return 0;
    *pw = strndup(typed, n - 6);
    *code = strdup(typed + n - 6);
    return 1;
}

// --- anisette from url ---

// json object of anisette headers -> +1 dict of strings, NULL if it lacks the two MD fields
static CFDictionaryRef an_from_json(CFTypeRef j) {
    if (!j || CFGetTypeID(j) != CFDictionaryGetTypeID()) return NULL;
    CFMutableDictionaryRef out = mdict();
    CFIndex n = CFDictionaryGetCount(j);
    const void **k = malloc(sizeof(void *) * (n ? n : 1)), **v = malloc(sizeof(void *) * (n ? n : 1));
    CFDictionaryGetKeysAndValues(j, k, v);
    for (CFIndex i = 0; i < n; i++) {
        // everything as strings, some servers send numbers
        if (CFGetTypeID(v[i]) == CFStringGetTypeID()) {
            // serial number 0 (our service, others too): since 1.1.2027 apple answers that with -20970. none at all is fine
            char z[40];
            if (CFStringCompare(k[i], CFSTR("X-Apple-I-SRL-NO"), kCFCompareCaseInsensitive) == 0 && !cstr(v[i], z, sizeof z) && !z[strspn(z, "0")]) continue;
            CFDictionarySetValue(out, k[i], v[i]);
        } else if (CFGetTypeID(v[i]) == CFNumberGetTypeID()) {
            long long l;
            CFNumberGetValue(v[i], kCFNumberLongLongType, &l);
            CFStringRef sv = CFStringCreateWithFormat(NULL, NULL, CFSTR("%lld"), l);
            CFDictionarySetValue(out, k[i], sv);
            CFRelease(sv);
        }
    }
    free(k); free(v);
    if (!an_get_ci(out, "X-Apple-I-MD") || !an_get_ci(out, "X-Apple-I-MD-M")) {
        CFRelease(out);
        return NULL;
    }
    return out;
}

// one call to the anisette service. returns +1 parsed json (or NULL), status in *code
static CFTypeRef an_call(gsa_anisette_url *a, const char *method, const char *path, CFTypeRef body, int *code) {
    char url[700];
    size_t n = strlen(a->url);
    while (n && a->url[n - 1] == '/') n--;
    snprintf(url, sizeof url, "%.*s%s", (int)n, a->url, path);
    gsa_http_req rq = {0};
    gsa_http_resp rs;
    CFMutableDictionaryRef h = NULL;
    rq.method = method;
    rq.url = url;
    if (body || a->client) {
        h = mdict();
        rq.headers = h;
    }
    if (body) {
        rq.body = gsa_json_write(body);
        dset_s(h, "Content-Type", "application/json");
    }
    if (a->client) {
        char cv[16];
        snprintf(cv, sizeof cv, "%d", a->client);
        dset_s(h, "X-AIF-Client", cv);
    }
    *code = 0;
    int r = (a->transport ? a->transport : gsa_http_send)(a->tctx, &rq, &rs);
    if (rq.body) CFRelease(rq.body);
    if (h) CFRelease(h);
    if (r) return NULL;
    *code = rs.status;
    CFTypeRef j = rs.body ? gsa_json_parse((const char *)CFDataGetBytePtr(rs.body), CFDataGetLength(rs.body)) : NULL;
    gsa_http_resp_free(&rs);
    return j;
}

// relays one request the service built to apple. only the two provisioning endpoints are allowed.
// returns +1 {"status": n, "response": b64} for the service, NULL on failure
static CFDictionaryRef an_relay(gsa_anisette_url *a, CFDictionaryRef req) {
    char url[512], method[8];
    if (cstr(dget(req, "url"), url, sizeof url) || cstr(dget(req, "method"), method, sizeof method)) return NULL; // cstr: 0 = ok
    if (strncmp(url, "https://gsa.apple.com/grandslam/MidService/", 43) || strcmp(method, "POST")) return NULL;
    CFTypeRef hd = dget(req, "headers"), bd = dget(req, "body");
    if (!hd || CFGetTypeID(hd) != CFDictionaryGetTypeID() || !bd || CFGetTypeID(bd) != CFStringGetTypeID()) return NULL;
    char *b64 = malloc(CFStringGetLength(bd) + 1);
    CFStringGetCString(bd, b64, CFStringGetLength(bd) + 1, kCFStringEncodingASCII);
    size_t bn = 0;
    uint8_t *raw = gsa_b64_decode(b64, &bn);
    free(b64);
    if (!raw) return NULL;
    gsa_http_req rq = {0};
    gsa_http_resp rs;
    rq.method = "POST";
    rq.url = url;
    rq.headers = hd;
    rq.body = CFDataCreate(NULL, raw, bn);
    free(raw);
    // always the built-in transport: this goes straight to apple, not through the service
    int r = gsa_http_send(NULL, &rq, &rs);
    CFRelease(rq.body);
    if (r) return NULL;
    CFMutableDictionaryRef out = mdict();
    int st = rs.status;
    CFNumberRef sn = CFNumberCreate(NULL, kCFNumberIntType, &st);
    CFDictionarySetValue(out, CFSTR("status"), sn);
    CFRelease(sn);
    char *e = gsa_b64_encode(rs.body ? CFDataGetBytePtr(rs.body) : (const uint8_t *)"", rs.body ? CFDataGetLength(rs.body) : 0);
    dset_s(out, "response", e);
    free(e);
    gsa_http_resp_free(&rs);
    return out;
}

static CFDictionaryRef an_device(gsa_anisette_url *a) {
    char path[80];
    int code;
    snprintf(path, sizeof path, "/v1/anisette/%s", a->device);
    CFTypeRef j = an_call(a, "GET", path, NULL, &code);
    a->last_status = code;
    if (code == 200) {
        CFDictionaryRef out = an_from_json(j);
        if (j) CFRelease(j);
        return out;
    }
    if (j) CFRelease(j);
    if (code != 404) return NULL;

    // no identity yet: provision it, apple only sees this device
    snprintf(path, sizeof path, "/v1/provision/%s", a->device);
    CFTypeRef msg = mdict();
    CFDictionaryRef out = NULL;
    for (int step = 0; step < 4 && msg; step++) {
        j = an_call(a, "POST", path, msg, &code);
        CFRelease(msg);
        msg = NULL;
        a->last_status = code;
        if (code != 200 || !j || CFGetTypeID(j) != CFDictionaryGetTypeID()) break;
        CFTypeRef done = dget(j, "done");
        if (done && CFGetTypeID(done) == CFBooleanGetTypeID() && CFBooleanGetValue(done)) {
            out = an_from_json(dget(j, "anisette"));
            break;
        }
        CFTypeRef req = dget(j, "request");
        if (req && CFGetTypeID(req) == CFDictionaryGetTypeID()) msg = an_relay(a, req);
        CFRelease(j);
        j = NULL;
    }
    if (j) CFRelease(j);
    if (msg) CFRelease(msg);
    return out;
}

CFDictionaryRef gsa_anisette_from_url(void *ctx) {
    gsa_anisette_url *a = ctx;
    if (a->device[0]) return an_device(a);
    int code;
    CFTypeRef j = an_call(a, "GET", "", NULL, &code);
    a->last_status = code;
    CFDictionaryRef out = code == 200 ? an_from_json(j) : NULL;
    if (j) CFRelease(j);
    return out;
}
