// Copyright (c) 2026 aronsz26 / Classic Project. All rights reserved.
// Source available, see LICENSE: read only, no copying or changing without permission.
// login-test: walks through the apple id login step by step.
// without --live nothing goes to apple: it stops right before the first request.
//   login-test                         dry run (anisette + build the first gsa request, then stop)
//   login-test --mock http://127.0.0.1:8899   whole flow against tests/mock_gsa.py
//   login-test --live [--delegates] [--ios6-delegates]   real thing, asks before every request
#include <ctype.h>
#include <readpassphrase.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#include "gsa.h"
#include "gsa_crypto.h"

static struct {
    int live, mock, delegates, ios6_delegates, yes, anisette_only, probe;
    const char *anisette, *user, *base, *setup_base, *code, *ua, *device;
    char mock_anisette[300];
} o = {
    .anisette = "http://127.0.0.1:6969/",
    .base = "https://gsa.apple.com",
    .setup_base = "https://setup.icloud.com",
};

static int step_no;

static void step(const char *t) {
    printf("\n== Schritt %d: %s\n", ++step_no, t);
}

static int sensitive(const char *k) {
    static const char *keys[] = {"X-Apple-I-MD", "X-Apple-I-MD-M", "X-Apple-I-MD-LU", "X-Mme-Device-Id",
                                 "X-Apple-Identity-Token", "Authorization", "security-code", "password",
                                 "t", "M1", "A2k", "c", "checksum", "GsIdmsToken", "sk", NULL};
    for (int i = 0; keys[i]; i++)
        if (!strcasecmp(k, keys[i])) return 1;
    return 0;
}

static void pr_val(CFTypeRef v, int depth, int redact);

static void pr_kv(const void *k, const void *v, void *ctx) {
    int depth = *(int *)ctx;
    char ks[256] = "?";
    CFStringGetCString(k, ks, sizeof ks, kCFStringEncodingUTF8);
    printf("%*s%s: ", depth * 2, "", ks);
    pr_val(v, depth, sensitive(ks));
}

static void pr_val(CFTypeRef v, int depth, int redact) {
    CFTypeID t = CFGetTypeID(v);
    if (t == CFDictionaryGetTypeID()) {
        int d = depth + 1;
        printf("{\n");
        CFDictionaryApplyFunction(v, pr_kv, &d);
        printf("%*s}\n", depth * 2, "");
    } else if (t == CFArrayGetTypeID()) {
        printf("[");
        for (CFIndex i = 0; i < CFArrayGetCount(v); i++) {
            CFTypeRef e = CFArrayGetValueAtIndex(v, i);
            if (CFGetTypeID(e) == CFStringGetTypeID()) {
                char b[256];
                CFStringGetCString(e, b, sizeof b, kCFStringEncodingUTF8);
                printf("%s%s", i ? ", " : "", b);
            } else {
                printf("%s…", i ? ", " : "");
            }
        }
        printf("]\n");
    } else if (t == CFDataGetTypeID()) {
        printf("<%ld bytes>\n", (long)CFDataGetLength(v));
    } else if (t == CFStringGetTypeID()) {
        char b[1024] = "";
        CFStringGetCString(v, b, sizeof b, kCFStringEncodingUTF8);
        if (redact) printf("<%zu Zeichen, ausgeblendet>\n", strlen(b));
        else printf("%s\n", b);
    } else if (t == CFBooleanGetTypeID()) {
        printf("%s\n", CFBooleanGetValue(v) ? "true" : "false");
    } else if (t == CFNumberGetTypeID()) {
        long long n = 0;
        CFNumberGetValue(v, kCFNumberLongLongType, &n);
        printf("%lld\n", n);
    } else {
        printf("?\n");
    }
}

static void print_req(const gsa_http_req *rq) {
    printf("   %s %s\n", rq->method, rq->url);
    if (rq->headers) {
        int d = 2;
        CFDictionaryApplyFunction(rq->headers, pr_kv, &d);
    }
    if (rq->body) {
        CFPropertyListRef pl = CFPropertyListCreateWithData(NULL, rq->body, 0, NULL, NULL);
        printf("    body (%ld bytes):", (long)CFDataGetLength(rq->body));
        if (pl) { pr_val(pl, 2, 0); CFRelease(pl); }
        else printf(" %.*s\n", (int)CFDataGetLength(rq->body) > 300 ? 300 : (int)CFDataGetLength(rq->body), CFDataGetBytePtr(rq->body));
    }
}

static int ask_yes(const char *q) {
    char b[16];
    if (o.yes) return 1;
    printf("%s [j/N] ", q);
    fflush(stdout);
    if (!fgets(b, sizeof b, stdin)) return 0;
    return b[0] == 'j' || b[0] == 'J' || b[0] == 'y' || b[0] == 'Y';
}

// called by the library before every request
static int trace(void *ctx, const char *name, const gsa_http_req *rq) {
    if (o.probe) return strcmp(name, "init") != 0;  // the password step never goes out
    printf("-- Anfrage \"%s\"\n", name);
    print_req(rq);
    if (gsa_http_is_apple_host(rq->url)) {
        if (!o.live) {
            printf("\nSTOP: Das wäre der erste Kontakt mit Apple (%s).\n"
                   "Ohne --live wird nichts gesendet. Ende.\n", rq->url);
            return 1;
        }
        if (!ask_yes("Diese Anfrage wirklich an Apple senden?")) {
            printf("abgebrochen, nichts gesendet.\n");
            return 1;
        }
    }
    return 0;
}

static CFDictionaryRef anisette_cb(void *ctx) {
    CFDictionaryRef a = gsa_anisette_from_url(ctx);
    if (!a) fprintf(stderr, "   keine Anisette-Daten von %s\n", ((gsa_anisette_url *)ctx)->url);
    return a;
}

static void show_anisette(gsa_anisette_url *au) {
    step("Anisette-Daten holen");
    printf("   Server: %s\n", au->url);
    CFDictionaryRef a = gsa_anisette_from_url(au);
    if (!a) {
        printf("   FEHLER: keine brauchbaren Daten (Server aus? Provisionierung kaputt?)\n");
        return;
    }
    int d = 2;
    CFDictionaryApplyFunction(a, pr_kv, &d);
    CFStringRef ci = CFDictionaryGetValue(a, CFSTR("X-MMe-Client-Info"));
    char cis[512] = "";
    if (ci) CFStringGetCString(ci, cis, sizeof cis, kCFStringEncodingUTF8);
    if (!gsa_client_info_ok(a))
        printf("   WARNUNG: Client-Info fehlt oder nennt Xcode -> Apple verwirft das (503).\n");
    else if (strstr(cis, "macOS") && !o.mock)
        printf("   Hinweis: Mac-Kennung. Stammt die Anisette aus der Android-CoreADI (anisette-v3-server),\n"
               "   antwortet Apple seit Okt. 2026 mit -80045.\n");
    CFRelease(a);
}

static char *prompt_line(const char *q) {
    char b[256];
    printf("%s", q);
    fflush(stdout);
    if (!fgets(b, sizeof b, stdin)) return NULL;
    b[strcspn(b, "\r\n")] = 0;
    return strdup(b);
}

static char *prompt_secret(const char *q) {
    char b[256];
    if (!readpassphrase(q, b, sizeof b, RPP_REQUIRE_TTY)) return NULL;
    char *r = strdup(b);
    memset(b, 0, sizeof b);
    return r;
}

static void show_spd(gsa_session *s) {
    CFDictionaryRef spd = gsa_spd(s);
    if (!spd) return;
    CFStringRef dsid = gsa_dsid(s);
    char b[128] = "-";
    if (dsid) { CFStringGetCString(dsid, b, sizeof b, kCFStringEncodingUTF8); CFRelease(dsid); }
    printf("   dsid: %s\n", b);
    printf("   adsid: %s\n", gsa_adsid(s) ? "da" : "fehlt");
    CFDictionaryRef t = CFDictionaryGetValue(spd, CFSTR("t"));
    if (t) {
        CFIndex n = CFDictionaryGetCount(t);
        const void **k = malloc(sizeof(void *) * n), **v = malloc(sizeof(void *) * n);
        CFDictionaryGetKeysAndValues(t, k, v);
        printf("   Tokens im spd:\n");
        for (CFIndex i = 0; i < n; i++) {
            char ks[128];
            long long dur = -1;
            CFStringGetCString(k[i], ks, sizeof ks, kCFStringEncodingUTF8);
            CFNumberRef du = CFGetTypeID(v[i]) == CFDictionaryGetTypeID() ? CFDictionaryGetValue(v[i], CFSTR("duration")) : NULL;
            if (du) CFNumberGetValue(du, kCFNumberLongLongType, &dur);
            printf("     %s (Dauer %lld s, Wert ausgeblendet)\n", ks, dur);
        }
        free(k); free(v);
    } else {
        printf("   noch keine Tokens (2FA offen)\n");
    }
}

static int do_2fa(gsa_session *s, int r) {
    char *code = NULL;
    if (r == GSA_NEED_2FA_DEVICE) {
        step("2FA über vertrauenswürdiges Gerät");
        if (o.code) code = strdup(o.code);
        else if (o.live && ask_yes("Hast du schon einen Code (Einstellungen > Passwort & Sicherheit > Code erhalten)?")) code = prompt_line("Code: ");
        if (!code) {
            r = gsa_2fa_request_push(s);
            printf("   Push angefordert: %s\n", gsa_strerror(r));
            if (r) return r;
            code = o.mock ? strdup("123456") : prompt_line("Code vom Gerät: ");
        }
        if (!code) return GSA_ERR;
        r = gsa_2fa_submit_code(s, code);
    } else if (r == GSA_NEED_2FA_SMS) {
        step("2FA per SMS");
        int id = 1;
        r = gsa_sms_start(s, &id);
        printf("   SMS angefordert an Nummer %d: %s\n", id, gsa_strerror(r));
        if (r) return r;
        code = o.code ? strdup(o.code) : o.mock ? strdup("123456") : prompt_line("SMS-Code: ");
        if (!code) return GSA_ERR;
        r = gsa_sms_submit(s, id, code);
    }
    if (code) { memset(code, 0, strlen(code)); free(code); }
    printf("   Code geprüft: %s", gsa_strerror(r));
    if (r == GSA_ERR_SERVER) printf(" (ec %ld %s)", gsa_last_ec(s), gsa_last_em(s));
    printf("\n");
    return r;
}

// loginDelegates with the PET as password, the way current iOS/macOS does it
static void do_delegates(gsa_session *s, gsa_anisette_url *au, int ios6) {
    step(ios6 ? "loginDelegates mit den iOS-6-Delegates (facetime, madrid, gamecenter, mobileme)"
              : "loginDelegates (mobileme, gamecenter, private.ids)");
    CFStringRef pet = gsa_pet(s);
    if (!pet) { printf("   kein PET, übersprungen\n"); return; }
    CFDictionaryRef an = gsa_anisette_from_url(au);
    if (!an) { printf("   keine Anisette\n"); return; }
    char user[256], petc[2048], url[300];
    snprintf(user, sizeof user, "%s", o.user);
    CFStringGetCString(pet, petc, sizeof petc, kCFStringEncodingUTF8);

    CFMutableDictionaryRef body = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFMutableDictionaryRef dl = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFDictionaryRef empty = CFDictionaryCreate(NULL, NULL, NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    if (ios6) {
        CFDictionarySetValue(dl, CFSTR("com.apple.facetime"), empty);
        CFDictionarySetValue(dl, CFSTR("com.apple.madrid"), empty);
    } else {
        const void *k = CFSTR("protocol-version"), *v = CFSTR("4");
        CFDictionaryRef ids = CFDictionaryCreate(NULL, &k, &v, 1, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
        CFDictionarySetValue(dl, CFSTR("com.apple.private.ids"), ids);
        CFRelease(ids);
    }
    CFDictionarySetValue(dl, CFSTR("com.apple.gamecenter"), empty);
    CFDictionarySetValue(dl, CFSTR("com.apple.mobileme"), empty);
    CFStringRef us = CFStringCreateWithCString(NULL, user, kCFStringEncodingUTF8);
    CFDictionarySetValue(body, CFSTR("apple-id"), us);
    CFDictionarySetValue(body, CFSTR("password"), pet);
    CFDictionarySetValue(body, CFSTR("delegates"), dl);
    CFUUIDRef u = CFUUIDCreate(NULL);
    CFStringRef cid = CFUUIDCreateString(NULL, u);
    CFDictionarySetValue(body, CFSTR("client-id"), cid);
    CFRelease(u); CFRelease(cid); CFRelease(empty); CFRelease(dl);
    CFDataRef bd = CFPropertyListCreateData(NULL, body, kCFPropertyListXMLFormat_v1_0, 0, NULL);
    CFRelease(body);

    CFMutableDictionaryRef h = CFDictionaryCreateMutableCopy(NULL, 0, an);
    CFRelease(an);
    char basic[2400];
    snprintf(basic, sizeof basic, "%s:%s", user, petc);
    char *b64 = gsa_b64_encode(basic, strlen(basic));
    memset(basic, 0, sizeof basic);
    memset(petc, 0, sizeof petc);
    CFStringRef auth = CFStringCreateWithFormat(NULL, NULL, CFSTR("Basic %s"), b64);
    free(b64);
    CFDictionarySetValue(h, CFSTR("Authorization"), auth);
    CFDictionarySetValue(h, CFSTR("Content-Type"), CFSTR("text/plist"));
    CFStringRef ads = gsa_adsid(s);
    if (ads) CFDictionarySetValue(h, CFSTR("X-Apple-ADSID"), ads);
    CFRelease(auth); CFRelease(us);

    snprintf(url, sizeof url, "%s/setup/iosbuddy/loginDelegates", o.setup_base);
    gsa_http_req rq = {"POST", url, h, bd};
    gsa_http_resp rs = {0};
    if (trace(NULL, "loginDelegates", &rq) == 0 && gsa_http_send(NULL, &rq, &rs) == 0) {
        printf("   HTTP %d\n", rs.status);
        CFPropertyListRef pl = rs.body ? CFPropertyListCreateWithData(NULL, rs.body, 0, NULL, NULL) : NULL;
        if (pl && CFGetTypeID(pl) == CFDictionaryGetTypeID()) {
            CFNumberRef st = CFDictionaryGetValue(pl, CFSTR("status"));
            long long sv = -1;
            if (st) CFNumberGetValue(st, kCFNumberLongLongType, &sv);
            printf("   status %lld\n", sv);
            CFStringRef tm = CFDictionaryGetValue(pl, CFSTR("status-message"));
            if (tm && CFGetTypeID(tm) == CFStringGetTypeID()) {
                char mb[512];
                CFStringGetCString(tm, mb, sizeof mb, kCFStringEncodingUTF8);
                printf("   status-message: %s\n", mb);
            }
            CFDictionaryRef del = CFDictionaryGetValue(pl, CFSTR("delegates"));
            if (del) {
                CFIndex n = CFDictionaryGetCount(del);
                const void **k = malloc(sizeof(void *) * n), **v = malloc(sizeof(void *) * n);
                CFDictionaryGetKeysAndValues(del, k, v);
                for (CFIndex i = 0; i < n; i++) {
                    char ks[128];
                    long long ds = -1;
                    CFStringGetCString(k[i], ks, sizeof ks, kCFStringEncodingUTF8);
                    int isd = CFGetTypeID(v[i]) == CFDictionaryGetTypeID();
                    CFNumberRef dsn = isd ? CFDictionaryGetValue(v[i], CFSTR("status")) : NULL;
                    if (dsn) CFNumberGetValue(dsn, kCFNumberLongLongType, &ds);
                    printf("   delegate %s: status %lld\n", ks, ds);
                    // message + field names only, never token values
                    CFStringRef msg = isd ? CFDictionaryGetValue(v[i], CFSTR("status-message")) : NULL;
                    if (msg && CFGetTypeID(msg) == CFStringGetTypeID()) {
                        char mb[512];
                        CFStringGetCString(msg, mb, sizeof mb, kCFStringEncodingUTF8);
                        printf("     status-message: %s\n", mb);
                    }
                    CFDictionaryRef sd = isd ? CFDictionaryGetValue(v[i], CFSTR("service-data")) : NULL;
                    if (sd && CFGetTypeID(sd) == CFDictionaryGetTypeID()) {
                        CFIndex sn = CFDictionaryGetCount(sd);
                        const void **sk = malloc(sizeof(void *) * sn);
                        CFDictionaryGetKeysAndValues(sd, sk, NULL);
                        printf("     service-data:");
                        for (CFIndex j = 0; j < sn; j++) {
                            char kb[128];
                            CFStringGetCString(sk[j], kb, sizeof kb, kCFStringEncodingUTF8);
                            printf(" %s", kb);
                        }
                        printf("\n");
                        free(sk);
                    }
                }
                free(k); free(v);
            }
        }
        if (pl) CFRelease(pl);
        gsa_http_resp_free(&rs);
    }
    CFRelease(h); CFRelease(bd);
}

// which client details does apple want? only the first step (apple id + srp number), no password, no push to anybody.
static int probe(gsa_anisette_url *au) {
    static const char *v[][4] = {
        {"kein Name, ohne Seriennummer (3.1-17 mit neuem Dienst)", "", "", ""},
        {"iCloud, Seriennummer 0 (3.1-35)", "iCloud", "com.apple.iCloud", "0"},
        {"iCloud, ohne Seriennummer", "iCloud", "com.apple.iCloud", ""},
        {"eigener Name, Seriennummer 0", "AppleIDFix", "com.aronsz26.appleidfix", "0"},
        {"eigener Name, ohne Seriennummer", "AppleIDFix", "com.aronsz26.appleidfix", ""},
    };
    for (size_t i = 0; i < sizeof v / sizeof *v && (int)i < o.probe; i++) {
        gsa_session *s = gsa_session_create(o.user);
        gsa_session_set_base(s, o.base);
        gsa_session_set_anisette(s, anisette_cb, au);
        gsa_session_set_trace(s, trace, NULL);
        gsa_session_set_client(s, v[i][1], v[i][2], v[i][3]);
        int r = gsa_login(s, "x");
        if (r == GSA_ERR_STOPPED) printf("%zu. %s: ANGENOMMEN (vor dem Passwort gestoppt)\n", i + 1, v[i][0]);
        else printf("%zu. %s: %s, ec %ld %s\n", i + 1, v[i][0], gsa_strerror(r), gsa_last_ec(s), gsa_last_em(s));
        gsa_session_free(s);
        sleep(4);
    }
    return 0;
}

static void usage(void) {
    printf("login-test [--anisette URL] [--device HEX32] [--anisette-only] [--user EMAIL] [--mock URL] [--live] [--delegates] [--ios6-delegates]\n"
           "           [--code 123456] [--ua STRING] [--yes]\n"
           "ohne --live: hält vor der ersten Anfrage an Apple an, fragt kein Passwort ab.\n");
}

int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        const char *nx = i + 1 < argc ? argv[i + 1] : NULL;
        if (!strcmp(a, "--live")) o.live = 1;
        else if (!strcmp(a, "--delegates")) o.delegates = 1;
        else if (!strcmp(a, "--ios6-delegates")) o.ios6_delegates = 1;
        else if (!strcmp(a, "--yes")) o.yes = 1;
        else if (!strcmp(a, "--probe") && nx) { o.probe = atoi(nx); i++; }  // how many of them
        else if (!strcmp(a, "--anisette") && nx) { o.anisette = nx; i++; }
        else if (!strcmp(a, "--device") && nx) { o.device = nx; i++; }
        else if (!strcmp(a, "--anisette-only")) o.anisette_only = 1;
        else if (!strcmp(a, "--user") && nx) { o.user = nx; i++; }
        else if (!strcmp(a, "--code") && nx) { o.code = nx; i++; }
        else if (!strcmp(a, "--ua") && nx) { o.ua = nx; i++; }
        else if (!strcmp(a, "--mock") && nx) { o.mock = 1; o.base = nx; o.setup_base = nx; i++; }
        else { usage(); return 2; }
    }
    if (o.live && o.mock) { printf("--live und --mock gehen nicht zusammen\n"); return 2; }
    if (o.yes && o.live) { printf("--yes nur mit --mock\n"); return 2; }

    printf("login-test: Modus %s\n", o.live ? "LIVE (fragt vor jeder Anfrage)" : o.mock ? "Mock (lokal)" : "Trockenlauf");
    gsa_http_allow_apple(o.live);

    gsa_anisette_url au;
    memset(&au, 0, sizeof au);
    if (o.mock) {
        snprintf(o.mock_anisette, sizeof o.mock_anisette, "%s/anisette", o.base);
        o.anisette = o.mock_anisette;
    }
    snprintf(au.url, sizeof au.url, "%s", o.anisette);
    if (o.device) {
        // per-device service; with --live the first call may provision (two requests to
        // gsa.apple.com, no apple id involved)
        snprintf(au.device, sizeof au.device, "%s", o.device);
        au.client = 10;  // AIF_CLIENT, our service turns older ones away
        printf("   Geraete-Kennung: %.6s... (Dienst pro Geraet)\n", o.device);
    }
    show_anisette(&au);
    if (o.device) printf("   letzter Status vom Dienst: %d\n", au.last_status);
    if (o.anisette_only) return 0;

    char *user = NULL, *pw = NULL;
    if (o.user) user = strdup(o.user);
    else if (o.mock) user = strdup("test@example.com");
    else if (o.live) user = prompt_line("Apple-ID (zweite Test-ID!): ");
    else user = strdup("nobody@example.invalid");
    if (!user || !*user) return 1;
    o.user = user;
    if (o.probe) return probe(&au);

    gsa_session *s = gsa_session_create(user);
    gsa_session_set_base(s, o.base);
    gsa_session_set_anisette(s, anisette_cb, &au);
    gsa_session_set_trace(s, trace, NULL);
    if (o.ua) gsa_session_set_user_agent(s, o.ua);

    if (o.mock) pw = strdup("correct horse");
    else if (o.live) pw = prompt_secret("Passwort (wird nicht gespeichert): ");
    else pw = strdup("unused"); // dry run stops before it would be used
    if (!pw) return 1;

    step("GSA-Anmeldung (SRP init/complete)");
    int r = gsa_login(s, pw);
    printf("   Ergebnis: %s", gsa_strerror(r));
    if (r == GSA_ERR_SERVER) printf(" (ec %ld: %s)", gsa_last_ec(s), gsa_last_em(s));
    printf("\n");
    if (r == GSA_ERR_STOPPED) goto out;
    if (r == GSA_NEED_2FA_DEVICE || r == GSA_NEED_2FA_SMS) {
        show_spd(s);
        if (do_2fa(s, r) != GSA_OK) goto out;
        step("GSA-Anmeldung nach 2FA");
        r = gsa_login(s, pw);
        printf("   Ergebnis: %s\n", gsa_strerror(r));
    }
    if (r == GSA_NEED_OTHER) printf("   au = %s (noch nicht unterstützt)\n", gsa_au(s));
    if (r != GSA_OK) goto out;
    show_spd(s);
    printf("   PET: %s\n", gsa_pet(s) ? "da" : "fehlt");

    if (o.mock) {
        step("App-Token holen (Test)");
        CFStringRef tok = NULL;
        int rr = gsa_app_token(s, "com.apple.gs.test", &tok);
        printf("   %s%s\n", gsa_strerror(rr), tok ? " (Token da, ausgeblendet)" : "");
        if (tok) CFRelease(tok);
    }
    if (o.delegates) do_delegates(s, &au, 0);
    if (o.ios6_delegates) do_delegates(s, &au, 1);
out:
    if (pw) { memset(pw, 0, strlen(pw)); free(pw); }
    gsa_session_free(s);
    free(user);
    return r == GSA_OK || r == GSA_ERR_STOPPED ? 0 : 1;
}
