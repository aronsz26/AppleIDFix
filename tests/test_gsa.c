#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <sys/wait.h>
// Copyright (c) 2026 aronsz26 / Classic Project. All rights reserved.
// Source available, see LICENSE: read only, no copying or changing without permission.
// unit tests, no network. run: make test
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "gsa.h"
#include "gsa_crypto.h"
#include "gsa_json.h"
#include "gsa_srp.h"
#include "vectors.h"

static int fails, runs;

#define OK(cond, name) do { runs++; if (!(cond)) { fails++; printf("FAIL %s (%s:%d)\n", name, __FILE__, __LINE__); } else printf("ok   %s\n", name); } while (0)

static int unhex(const char *h, uint8_t *out) {
    size_t n = 0;
    for (; *h; ) {
        if (*h == ' ') { h++; continue; }
        unsigned v;
        sscanf(h, "%2x", &v);
        out[n++] = (uint8_t)v;
        h += 2;
    }
    return (int)n;
}

static int eqhex(const uint8_t *b, size_t n, const char *h) {
    uint8_t t[512];
    int m = unhex(h, t);
    return (size_t)m == n && !memcmp(b, t, n);
}

static void t_primitives(void) {
    uint8_t out[64];
    gsa_sha256("abc", 3, out);
    OK(eqhex(out, 32, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"), "sha256 abc");

    uint8_t key[20];
    memset(key, 0x0b, 20);
    gsa_hmac_sha256(key, 20, "Hi There", 8, out);
    OK(eqhex(out, 32, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"), "hmac rfc4231 #1");

    // rfc 7914 section 11
    gsa_pbkdf2_sha256("passwd", 6, "salt", 4, 1, out, 64);
    OK(eqhex(out, 64, "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"
                      "49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"), "pbkdf2-sha256 rfc7914");

    // gcm spec test case 14 (aes-256, zero key/iv/pt)
    uint8_t k0[32] = {0}, iv0[12] = {0}, pt[16] = {0}, ct[16], tag[16], back[16];
    gsa_aes256_gcm_encrypt(k0, iv0, 12, NULL, 0, pt, 16, tag, ct);
    OK(eqhex(ct, 16, "cea7403d4d606b6e074ec5d3baf39d18") && eqhex(tag, 16, "d0d1c8a799996bf0265b98b5d48ab919"), "gcm tc14 encrypt");
    OK(gsa_aes256_gcm_decrypt(k0, iv0, 12, NULL, 0, ct, 16, tag, back) == 0 && !memcmp(back, pt, 16), "gcm tc14 decrypt");
    tag[0] ^= 1;
    OK(gsa_aes256_gcm_decrypt(k0, iv0, 12, NULL, 0, ct, 16, tag, back) != 0, "gcm rejects bad tag");

    char *b = gsa_b64_encode("adsid:token", 11);
    OK(b && !strcmp(b, "YWRzaWQ6dG9rZW4="), "base64");
    free(b);
}

// rfc 5054 appendix b (sha1, 1024 bit group, username in x)
static void t_srp_rfc5054(void) {
    gsa_srp s;
    uint8_t a[32], B[128], salt[16], buf[256];
    size_t n;
    const char *N1024 =
        "EEAF0AB9ADB38DD69C33F80AFA8FC5E86072618775FF3C0B9EA2314C9C256576D674DF7496EA81D3383B4813D692C6E0"
        "E0D5D8E250B98BE48E495C1D6089DAD15DC7D7B46154D6B6CE8EF4AD69B15D4982559B297BCF1885C529F566660E57EC"
        "68EDBC3C05726CC02FD4CBF4976EAA9AFD5138FE8376435B9FC61D2FC0EB06E3";
    gsa_srp_init_custom(&s, MBEDTLS_MD_SHA1, N1024, 2, 1);
    unhex("60975527035CF2AD1989806F0407210BC81EDC04E2762A56AFD529DDDA2D4393", a);
    unhex("BEB25379D1A8581EB5A727673A2441EE", salt);
    unhex("BD0C61512C692C0CB6D041FA01BB152D4916A1E77AF46AE105393011BAF38964DC46A0670DD125B95A981652236F99D9"
          "B681CBF87837EC996C6DA04453728610D0C6DDB58B318885D7D82C7F8DEB75CE7BD4FBAA37089E6F9C6059F388838E7A"
          "00030B331EB76840910440B1B27AAEAEEB4012B7D7665238A8E3FB004B117B58", B);
    gsa_srp_start(&s, a, 32);
    gsa_srp_get_A(&s, buf, &n);
    OK(eqhex(buf, n, "61D5E490F6F1B79547B0704C436F523DD0E560F0C64115BB72557EC44352E8903211C04692272D8B2D1A5358A2CF1B6E"
                     "0BFCF99F921530EC8E39356179EAE45E42BA92AEACED825171E1E8B9AF6D9C03E1327F44BE087EF06530E69F66615261"
                     "EEF54073CA11CF5858F0EDFDFE15EFEAB349EF5D76988A3672FAC47B0769447B"), "rfc5054 A");
    gsa_srp_process(&s, "alice", (const uint8_t *)"password123", 11, salt, 16, B, 128);
    mbedtls_mpi_write_binary(&s.k, buf, 20);
    OK(eqhex(buf, 20, "7556AA045AEF2CDD07ABAF0F665C3E818913186F"), "rfc5054 k");
    mbedtls_mpi_write_binary(&s.x, buf, 20);
    OK(eqhex(buf, 20, "94B7555AABE9127CC58CCF4993DB6CF84D16C124"), "rfc5054 x");
    mbedtls_mpi_write_binary(&s.u, buf, 20);
    OK(eqhex(buf, 20, "CE38B9593487DA98554ED47D70A7AE5F462EF019"), "rfc5054 u");
    mbedtls_mpi_write_binary(&s.S, buf, 128);
    OK(eqhex(buf, 128, "B0DC82BABCF30674AE450C0287745E7990A3381F63B387AAF271A10D233861E359B48220F7C4693C9AE12B0A6F67809F"
                       "0876E2D013800D6C41BB59B6D5979B5C00A172B4A2A5903A0BDCAF8A709585EB2AFAFA8F3499B200210DCC1F10EB3394"
                       "3CD67FC88A2F39A4BE5BEC4EC0A3212DC346D7E474B29EDE8A469FFECA686E5A"), "rfc5054 S");
    gsa_srp_free(&s);
}

static void t_srp_apple(void) {
    uint8_t pk[32], buf[256];
    size_t n;
    gsa_password_key(V_PW, "s2k", V_SALT, 16, V_ITERS, pk);
    OK(!memcmp(pk, V_PWKEY_S2K, 32), "password key s2k");
    gsa_password_key(V_PW, "s2k_fo", V_SALT, 16, V_ITERS, buf);
    OK(!memcmp(buf, V_PWKEY_S2K_FO, 32), "password key s2k_fo");
    OK(gsa_password_key(V_PW, "s3k", V_SALT, 16, 10, buf) != 0, "unknown protocol refused");

    gsa_srp s;
    gsa_srp_init_apple(&s);
    gsa_srp_start(&s, V_A_PRIV, sizeof V_A_PRIV);
    gsa_srp_get_A(&s, buf, &n);
    OK(n == sizeof V_A && !memcmp(buf, V_A, n), "apple A");
    OK(gsa_srp_process(&s, V_USER, pk, 32, V_SALT, 16, V_B, sizeof V_B) == 0, "apple process");
    OK(!memcmp(s.K, V_K, 32), "apple K");
    OK(!memcmp(s.M1, V_M1, 32), "apple M1");
    OK(gsa_srp_verify_m2(&s, V_M2, 32) == 0, "apple M2 ok");
    uint8_t bad[32];
    memcpy(bad, V_M2, 32);
    bad[5] ^= 0x40;
    OK(gsa_srp_verify_m2(&s, bad, 32) != 0, "apple M2 bad rejected");
    gsa_srp_free(&s);

    // B = 0 mod N must be refused
    gsa_srp_init_apple(&s);
    gsa_srp_start(&s, V_A_PRIV, sizeof V_A_PRIV);
    uint8_t zero[256] = {0};
    OK(gsa_srp_process(&s, V_USER, pk, 32, V_SALT, 16, zero, 256) != 0, "B=0 refused");
    gsa_srp_free(&s);

    // random a gives full width A
    gsa_srp_init_apple(&s);
    gsa_srp_start(&s, NULL, 0);
    gsa_srp_get_A(&s, buf, &n);
    OK(n == 256, "random A full width");
    gsa_srp_free(&s);
}

static void t_spd_et(void) {
    CFDataRef ct = CFDataCreate(NULL, V_SPD_CT, sizeof V_SPD_CT);
    CFDictionaryRef d = gsa_decrypt_spd(V_K, 32, ct);
    OK(d != NULL, "spd decrypt");
    if (d) {
        CFStringRef a = CFDictionaryGetValue(d, CFSTR("adsid"));
        OK(a && CFStringCompare(a, CFSTR("000123-45-abcd"), 0) == 0, "spd adsid");
        CFRelease(d);
    }
    uint8_t wrongK[32];
    memcpy(wrongK, V_K, 32);
    wrongK[0] ^= 1;
    d = gsa_decrypt_spd(wrongK, 32, ct);
    OK(d == NULL, "spd wrong key fails");
    if (d) CFRelease(d);
    CFRelease(ct);

    CFDataRef sk = CFDataCreate(NULL, V_SK, 32), et = CFDataCreate(NULL, V_ET, sizeof V_ET);
    d = gsa_decrypt_et(sk, et);
    OK(d != NULL, "et decrypt");
    if (d) {
        CFDictionaryRef t = CFDictionaryGetValue(d, CFSTR("t"));
        CFDictionaryRef one = t ? CFDictionaryGetValue(t, CFSTR("com.apple.gs.test")) : NULL;
        CFStringRef tok = one ? CFDictionaryGetValue(one, CFSTR("token")) : NULL;
        OK(tok && CFStringCompare(tok, CFSTR("apptok"), 0) == 0, "et token");
        CFRelease(d);
    }
    CFDataRef ck = gsa_apptoken_checksum(sk, CFSTR("000123-45-abcd"), "com.apple.gs.test");
    OK(ck && CFDataGetLength(ck) == 32 && !memcmp(CFDataGetBytePtr(ck), V_CHECKSUM, 32), "apptoken checksum");
    if (ck) CFRelease(ck);
    uint8_t badet[sizeof V_ET];
    memcpy(badet, V_ET, sizeof V_ET);
    badet[0] = 'Q';
    CFDataRef et2 = CFDataCreate(NULL, badet, sizeof badet);
    d = gsa_decrypt_et(sk, et2);
    OK(d == NULL, "et wrong header refused");
    if (d) CFRelease(d);
    CFRelease(et2); CFRelease(sk); CFRelease(et);
}

static void t_json(void) {
    const char *j = "{\"trustedPhoneNumbers\":[{\"id\":1,\"numberWithDialCode\":\"+43 \\u2022\\u2022\\u2022 12\"}],"
                    "\"ok\":true,\"x\":null,\"f\":1.5,\"s\":\"\xc3\xa4 \\\"q\\\"\"}";
    CFTypeRef v = gsa_json_parse(j, strlen(j));
    OK(v && CFGetTypeID(v) == CFDictionaryGetTypeID(), "json parse");
    if (v) {
        CFArrayRef a = CFDictionaryGetValue(v, CFSTR("trustedPhoneNumbers"));
        OK(a && CFArrayGetCount(a) == 1, "json array");
        CFStringRef s = CFDictionaryGetValue(v, CFSTR("s"));
        OK(s && CFStringGetLength(s) == 5 && CFStringGetCharacterAtIndex(s, 0) == 0xe4, "json utf8 + escapes");
        CFDataRef w = gsa_json_write(v);
        CFTypeRef v2 = gsa_json_parse((const char *)CFDataGetBytePtr(w), CFDataGetLength(w));
        OK(v2 && CFEqual(v, v2), "json roundtrip");
        if (v2) CFRelease(v2);
        CFRelease(w);
        CFRelease(v);
    }
    OK(gsa_json_parse("{\"a\":", 5) == NULL, "json broken refused");
    OK(gsa_json_parse("[1,2] x", 7) == NULL, "json trailing junk refused");
}

static void t_misc(void) {
    char *pw, *code;
    OK(gsa_split_appended_code("hunter2123456", &pw, &code) == 1 && !strcmp(pw, "hunter2") && !strcmp(code, "123456"), "split code");
    free(pw); free(code);
    OK(gsa_split_appended_code("hunter2", &pw, &code) == 0, "no code");
    OK(gsa_split_appended_code("123456", &pw, &code) == 0, "only digits, too short");

    CFStringRef it = gsa_identity_token(CFSTR("adsid"), CFSTR("token"));
    OK(it && CFStringCompare(it, CFSTR("YWRzaWQ6dG9rZW4="), 0) == 0, "identity token");
    if (it) CFRelease(it);

    OK(gsa_http_is_apple_host("https://gsa.apple.com/grandslam/GsService2"), "apple host detect");
    OK(gsa_http_is_apple_host("https://setup.icloud.com/x"), "icloud host detect");
    OK(!gsa_http_is_apple_host("http://127.0.0.1:6969/"), "anisette host not apple");
    OK(!gsa_http_is_apple_host("https://notapple.com/"), "suffix match needs dot");

    CFMutableDictionaryRef an = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFDictionarySetValue(an, CFSTR("X-MMe-Client-Info"), CFSTR("<Mac14,2> <macOS;15.7.5;24G624> <com.apple.AuthKit/1 (com.apple.dt.Xcode/3594.4.19)>"));
    OK(!gsa_client_info_ok(an), "xcode client info refused");
    CFDictionarySetValue(an, CFSTR("X-MMe-Client-Info"), CFSTR("<PC> <Windows;6.2(0,0);9200> <com.apple.AuthKitWin/7.3 (com.apple.iCloud/15.10.0.39)>"));
    OK(gsa_client_info_ok(an), "windows client info ok");
    CFRelease(an);

    // safety switch: real transport refuses apple hosts by default
    gsa_http_req rq = {"GET", "https://gsa.apple.com/", NULL, NULL};
    gsa_http_resp rs;
    OK(gsa_http_send(NULL, &rq, &rs) == -11, "apple host blocked without allow");

    // anisette server that closes without answering used to crash in parse_resp (strstr on NULL)
    {
        int ls = socket(AF_INET, SOCK_STREAM, 0), one = 1;
        struct sockaddr_in sa = {0};
        socklen_t sl = sizeof sa;
        setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        bind(ls, (struct sockaddr *)&sa, sizeof sa); listen(ls, 1);
        getsockname(ls, (struct sockaddr *)&sa, &sl);
        if (fork() == 0) { int c = accept(ls, NULL, NULL); char b[512]; read(c, b, sizeof b); close(c); _exit(0); }
        close(ls);
        char u[64];
        snprintf(u, sizeof u, "http://127.0.0.1:%d/", ntohs(sa.sin_port));
        gsa_http_req eq = {"GET", u, NULL, NULL};
        gsa_http_resp er = {0};
        OK(gsa_http_send(NULL, &eq, &er) == -16, "empty answer is an error, no crash");
        wait(NULL);
    }

    // response parsing: Response.Status.ec
    const char *pl = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>Response</key><dict>"
                     "<key>Status</key><dict><key>ec</key><integer>-22406</integer><key>em</key><string>nope</string></dict>"
                     "</dict></dict></plist>";
    CFDataRef d = CFDataCreate(NULL, (const UInt8 *)pl, strlen(pl));
    long ec;
    char em[64];
    CFDictionaryRef r = gsa_parse_response(d, &ec, em, sizeof em);
    OK(r && ec == -22406 && !strcmp(em, "nope"), "parse response ec/em");
    if (r) CFRelease(r);
    CFRelease(d);
}

int main(void) {
    t_primitives();
    t_srp_rfc5054();
    t_srp_apple();
    t_spd_et();
    t_json();
    t_misc();
    printf("\n%d/%d passed\n", runs - fails, runs);
    return fails ? 1 : 0;
}
