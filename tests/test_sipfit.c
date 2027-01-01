// checks tweak/AIFSipFit.c against apple's own code on this mac (private framework, only for the test)
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "../tweak/AIFSipFit.h"
static int bad, all;
#define OK(c, t) do { int y = !!(c); all++; bad += !y; printf("%s %s\n", y ? "ok  " : "FAIL", t); } while (0)

int main(void) {
    dlopen("/System/Library/PrivateFrameworks/AVConference.framework/AVConference", RTLD_NOW);
    int (*info)(const void *, int, int *, uint8_t *) = dlsym(RTLD_DEFAULT, "ICEGetCallInfoForConnectionData");
    int (*zl)(void *, long, int *, const void *, int) = dlsym(RTLD_DEFAULT, "CompressionUtils_CompressWithZLib");
    int (*gz)(void *, long, int *, const void *, int) = dlsym(RTLD_DEFAULT, "CompressionUtils_CompressWithGZip");
    if (!info || !zl || !gz) { puts("no AVConference here"); return 2; }

    // two ipv4 + one ipv6 address, three candidates: 73 bytes, as an iPhone 5 sends it
    uint8_t b[73] = {0x21, 10, 0, 0, 1, 10, 0, 0, 2};
    for (int i = 0; i < 3; i++) {
        uint8_t *c = b + 25 + 16 * i;
        c[0] = 0x10; c[1] = 0x21; c[2] = 0x5f; c[3] = 0xb6; c[4] = 0x49; c[11] = 8; c[13] = i == 2 ? 0x10 : (uint8_t)i; c[14] = 0x40; c[15] = 0x12;
    }
    uint8_t t[73]; int id = 0, id2 = 0; uint8_t v = 99, v2 = 99;
    memcpy(t, b, 73); int r = info(t, 73, &id, &v);
    OK(r == 0 && v == 0, "apple reads our data as version 0 today");
    OK(AIFMarkConnectionData(b, 73) == 3, "three candidates changed");
    memcpy(t, b, 73); r = info(t, 73, &id2, &v2);
    OK(r == 0 && v2 == 1, "apple reads version 1 afterwards");
    OK(id == id2 && id, "same call id");
    OK(AIFMarkConnectionData(b, 73) == 0, "second time: nothing to do");
    OK(AIFMarkConnectionData(b, 72) == -1 && AIFMarkConnectionData(b, 0) == -1, "wrong length refused");

    char sdp[1376]; int n = 0;
    while (n < 1300) n += snprintf(sdp + n, sizeof sdp - n, "a=X_FLS:%d FLS;RVRA1:1;AS:2;MS:-1;LTR;CABAC;CR:3;AR:1728/1117,5/8;\r\n", n);
    for (int k = 0; k < 2; k++) {
        uint8_t z[4096]; int zn = sizeof z;
        r = (k ? gz : zl)(z, 0, &zn, sdp, n);  // (out, unused, out length, in, in length)
        char m[8192];
        int h = snprintf(m, sizeof m, "INVITE sip:x@1.2.3.4 SIP/2.0\r\nv: SIP/2.0/UDP 1.2.3.4;branch=z9\r\nCSeq: 1 INVITE\r\nc: application/sdp\r\n%s: %s\r\nl: %d\r\n\r\n",
                         k ? "Content-Encoding" : "e", k ? "gzip" : "deflate", zn);
        memcpy(m + h, z, zn);
        printf("     body %d -> %d, whole message %d\n", n, zn, h + zn);
        OK(r >= 0 && h + zn < 1472, k ? "gzip fits in one packet" : "deflate fits in one packet");
        size_t on = 0; char *o = AIFInflateSip(m, h + zn, &on); char *e = o ? strstr(o, "\r\n\r\n") : NULL; char want[32];
        snprintf(want, sizeof want, "l: %d\r\n\r\n", n);
        OK(e && (int)(o + on - e - 4) == n && !memcmp(e + 4, sdp, n), "same text after unpacking");
        OK(o && strstr(o, want) && !strstr(o, "deflate") && !strstr(o, "gzip") && strstr(o, "CSeq: 1 INVITE\r\n"), "headers right");
        free(o);
        OK(!AIFInflateSip(m, h + zn - 9, &on), "cut off body refused");
        for (int i = 0; i < 20000; i++) {  // random damage must never crash (run with asan)
            char f[8192]; memcpy(f, m, h + zn);
            for (int j = 0; j < 4; j++) f[rand() % (h + zn)] = (char)rand();
            free(AIFInflateSip(f, 1 + rand() % (h + zn), &on));
        }
    }
    size_t on; const char *p = "SIP/2.0 200 OK\r\nCSeq: 1 INVITE\r\nEvent: x\r\nl: 4\r\n\r\nv=0\n";
    OK(!AIFInflateSip(p, strlen(p), &on), "plain message left alone");
    // our key messages: like the real ones (asn.1 start, then random), 2000 of them, with and without relay header
    int (*un)(void *, long, int *, const void *, int) = dlsym(RTLD_DEFAULT, "CompressionUtils_DecompressWithZlib");
    size_t max = 0; int cutok = 0, sums = 0, packed = 0, same = 0, apple = 0, zero = 0, big = 0, N = 4000; clock_t t0 = clock(), worst = 0;
    for (int i = 0; i < N; i++) {
        uint8_t k[600], m[1200]; int bl = i % 3 ? 600 : 326, s = i & 1 ? 4 : 0;
        for (int j = 0; j < bl; j++) k[j] = (uint8_t)arc4random();
        memcpy(k, "\x30\x82\x03\x1f\x02\x01\x01\x02\x01\x00\x30\x82", 12);
        int h = snprintf((char *)m + s, 500, "MESSAGE sip:x@1.2.3.4 SIP/2.0\r\nv: SIP/2.0/UDP 1.2.3.4;branch=z9\r\nCSeq: 2 MESSAGE\r\nc: application/ske\r\nl: %d\r\nSKESeq: 1;1\r\n\r\n", bl);
        memcpy(m + s + h, k, bl); int n = s + h + bl;
        if (s) { m[0] = 0x46; m[1] = 0x6e; m[2] = (n - 4) >> 8; m[3] = (uint8_t)(n - 4); }
        clock_t a = clock(); size_t on = 0; uint8_t *o = AIFPackKeys(m, n, &on); a = clock() - a; if (a > worst) worst = a;
        if (!o) continue;
        packed++;
        if (memchr(o + s, 0, on - s - 4)) zero++;
        uint8_t *zc = memchr(o + on - 4, 0, 4), *zb = memmem(o + s, on - s, "\r\n\r\n", 4);
        if (zc && zb && un) {  // the other side then sees the body end there
            uint8_t d[5400]; int dn = sizeof d; sums++;
            if (un(d, 0, &dn, zb + 4, (int)(zc - zb - 4)) >= 0 && dn == bl && !memcmp(d, k, bl)) cutok++;
        }
        if (on > max) max = on;
        if (on > 1300) big++;
        if (s && (o[0] != 0x46 || o[1] != 0x6e || (size_t)(o[2] << 8 | o[3]) != on - 4)) big++;
        size_t bn = 0; char *b = AIFInflateSip((char *)o + s, on - s, &bn), *e = b ? strstr(b, "\r\n\r\n") : NULL;
        if (e && b + bn - e - 4 == bl && !memcmp(e + 4, k, bl) && strstr(b, "SKESeq: 1;1\r\n")) same++;
        char *ze = memmem(o + s, on - s, "\r\n\r\n", 4); uint8_t d[5400]; int dn = sizeof d;
        if (un && ze && un(d, 0, &dn, ze + 4, (int)((char *)o + on - ze - 4)) >= 0 && dn == bl && !memcmp(d, k, bl)) apple++;
        free(b); free(o);
    }
    printf("     %d of %d packed, average %.2f ms, longest %.1f ms\n", packed, N, 1000.0 * (clock() - t0) / CLOCKS_PER_SEC / N, 1000.0 * worst / CLOCKS_PER_SEC);
    printf("     biggest packet %zu. %d with a zero in the checksum, %d of them readable anyway\n", max, sums, cutok);
    OK(packed == N, "every key message can be packed");
    OK(sums < N / 50, "zero in the checksum is rare (that one can't be avoided)");
    OK(!zero, "no zero byte left"); OK(!big, "size and relay header right");
    OK(same == packed, "same keys after unpacking"); OK(apple == packed, "apple's own code unpacks them too");
    OK(!AIFPackKeys((const uint8_t *)p, strlen(p), &on), "other messages left alone");
    int turn = 1;
    for (int i = 0; i < 3000; i++) {
        size_t px = (size_t)1 << i % 3, w = 1 + arc4random() % 90, h = 1 + arc4random() % 20, st = w * px + arc4random() % 9, n = st * h;
        uint8_t *a = malloc(n), *b = malloc(n);
        arc4random_buf(a, n); memcpy(b, a, n);
        AIFTurnPlane(a, w, h, st, px);
        for (size_t y = 0; y < h; y++) for (size_t x = 0; x < st; x++) {
            size_t c = x / px;
            uint8_t want = x < w * px ? b[(h - 1 - y) * st + (w - 1 - c) * px + x % px] : b[y * st + x];
            if (a[y * st + x] != want) turn = 0;
        }
        free(a); free(b);
    }
    OK(turn, "picture turned by 180 degrees, padding untouched");
    uint8_t code[256] = {0}; static const uint8_t sig[] = {0xf0, 0xb5, 3, 0xaf, 0x2d, 0xe9, 0, 0x0d, 0xad, 0xf5, 0x8a, 0x6d, 0x81, 0xb0, 6, 0x90};
    OK(!AIFFindPassMessage(code, 256), "no function, no hit");
    memcpy(code + 34, sig, 16); OK(AIFFindPassMessage(code, 256) == (uintptr_t)(code + 34), "function found");
    memcpy(code + 100, sig, 16); OK(!AIFFindPassMessage(code, 256), "two hits: none taken");
    printf("%d/%d\n", all - bad, all);
    return bad != 0;
}
