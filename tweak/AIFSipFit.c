// Copyright (c) 2026 aronsz26 / Classic Project. All rights reserved.
// Source available, see LICENSE: read only, no copying or changing without permission.
// iOS 17 and later quit their call service when a call message is bigger than one packet (1472 bytes). the invitation they
// send to iOS 6 is about 1700, because iOS 6 never said that it can read compressed ones. so we say it can, and unpack them.
#include "AIFSipFit.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <zlib.h>
#ifdef __ARM_NEON__
#include <arm_neon.h>
#endif

#define MAX_BODY 65536

int AIFMarkConnectionData(uint8_t *b, size_t n) {
    if (!b || n < 1) return -1;
    // 1 byte: number of ipv4 / ipv6 addresses, the addresses, then 16 bytes for each candidate
    size_t head = 1 + (size_t)(b[0] >> 4) * 4 + (size_t)(b[0] & 15) * 16;
    if (n <= head || (n - head) % 16) return -1;
    int c = 0;
    // byte 11 = flags, 12 = version (iOS 6 has one 16 bit flags field there and leaves the upper half 0)
    for (size_t i = head; i < n; i += 16)
        if (!b[i + 12]) { b[i + 12] = 1; c++; }
    return c;
}

// value of a header line if it has this name (long or short form)
static const char *hdr(const char *l, size_t n, const char *name, char brief, size_t *vn) {
    size_t k = strlen(name), i = 0;
    if (n > k && !strncasecmp(l, name, k)) i = k;
    else if (n > 1 && (l[0] | 32) == brief) i = 1;
    else return NULL;
    while (i < n && (l[i] == ' ' || l[i] == '\t')) i++;
    if (i >= n || l[i] != ':') return NULL;
    i++;
    while (i < n && (l[i] == ' ' || l[i] == '\t')) i++;
    *vn = n - i;
    return l + i;
}

static uint8_t *unpack(const uint8_t *in, size_t n, size_t *on) {
    uint8_t *o = malloc(MAX_BODY + 1);
    if (!o) return NULL;
    z_stream z;
    memset(&z, 0, sizeof z);
    z.next_in = (Bytef *)in;
    z.avail_in = (uInt)n;
    z.next_out = o;
    z.avail_out = MAX_BODY;
    // +32: zlib or gzip, whichever it is
    if (inflateInit2(&z, 15 + 32) != Z_OK) { free(o); return NULL; }
    int r = inflate(&z, Z_FINISH);
    *on = z.total_out;
    inflateEnd(&z);
    if (r != Z_STREAM_END) { free(o); return NULL; }
    return o;
}

char *AIFInflateSip(const char *msg, size_t n, size_t *outLen) {
    if (!msg || n < 32 || n > MAX_BODY) return NULL;
    size_t he = 0;
    for (size_t i = 0; i + 4 <= n; i++) {
        if (!msg[i]) return NULL;
        if (!memcmp(msg + i, "\r\n\r\n", 4)) { he = i + 2; break; }
    }
    if (!he) return NULL;
    int packed = 0;
    size_t bl = n - he - 2;
    for (size_t p = 0; p < he;) {
        size_t e = p, vn;
        while (msg[e] != '\r' || msg[e + 1] != '\n') e++;
        const char *v = hdr(msg + p, e - p, "Content-Encoding", 'e', &vn);
        if (v && ((vn >= 7 && !strncasecmp(v, "deflate", 7)) || (vn >= 4 && !strncasecmp(v, "gzip", 4)))) packed = 1;
        v = hdr(msg + p, e - p, "Content-Length", 'l', &vn);
        if (v) {
            size_t want = 0;
            for (size_t i = 0; i < vn && v[i] >= '0' && v[i] <= '9' && want < MAX_BODY; i++) want = want * 10 + (size_t)(v[i] - '0');
            if (want < bl) bl = want;
        }
        p = e + 2;
    }
    if (!packed || !bl) return NULL;
    size_t on = 0;
    uint8_t *body = unpack((const uint8_t *)msg + he + 2, bl, &on);
    if (!body) return NULL;
    char *o = malloc(he + 64 + on + 1);
    if (!o) { free(body); return NULL; }
    size_t w = 0;
    for (size_t p = 0; p < he;) {
        size_t e = p, vn;
        while (msg[e] != '\r' || msg[e + 1] != '\n') e++;
        e += 2;
        if (!hdr(msg + p, e - 2 - p, "Content-Encoding", 'e', &vn) && !hdr(msg + p, e - 2 - p, "Content-Length", 'l', &vn)) {
            memcpy(o + w, msg + p, e - p);
            w += e - p;
        }
        p = e;
    }
    w += (size_t)snprintf(o + w, 60, "l: %lu\r\n\r\n", (unsigned long)on);
    memcpy(o + w, body, on);
    w += on;
    o[w] = 0;
    free(body);
    *outLen = w;
    return o;
}

uintptr_t AIFFindPassMessage(const uint8_t *t, size_t n) {
    // push {r4-r7,lr}; add r7,sp,#12; push {r8,sl,fp}; sub sp,#0x450; sub sp,#4; str r0,[sp,#0x18]; then the four arguments
    static const uint8_t a[] = {0xf0, 0xb5, 0x03, 0xaf, 0x2d, 0xe9, 0x00, 0x0d, 0xad, 0xf5, 0x8a, 0x6d, 0x81, 0xb0, 0x06, 0x90};
    uintptr_t hit = 0;
    for (size_t i = 0; i + 64 <= n; i += 2) {
        if (memcmp(t + i, a, sizeof a)) continue;
        if (hit) return 0;
        hit = (uintptr_t)(t + i);
    }
    return hit;
}

int AIFSmallerPieces(const uint8_t *t, size_t n, AIFPatch p[8]) {
    // cmp r5,#900; it gt; movgt r5,#900 - once for each direction
    static const uint8_t lim[] = {0xb5, 0xf5, 0x61, 0x7f, 0xc8, 0xbf, 0x4f, 0xf4, 0x61, 0x75};
    int a = 0, b = 0;
    for (size_t i = 0; i + 16 <= n; i += 2) {
        if (!memcmp(t + i, lim, sizeof lim)) {
            if (a == 2) return 0;
            AIFPatch *q = p + 2 * a++;
            q[0].at = (uintptr_t)(t + i);
            memcpy(q[0].old, lim, 4); memcpy(q[0].now, lim, 4); q[0].now[2] = 0x16;  // #600
            q[1].at = (uintptr_t)(t + i + 6);
            memcpy(q[1].old, lim + 6, 4); memcpy(q[1].now, lim + 6, 4); q[1].now[2] = 0x16;
        }
        // movw rX,#0xb3c5 .. movt rX,#0x91a2: times 2^41/900, how many pieces are left -> 2^41/600 = 0xda740da8
        if (t[i] == 0x4b && t[i + 1] == 0xf2 && t[i + 2] == 0xc5 && (t[i + 3] & 0xf0) == 0x30) {
            uint8_t r = t[i + 3] & 15;
            size_t k = i + 4;
            while (k <= i + 8 && !(t[k] == 0xc9 && t[k + 1] == 0xf2 && t[k + 2] == 0xa2 && t[k + 3] == (0x10 | r))) k += 2;
            if (k > i + 8) continue;
            if (b == 2) return 0;
            AIFPatch *q = p + 4 + 2 * b++;
            uint8_t w[] = {0x40, 0xf6, 0xa8, (uint8_t)(0x50 | r)}, h[] = {0xcd, 0xf6, 0x74, (uint8_t)(0x20 | r)};
            q[0].at = (uintptr_t)(t + i); memcpy(q[0].old, t + i, 4); memcpy(q[0].now, w, 4);
            q[1].at = (uintptr_t)(t + k); memcpy(q[1].old, t + k, 4); memcpy(q[1].now, h, 4);
        }
    }
    return a == 2 && b == 2 ? 8 : 0;
}

// writes a valid deflate stream without any zero byte. the code: end of block = 0, every byte = 1 and then its 8 bits.
// so 8 zero bits in a row only happen for a zero byte that starts at the last bit of a byte, and moving everything by a few bits avoids that
typedef struct { uint8_t *o; size_t n, max; unsigned bits, have; int bad; } Bits;

static void put(Bits *b, unsigned v, unsigned n) {  // lowest bit first
    while (n--) {
        b->bits |= (v & 1) << b->have;
        v >>= 1;
        if (++b->have < 8) continue;
        if (!b->bits || b->n == b->max) b->bad = 1;
        else b->o[b->n++] = (uint8_t)b->bits;
        b->bits = b->have = 0;
    }
}

static void code(Bits *b, unsigned c, unsigned n) {  // huffman codes go highest bit first
    while (n--) put(b, c >> n & 1, 1);
}

// start of a block with our code. how = 0..7 gives headers of different length, that is what moves the rest
static void head(Bits *b, int last, unsigned how) {
    static const uint8_t order[19] = {16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};
    // lengths of the 19 codes that describe our code: six are 5 bits long, the others 4. 16 = "same again", 9 and 1 = our lengths
    uint8_t len[19];
    int five = 6;
    memset(len, 4, sizeof len);
    if (how & 1) { len[16] = 5; five--; }
    if (how & 2) { len[9] = 5; five--; }
    if (how & 4) { len[1] = 5; five--; }
    for (int i = 18; i >= 0 && five; i--) if (i != 16 && i != 9 && i != 1) { len[i] = 5; five--; }
    unsigned c = 0, is[19];
    for (unsigned l = 4; l <= 5; l++, c <<= 1)
        for (int i = 0; i < 19; i++) if (len[i] == l) is[i] = c++;
    put(b, (unsigned)last | 2 << 1, 3);
    put(b, 0, 5); put(b, 0, 5); put(b, 15, 4);  // 257 codes, 1 distance code, 19 lengths
    for (int i = 0; i < 19; i++) put(b, len[order[i]], 3);
    code(b, is[9], len[9]);
    for (int i = 0; i < 43; i++) { code(b, is[16], len[16]); put(b, i < 42 ? 3 : 0, 2); }  // 42 * 6 + 3 = 255 more bytes
    code(b, is[1], len[1]);  // end of block: 1 bit
    code(b, is[1], len[1]);  // one distance code, never used
}

// in[i..n) from state b. tries one last block, else goes as far as it can and starts another block there
static int blocks(Bits *b, const uint8_t *in, size_t i, size_t n, int more, int *tries) {
    size_t far = i;
    unsigned best = 0;
    for (unsigned how = 0; how < 8; how++) {
        Bits t = *b;
        size_t k = i;
        head(&t, 1, how);
        for (; k < n && !t.bad; k++) code(&t, 256u | in[k], 9);
        if (!t.bad) {
            code(&t, 0, 1);
            if (t.have) put(&t, 0, 8 - t.have);
            if (!t.bad) { *b = t; return 1; }
        }
        if (k > far) { far = k; best = how; }
    }
    if (!more) return 0;
    // where exactly we cut hardly matters, the new header is what moves things. at i itself the block stays empty
    // (0: everything went in, only the end didn't fit. then an empty block comes last)
    size_t back[] = {0, 1, 2, 5, 11, far - i};
    for (int c = 0; c < 6; c++)
        for (unsigned d = 0; d < 8 && far - i >= back[c]; d++) {
            if (--*tries < 0) return 0;
            Bits t = *b;
            head(&t, 0, (best + d) & 7);
            for (size_t k = i; k < far - back[c] && !t.bad; k++) code(&t, 256u | in[k], 9);
            code(&t, 0, 1);
            if (!t.bad && blocks(&t, in, far - back[c], n, more - 1, tries)) { *b = t; return 1; }
        }
    return 0;
}

static size_t noZeros(const uint8_t *in, size_t n, uint8_t *out, size_t max) {
    Bits b = {out, 2, max, 0, 0, 0};
    int tries = 3000;
    out[0] = 0x78; out[1] = 0x9c;
    return blocks(&b, in, 0, n, 5, &tries) ? b.n : 0;
}

uint8_t *AIFPackKeys(const uint8_t *p, size_t n, size_t *outLen) {
    size_t s = 0;
    if (n > 64 && p[0] >= 0x40 && p[0] < 0x80 && (size_t)(p[2] << 8 | p[3]) == n - 4) s = 4;
    const char *m = (const char *)p + s;
    size_t l = n - s, he = 0;
    if (l < 64 || l > 4096 || (memcmp(m, "SIP/2.0 ", 8) && memcmp(m, "MESSAGE ", 8))) return NULL;
    for (size_t i = 0; i + 4 <= l && m[i]; i++)
        if (!memcmp(m + i, "\r\n\r\n", 4)) { he = i + 2; break; }
    if (!he) return NULL;
    const uint8_t *body = (const uint8_t *)m + he + 2;
    size_t bl = l - he - 2;
    // iOS 27.0.1 measures the body with strlen, so only bodies with a zero byte are a problem
    if (!bl || !memchr(body, 0, bl)) return NULL;
    int keys = 0;
    for (size_t a = 0; a < he;) {
        size_t e = a, vn;
        while (m[e] != '\r' || m[e + 1] != '\n') e++;
        const char *v = hdr(m + a, e - a, "Content-Type", 'c', &vn);
        if (v && vn >= 15 && !strncasecmp(v, "application/ske", 15)) keys = 1;
        if (hdr(m + a, e - a, "Content-Encoding", 'e', &vn)) return NULL;
        a = e + 2;
    }
    if (!keys) return NULL;
    if (bl > 1024) return NULL;
    uint8_t z[1024 * 9 / 8 + 512];
    size_t zl = noZeros(body, bl, z, sizeof z - 4);
    if (!zl) return NULL;
    uLong sum = adler32(adler32(0, NULL, 0), body, (uInt)bl);
    for (int i = 3; i >= 0; i--) z[zl++] = (uint8_t)(sum >> 8 * i);
    uint8_t *o = malloc(s + he + 64 + zl);
    if (!o) return NULL;
    memcpy(o, p, s);
    size_t w = s;
    for (size_t a = 0; a < he;) {
        size_t e = a, vn;
        while (m[e] != '\r' || m[e + 1] != '\n') e++;
        e += 2;
        if (!hdr(m + a, e - 2 - a, "Content-Length", 'l', &vn)) { memcpy(o + w, m + a, e - a); w += e - a; }
        a = e;
    }
    w += (size_t)snprintf((char *)o + w, 60, "e: deflate\r\nl: %lu\r\n\r\n", (unsigned long)zl);
    memcpy(o + w, z, zl);
    w += zl;
    if (s) { o[2] = (uint8_t)((w - 4) >> 8); o[3] = (uint8_t)(w - 4); }
    *outLen = w;
    return o;
}

#ifdef __ARM_NEON__
// 16 bytes, pixels in reverse order
static inline uint8x16_t back16(uint8x16_t v, size_t px) {
    v = px == 1 ? vrev64q_u8(v) : px == 2 ? vreinterpretq_u8_u16(vrev64q_u16(vreinterpretq_u16_u8(v)))
                                          : vreinterpretq_u8_u32(vrev64q_u32(vreinterpretq_u32_u8(v)));
    return vcombine_u8(vget_high_u8(v), vget_low_u8(v));
}
#endif

void AIFTurnPlane(uint8_t *base, size_t w, size_t h, size_t stride, size_t px) {
    size_t row = w * px;
    if (!base || !row || !h || row > stride || (px != 1 && px != 2 && px != 4)) return;
    for (size_t y = 0; y < (h + 1) / 2; y++) {
        // a from the front of this row, z from the end of the row it changes places with
        uint8_t *a = base + y * stride, *z = base + (h - 1 - y) * stride + row;
        size_t left = y == h - 1 - y ? w / 2 : w;  // the row in the middle changes places with itself
#ifdef __ARM_NEON__
        for (; left * px >= 32; left -= 16 / px, a += 16) {
            z -= 16;
            uint8x16_t p = vld1q_u8(a), q = vld1q_u8(z);
            vst1q_u8(a, back16(q, px));
            vst1q_u8(z, back16(p, px));
        }
#endif
        for (; left; left--, a += px) {
            z -= px;
            uint8_t t[4];
            memcpy(t, a, px);
            memcpy(a, z, px);
            memcpy(z, t, px);
        }
    }
}
