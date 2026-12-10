// Copyright (c) 2026 aronsz26 / Classic Project. All rights reserved.
// Source available, see LICENSE: read only, no copying or changing without permission.
#include "gsa_json.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { const char *p, *e; int depth; } js;

static void ws(js *j) {
    while (j->p < j->e && (*j->p == ' ' || *j->p == '\n' || *j->p == '\r' || *j->p == '\t')) j->p++;
}

static CFTypeRef val(js *j);

static int hex4(const char *p, unsigned *out) {
    unsigned v = 0;
    for (int i = 0; i < 4; i++) {
        char c = p[i];
        v <<= 4;
        if (c >= '0' && c <= '9') v |= c - '0';
        else if (c >= 'a' && c <= 'f') v |= c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') v |= c - 'A' + 10;
        else return -1;
    }
    *out = v;
    return 0;
}

static CFStringRef str(js *j) {
    CFMutableStringRef s;
    UniChar buf[256];
    int bn = 0;
    if (j->p >= j->e || *j->p != '"') return NULL;
    j->p++;
    s = CFStringCreateMutable(NULL, 0);
    while (j->p < j->e && *j->p != '"') {
        unsigned c = (unsigned char)*j->p++;
        if (c == '\\') {
            if (j->p >= j->e) goto bad;
            c = (unsigned char)*j->p++;
            switch (c) {
            case 'n': c = '\n'; break;
            case 't': c = '\t'; break;
            case 'r': c = '\r'; break;
            case 'b': c = '\b'; break;
            case 'f': c = '\f'; break;
            case 'u':
                if (j->e - j->p < 4 || hex4(j->p, &c)) goto bad;
                j->p += 4;
                break;
            default: break; // " \ /
            }
            buf[bn++] = (UniChar)c;
        } else if (c < 0x80) {
            buf[bn++] = (UniChar)c;
        } else {
            // utf8 run, hand it to CF in one go
            const char *st = j->p - 1;
            while (j->p < j->e && ((unsigned char)*j->p & 0x80)) j->p++;
            if (bn) { CFStringAppendCharacters(s, buf, bn); bn = 0; }
            CFStringRef u = CFStringCreateWithBytes(NULL, (const UInt8 *)st, j->p - st, kCFStringEncodingUTF8, false);
            if (!u) goto bad;
            CFStringAppend(s, u);
            CFRelease(u);
        }
        if (bn >= 250) { CFStringAppendCharacters(s, buf, bn); bn = 0; }
    }
    if (j->p >= j->e) goto bad;
    j->p++;
    if (bn) CFStringAppendCharacters(s, buf, bn);
    return s;
bad:
    CFRelease(s);
    return NULL;
}

static CFTypeRef num(js *j) {
    char tmp[64];
    size_t n = 0;
    int isf = 0;
    while (j->p < j->e && n < sizeof tmp - 1 && strchr("+-0123456789.eE", *j->p)) {
        if (*j->p == '.' || *j->p == 'e' || *j->p == 'E') isf = 1;
        tmp[n++] = *j->p++;
    }
    tmp[n] = 0;
    if (!n) return NULL;
    if (isf) {
        double d = strtod(tmp, NULL);
        return CFNumberCreate(NULL, kCFNumberDoubleType, &d);
    }
    long long v = strtoll(tmp, NULL, 10);
    return CFNumberCreate(NULL, kCFNumberLongLongType, &v);
}

static CFTypeRef val(js *j) {
    ws(j);
    if (j->p >= j->e || ++j->depth > 64) return NULL;
    CFTypeRef r = NULL;
    char c = *j->p;
    if (c == '{') {
        CFMutableDictionaryRef d = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
        j->p++; ws(j);
        if (j->p < j->e && *j->p == '}') { j->p++; r = d; goto done; }
        for (;;) {
            ws(j);
            CFStringRef k = str(j);
            if (!k) { CFRelease(d); goto done; }
            ws(j);
            if (j->p >= j->e || *j->p != ':') { CFRelease(k); CFRelease(d); goto done; }
            j->p++;
            CFTypeRef v = val(j);
            if (!v) { CFRelease(k); CFRelease(d); goto done; }
            CFDictionarySetValue(d, k, v);
            CFRelease(k); CFRelease(v);
            ws(j);
            if (j->p < j->e && *j->p == ',') { j->p++; continue; }
            if (j->p < j->e && *j->p == '}') { j->p++; r = d; goto done; }
            CFRelease(d); goto done;
        }
    } else if (c == '[') {
        CFMutableArrayRef a = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
        j->p++; ws(j);
        if (j->p < j->e && *j->p == ']') { j->p++; r = a; goto done; }
        for (;;) {
            CFTypeRef v = val(j);
            if (!v) { CFRelease(a); goto done; }
            CFArrayAppendValue(a, v);
            CFRelease(v);
            ws(j);
            if (j->p < j->e && *j->p == ',') { j->p++; continue; }
            if (j->p < j->e && *j->p == ']') { j->p++; r = a; goto done; }
            CFRelease(a); goto done;
        }
    } else if (c == '"') {
        r = str(j);
    } else if (!strncmp(j->p, "true", 4) && j->e - j->p >= 4) {
        j->p += 4; r = CFRetain(kCFBooleanTrue);
    } else if (!strncmp(j->p, "false", 5) && j->e - j->p >= 5) {
        j->p += 5; r = CFRetain(kCFBooleanFalse);
    } else if (!strncmp(j->p, "null", 4) && j->e - j->p >= 4) {
        j->p += 4; r = CFRetain(kCFNull);
    } else {
        r = num(j);
    }
done:
    j->depth--;
    return r;
}

CFTypeRef gsa_json_parse(const char *s, size_t n) {
    js j = {s, s + n, 0};
    CFTypeRef r = val(&j);
    ws(&j);
    if (r && j.p != j.e) { CFRelease(r); return NULL; }
    return r;
}

static void w_str(CFMutableDataRef o, CFStringRef s) {
    CFIndex n = CFStringGetLength(s);
    CFDataAppendBytes(o, (const UInt8 *)"\"", 1);
    for (CFIndex i = 0; i < n; i++) {
        UniChar c = CFStringGetCharacterAtIndex(s, i);
        char t[8];
        if (c == '"' || c == '\\') { t[0] = '\\'; t[1] = (char)c; CFDataAppendBytes(o, (UInt8 *)t, 2); }
        else if (c < 0x20 || c > 0x7e) { snprintf(t, sizeof t, "\\u%04x", c); CFDataAppendBytes(o, (UInt8 *)t, 6); }
        else { t[0] = (char)c; CFDataAppendBytes(o, (UInt8 *)t, 1); }
    }
    CFDataAppendBytes(o, (const UInt8 *)"\"", 1);
}

static void w_val(CFMutableDataRef o, CFTypeRef v);

static void w_kv(const void *k, const void *v, void *ctx) {
    CFMutableDataRef o = ctx;
    if (CFDataGetLength(o) && CFDataGetBytePtr(o)[CFDataGetLength(o) - 1] != '{')
        CFDataAppendBytes(o, (const UInt8 *)",", 1);
    w_str(o, k);
    CFDataAppendBytes(o, (const UInt8 *)":", 1);
    w_val(o, v);
}

static void w_val(CFMutableDataRef o, CFTypeRef v) {
    CFTypeID t = CFGetTypeID(v);
    char tmp[64];
    if (t == CFDictionaryGetTypeID()) {
        CFDataAppendBytes(o, (const UInt8 *)"{", 1);
        CFDictionaryApplyFunction(v, w_kv, o);
        CFDataAppendBytes(o, (const UInt8 *)"}", 1);
    } else if (t == CFArrayGetTypeID()) {
        CFDataAppendBytes(o, (const UInt8 *)"[", 1);
        for (CFIndex i = 0; i < CFArrayGetCount(v); i++) {
            if (i) CFDataAppendBytes(o, (const UInt8 *)",", 1);
            w_val(o, CFArrayGetValueAtIndex(v, i));
        }
        CFDataAppendBytes(o, (const UInt8 *)"]", 1);
    } else if (t == CFStringGetTypeID()) {
        w_str(o, v);
    } else if (t == CFBooleanGetTypeID()) {
        const char *s = CFBooleanGetValue(v) ? "true" : "false";
        CFDataAppendBytes(o, (const UInt8 *)s, strlen(s));
    } else if (t == CFNumberGetTypeID()) {
        if (CFNumberIsFloatType(v)) { double d; CFNumberGetValue(v, kCFNumberDoubleType, &d); snprintf(tmp, sizeof tmp, "%g", d); }
        else { long long l; CFNumberGetValue(v, kCFNumberLongLongType, &l); snprintf(tmp, sizeof tmp, "%lld", l); }
        CFDataAppendBytes(o, (const UInt8 *)tmp, strlen(tmp));
    } else {
        CFDataAppendBytes(o, (const UInt8 *)"null", 4);
    }
}

CFDataRef gsa_json_write(CFTypeRef obj) {
    CFMutableDataRef o = CFDataCreateMutable(NULL, 0);
    w_val(o, obj);
    return o;
}
