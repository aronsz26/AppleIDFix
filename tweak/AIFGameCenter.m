// Copyright (c) 2026 aronsz26 / Classic Project. All rights reserved.
// Source available, see LICENSE: read only, no copying or changing without permission.
// Game Center app: after the sign-in iOS 6 can open one of apple's web pages (set up or confirm the profile). its
// scripts and styles are on static.gc.apple.com, which only takes aes-gcm today. iOS 6 can't do that, so the page stays
// an empty green sheet with a Cancel button. apple also sends the .jsz/.cssz files gzipped without saying so.
// a small url protocol loads files from that one host over our own tls, unpacks them and sets the right type.
// logs only paths, sizes and status numbers, never tokens or player ids.
#import <objc/runtime.h>
#import <objc/message.h>
#import <zlib.h>
#import "AIFCore.h"
#include "gsa_http.h"

extern void MSHookMessageEx(Class c, SEL s, IMP n, IMP *o);

static NSString *const kHost = @"static.gc.apple.com";
static char kStopped;
#define GC_MAX (8 * 1024 * 1024)

NSData *AIFGunzip(NSData *d) {
    const uint8_t *b = d.bytes;
    if (d.length < 18 || b[0] != 0x1f || b[1] != 0x8b) return d;
    z_stream z;
    memset(&z, 0, sizeof z);
    if (inflateInit2(&z, 15 + 16) != Z_OK) return nil;
    NSMutableData *out = [NSMutableData data];
    uint8_t buf[16384];
    int r;
    z.next_in = (Bytef *)b;
    z.avail_in = (uInt)d.length;
    do {
        z.next_out = buf;
        z.avail_out = sizeof buf;
        r = inflate(&z, Z_NO_FLUSH);
        if (r != Z_OK && r != Z_STREAM_END) break;
        [out appendBytes:buf length:sizeof buf - z.avail_out];
    } while (r != Z_STREAM_END && out.length <= GC_MAX);
    inflateEnd(&z);
    return r == Z_STREAM_END ? out : nil;
}

NSString *AIFGCType(NSString *path, NSString *server) {
    NSString *x = path.pathExtension.lowercaseString;
    NSString *t = @{@"js": @"text/javascript", @"jsz": @"text/javascript", @"css": @"text/css", @"cssz": @"text/css",
                    @"png": @"image/png", @"jpg": @"image/jpeg", @"gif": @"image/gif"}[x];
    return t ?: (server.length ? server : @"application/octet-stream");
}

static BOOL gc_canInit(id cls, SEL _cmd, NSURLRequest *r) {
    if (![r.URL.scheme.lowercaseString isEqualToString:@"https"] || ![r.URL.host.lowercaseString isEqualToString:kHost]) return NO;
    return [r.HTTPMethod isEqualToString:@"GET"] && AIFEnabled() && AIFServiceOn(@"gamecenter");
}
static id gc_canonical(id cls, SEL _cmd, id r) { return r; }

// back on the loader's own thread, NSURLProtocol wants its client called there
static void gc_deliver(id self, SEL _cmd, NSDictionary *a) {
    if (objc_getAssociatedObject(self, &kStopped)) return;
    NSURL *u = [[self request] URL];
    NSData *body = a[@"body"];
    if (!body) {
        [[self client] URLProtocol:self didFailWithError:[NSError errorWithDomain:@"NSURLErrorDomain" code:-1004 userInfo:nil]];
        return;
    }
    id r = [[NSClassFromString(@"NSHTTPURLResponse") alloc] initWithURL:u statusCode:[a[@"status"] integerValue] HTTPVersion:@"HTTP/1.1"
        headerFields:@{@"Content-Type": a[@"type"], @"Content-Length": [NSString stringWithFormat:@"%lu", (unsigned long)body.length]}];
    [[self client] URLProtocol:self didReceiveResponse:r cacheStoragePolicy:NSURLCacheStorageNotAllowed];
    [[self client] URLProtocol:self didLoadData:body];
    [[self client] URLProtocolDidFinishLoading:self];
}

static void gc_start(id self, SEL _cmd) {
    NSThread *t = [NSThread currentThread];
    // by name: the 9.3 sdk may look for these two in another library than iOS 6 has them in
    NSString *def = @"kCFRunLoopDefaultMode", *mode = [[NSClassFromString(@"NSRunLoop") currentRunLoop] currentMode];
    NSArray *modes = mode && ![mode isEqualToString:def] ? @[def, mode] : @[def];
    NSURL *u = [[self request] URL];
    dispatch_async(dispatch_get_global_queue(0, 0), ^{
        @autoreleasepool {
            gsa_http_req rq = {"GET", u.absoluteString.UTF8String, (__bridge CFDictionaryRef)@{@"Accept": @"*/*"}, NULL};
            gsa_http_resp rs;
            int r = gsa_http_send(NULL, &rq, &rs);
            NSMutableDictionary *a = [NSMutableDictionary dictionary];
            NSData *raw = r == 0 && rs.body ? [NSData dataWithData:(__bridge NSData *)rs.body] : nil;
            NSString *ct = r == 0 && rs.headers ? [((__bridge NSDictionary *)rs.headers)[@"content-type"] copy] : nil;
            NSData *body = raw ? AIFGunzip(raw) : nil;
            if (body) a[@"body"] = body;
            a[@"status"] = @(r == 0 ? rs.status : 0);
            a[@"type"] = AIFGCType(u.path, ct);
            AIFLog(@"gc page: %@ -> %d (%@, %lu bytes, unpacked %lu)", u.lastPathComponent, r ? r : rs.status, a[@"type"],
                (unsigned long)raw.length, (unsigned long)body.length);
            if (r == 0) gsa_http_resp_free(&rs);
            [self performSelector:@selector(aifDeliver:) onThread:t withObject:a waitUntilDone:NO modes:modes];
        }
    });
}

static void gc_stop(id self, SEL _cmd) {
    objc_setAssociatedObject(self, &kStopped, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}

// which page the app opens and how it ends. the page answers with gamekit:status:<number>:<key>:<value>...,
// the rest can hold the player id and a token, so only the number goes into the log
static void (*o_load)(id, SEL, id);
static void h_load(id self, SEL _cmd, id url) {
    NSURL *u = [url isKindOfClass:[NSString class]] ? [NSURL URLWithString:url] : url;
    if ([u isKindOfClass:[NSURL class]]) AIFLog(@"gc page: open %@ on %@", u.lastPathComponent, u.host);
    o_load(self, _cmd, url);
}
static void (*o_comp)(id, SEL, id);
static void h_comp(id self, SEL _cmd, NSArray *c) {
    NSUInteger i = [c isKindOfClass:[NSArray class]] ? [c indexOfObject:@"status"] : NSNotFound;
    AIFLog(@"gc page: status %d", i != NSNotFound && i + 1 < c.count ? [c[i + 1] intValue] : -1);
    o_comp(self, _cmd, c);
}
static void (*o_fail)(id, SEL, id, NSError *);
static void h_fail(id self, SEL _cmd, id wv, NSError *e) {
    AIFLog(@"gc page: load failed %@ %ld", e.domain, (long)e.code);
    o_fail(self, _cmd, wv, e);
}

static void hook(Class c, NSString *s, IMP n, IMP *o) {
    SEL sel = NSSelectorFromString(s);
    if (class_getInstanceMethod(c, sel)) MSHookMessageEx(c, sel, n, o);
    else AIFLog(@"gc page: no %@", s);
}

void AIFHookGameCenterPage(void) {
    static BOOL done;
    Class c = objc_getClass("GKServerWebViewController");
    if (done || !c) return;
    done = YES;
    hook(c, @"loadURL:", (IMP)h_load, (IMP *)&o_load);
    hook(c, @"processGameKitURLComponents:", (IMP)h_comp, (IMP *)&o_comp);
    hook(c, @"webView:didFailLoadWithError:", (IMP)h_fail, (IMP *)&o_fail);
    AIFLog(@"hooked game center page");
}

// self-test without an account: loads apple's scripts and styles in a hidden web view and looks if they work there.
// aif-roots notify com.aronsz26.appleidfix/gctest, only while the app is open
static void gcTest(CFNotificationCenterRef c, void *o, CFStringRef n, const void *obj, CFDictionaryRef i) {
    static id wv;
    Class k = NSClassFromString(@"UIWebView");
    if (!k) { AIFLog(@"gc test: no web view"); return; }
    NSString *b = @"https://static.gc.apple.com/htmlResources/current/";
    NSString *html = [NSString stringWithFormat:@"<html><head><link rel=stylesheet href='%@td-p2-account.cssz'><script src='%@td-frameworks-adframework.jsz'></script>"
        "<script src='%@td-p2-base.jsz'></script></head><body id=P2HClientHandoff></body></html>", b, b, b];
    wv = [[k alloc] init];
    ((void (*)(id, SEL, id, id))objc_msgSend)(wv, NSSelectorFromString(@"loadHTMLString:baseURL:"), html, [NSURL URLWithString:@"https://profile.gc.apple.com/"]);
    AIFLog(@"gc test: started");
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 12 * NSEC_PER_SEC), dispatch_get_main_queue(), ^{
        NSString *js = @"var s=document.styleSheets[0];'TDController '+typeof TDController+', css rules '+(s&&s.cssRules?s.cssRules.length:-1)";
        AIFLog(@"gc test: %@", ((id (*)(id, SEL, id))objc_msgSend)(wv, NSSelectorFromString(@"stringByEvaluatingJavaScriptFromString:"), js));
        wv = nil;
    });
}

void AIFInstallGameCenter(void) {
    static BOOL done;
    Class base = NSClassFromString(@"NSURLProtocol");
    if (done || !base) return;
    done = YES;
    // nothing else in this app uses our tls, and the protocol only takes static.gc.apple.com
    gsa_http_allow_apple(1);
    Class c = objc_allocateClassPair(base, "AIFGameCenterProtocol", 0);
    if (!c) return;
    Class meta = object_getClass(c);
    class_addMethod(meta, @selector(canInitWithRequest:), (IMP)gc_canInit, "c@:@");
    class_addMethod(meta, @selector(canonicalRequestForRequest:), (IMP)gc_canonical, "@@:@");
    class_addMethod(c, @selector(startLoading), (IMP)gc_start, "v@:");
    class_addMethod(c, @selector(stopLoading), (IMP)gc_stop, "v@:");
    class_addMethod(c, @selector(aifDeliver:), (IMP)gc_deliver, "v@:@");
    objc_registerClassPair(c);
    [base registerClass:c];
    CFNotificationCenterAddObserver(CFNotificationCenterGetDarwinNotifyCenter(), NULL, gcTest,
        CFSTR(AIF_DOMAIN "/gctest"), NULL, CFNotificationSuspensionBehaviorDeliverImmediately);
    AIFLog(@"gc page: url protocol on");
}
