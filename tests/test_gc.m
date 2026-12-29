// Copyright (c) 2026 aronsz26 / Classic Project. All rights reserved.
// Source available, see LICENSE: read only, no copying or changing without permission.
// Game Center page fix on the mac: apple's real scripts through the url protocol, no sign-in
#include "../tweak/AIFGameCenter.m"

static int fails, checks;
static NSMutableArray *g_log;
static BOOL g_on = YES;
#define OK(c, n) do { checks++; if (!(c)) fails++; printf("%s %s\n", (c) ? "ok  " : "FAIL", n); } while (0)

BOOL AIFEnabled(void) { return YES; }
BOOL AIFServiceOn(NSString *k) { return g_on; }
void AIFLog(NSString *f, ...) {
    va_list a; va_start(a, f);
    NSString *s = [[NSString alloc] initWithFormat:f arguments:a]; va_end(a);
    @synchronized(g_log) { [g_log addObject:s]; }
}
void MSHookMessageEx(Class c, SEL s, IMP n, IMP *o) { Method m = class_getInstanceMethod(c, s); *o = method_setImplementation(m, n); }

@interface GKServerWebViewController : NSObject @property int calls; @end
@implementation GKServerWebViewController
- (void)loadURL:(id)u { self.calls++; }
- (void)processGameKitURLComponents:(NSArray *)c { self.calls++; }
- (void)webView:(id)w didFailLoadWithError:(NSError *)e { self.calls++; }
@end

static NSData *get(NSString *u, NSHTTPURLResponse **r) {
    return [NSURLConnection sendSynchronousRequest:[NSURLRequest requestWithURL:[NSURL URLWithString:u]] returningResponse:r error:NULL];
}
static BOOL takes(NSString *u, NSString *method) {
    NSMutableURLRequest *q = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:u]];
    q.HTTPMethod = method;
    return gc_canInit(nil, NULL, q);
}

int main(void) { @autoreleasepool {
    g_log = [NSMutableArray new];
    NSString *b = @"https://static.gc.apple.com/htmlResources/current/";
    OK(takes(b, @"GET"), "takes static.gc.apple.com");
    OK(!takes(b, @"POST"), "not a POST");
    OK(!takes(@"https://profile.gc.apple.com/x", @"GET"), "not the page itself");
    OK(!takes(@"https://static.gc.apple.com.evil.example/x", @"GET"), "not a look-alike host");
    OK(!takes(@"http://static.gc.apple.com/x", @"GET"), "not plain http");
    g_on = NO; OK(!takes(b, @"GET"), "off when the switch is off"); g_on = YES;

    NSData *plain = [@"hello, not packed at all" dataUsingEncoding:NSUTF8StringEncoding];
    OK([AIFGunzip(plain) isEqual:plain], "plain data stays as it is");
    uint8_t bad[40] = {0x1f, 0x8b, 8}; memset(bad + 10, 0xff, 30);
    OK(AIFGunzip([NSData dataWithBytes:bad length:sizeof bad]) == nil, "broken gzip is an error, no crash");

    AIFInstallGameCenter();
    struct { const char *f, *type, *has; } t[] = {
        {"td-p2-base.jsz", "text/javascript", "function"}, {"td-frameworks-adframework.jsz", "text/javascript", "function"},
        {"td-p2-account.cssz", "text/css", "{"}, {"td-frameworks-adframework.cssz", "text/css", "{"},
        {"frameworks-all-devnavbar.cssz", "text/css", "{"}, {"images/common/btn_cancel.png", "image/png", NULL}};
    for (int i = 0; i < 6; i++) {
        NSHTTPURLResponse *r = nil;
        NSData *d = get([b stringByAppendingString:@(t[i].f)], &r);
        NSString *s = [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
        BOOL body = t[i].has ? [s rangeOfString:@(t[i].has)].location != NSNotFound : d.length > 8 && !memcmp(d.bytes, "\x89PNG", 4);
        OK(r.statusCode == 200 && [r.MIMEType isEqualToString:@(t[i].type)] && body, t[i].f);
    }
    NSHTTPURLResponse *r = nil;
    get([b stringByAppendingString:@"nope.jsz"], &r);
    OK(r.statusCode >= 400, "missing file keeps its error status");
    OK([[g_log componentsJoinedByString:@"\n"] rangeOfString:@"unpacked"].location != NSNotFound, "went through our tls");

    AIFHookGameCenterPage();
    GKServerWebViewController *c = [GKServerWebViewController new];
    [c loadURL:[NSURL URLWithString:@"https://profile.gc.apple.com/wp/profile_create_emulated?t=SECRET1"]];
    [c processGameKitURLComponents:@[@"status", @"5008", @"auth-token", @"SECRET2", @"player-id", @"SECRET3"]];
    [c processGameKitURLComponents:@[@"status"]];
    [c webView:nil didFailLoadWithError:[NSError errorWithDomain:@"NSURLErrorDomain" code:-1200 userInfo:nil]];
    NSString *all = [g_log componentsJoinedByString:@"\n"];
    OK(c.calls == 4, "original methods still run");
    OK([all rangeOfString:@"status 5008"].location != NSNotFound && [all rangeOfString:@"profile_create_emulated"].location != NSNotFound, "page and status in the log");
    OK([all rangeOfString:@"SECRET"].location == NSNotFound, "no token or player id in the log");
    printf("%s\n%d/%d game center checks ok\n", all.UTF8String, checks - fails, checks);
    return fails != 0;
} }
