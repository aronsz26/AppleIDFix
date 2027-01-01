// Copyright (c) 2026 aronsz26 / Classic Project. All rights reserved.
// Source available, see LICENSE: read only, no copying or changing without permission.
// alerts for failed and blocked sign-ins (AIFCore.m on the mac). apple, the clock and the alert window are fake
#import <Foundation/Foundation.h>
#include <unistd.h>

static double g_now = 1000;
static int g_ret;
static long g_ec;
static int g_logins, fails, checks;
static NSMutableArray *g_shown;

#define CFAbsoluteTimeGetCurrent() g_now
#define gsa_login fake_login
#define gsa_last_ec fake_ec
#define gsa_last_em fake_em
#define gsa_sms_start fake_sms
#define sleep(x) ((void)(x))
#define CFUserNotificationCreate fake_create
#define CFUserNotificationReceiveResponse fake_response
#define CFUserNotificationGetResponseValue fake_value
#include "../tweak/AIFCore.m"

int fake_login(gsa_session *s, const char *pw) { g_logins++; return g_ret; }
long fake_ec(gsa_session *s) { return g_ec; }
const char *fake_em(gsa_session *s) { return ""; }
int fake_sms(gsa_session *s, int *phone) { return GSA_ERR_HTTP; }
CFUserNotificationRef fake_create(CFAllocatorRef a, CFTimeInterval t, CFOptionFlags f, SInt32 *err, CFDictionaryRef d) {
    NSDictionary *n = (__bridge NSDictionary *)d;
    @synchronized(g_shown) {
        [g_shown addObject:[NSString stringWithFormat:@"%@|%@", n[(__bridge id)kCFUserNotificationAlertHeaderKey], n[(__bridge id)kCFUserNotificationAlertMessageKey]]];
    }
    return (CFUserNotificationRef)CFRetain(CFSTR("alert"));
}
SInt32 fake_response(CFUserNotificationRef n, CFTimeInterval t, CFOptionFlags *f) { *f = 0; return 0; }
CFStringRef fake_value(CFUserNotificationRef n, CFStringRef k, CFIndex i) { return NULL; }

// one sign-in, returns the alerts it showed
static NSArray *try(NSString *user, NSString *pw, int ret, long ec) {
    g_ret = ret; g_ec = ec;
    [g_shown removeAllObjects];
    AIFPetForTimeout(user, pw, 5);
    usleep(60000);
    @synchronized(g_shown) { return [g_shown copy]; }
}

static void check(const char *name, BOOL ok, NSArray *got) {
    checks++;
    if (ok) return;
    fails++;
    printf("FAIL %s: %s\n", name, got.description.UTF8String);
}
static BOOL one(NSArray *a, NSString *t) { return a.count == 1 && [a[0] rangeOfString:t].length; }

int main(void) {
    @autoreleasepool {
        g_shown = [NSMutableArray new];
        [NSProcessInfo processInfo].processName = @"Preferences";
        NSArray *a;
        a = try(@"a@x.at", @"bad", GSA_ERR_SERVER, -22406); check("wrong password: ios says it", a.count == 0, a);
        g_now += 10; a = try(@"a@x.at", @"bad", GSA_ERR_SERVER, -22406);
        check("same password waits", one(a, @"again in 15 minutes") && g_logins == 1, a);
        g_now += 1; a = try(@"a@x.at", @"bad", 0, 0); check("not twice at once", a.count == 0, a);
        g_now += 840; a = try(@"a@x.at", @"bad", 0, 0); check("time counts down", one(a, @"again in 1 minute."), a);
        a = try(@"a@x.at", @"other", GSA_ERR_SERVER, -20970);
        check("other password goes through", one(a, @"error -20970") && g_logins == 2, a);
        g_now += 60; a = try(@"a@x.at", @"bad", GSA_ERR_SERVER, -22406); check("over after 15 min", a.count == 0 && g_logins == 3, a);

        a = try(@"b@x.at", @"p", GSA_ERR_SERVER, -29004); check("-29004", one(a, @"error -29004"), a);
        g_now += 10; a = try(@"b@x.at", @"p", GSA_ERR_SERVER, -29004); check("-29004 again, no wait", one(a, @"error -29004") && g_logins == 5, a);
        a = try(@"c@x.at", @"p", GSA_ERR_SERVER, -20209); check("locked", one(a, @"Apple Account Locked"), a);
        g_now += 60; a = try(@"c@x.at", @"new", 0, 0); check("locked waits, any password", one(a, @"again here in 14 minutes") && g_logins == 6, a);
        a = try(@"d@x.at", @"p", GSA_ERR_SERVER, -27952); check("newer device", one(a, @"newer devices"), a);
        g_now += 60; a = try(@"d@x.at", @"p", 0, 0); check("newer device waits", one(a, @"again in 14 minutes"), a);
        a = try(@"e@x.at", @"p", GSA_NEED_2FA_SMS, 0); check("no sms", one(a, @"Text Message Codes"), a);
        g_now += 60; a = try(@"e@x.at", @"p", 0, 0); check("no sms waits", one(a, @"text message to e@x.at. You can try again in 14"), a);

        // daemons try again by themselves
        [NSProcessInfo processInfo].processName = @"accountsd";
        try(@"f@x.at", @"p", GSA_ERR_SERVER, -22406);
        int n = 0;
        for (int i = 0; i < 20; i++) { g_now += 30; n += try(@"f@x.at", @"p", GSA_ERR_SERVER, -22406).count; }
        check("daemon: one alert for 20 tries", n == 1, @[@(n)]);
        try(@"f@x.at", @"q", GSA_ERR_SERVER, -22406);
        g_now += 10; a = try(@"f@x.at", @"q", 0, 0); check("daemon: new password, new alert", one(a, @"Please Wait"), a);
        // no answer from apple: a daemon waits ten seconds, without a word
        int l = g_logins;
        a = try(@"g@x.at", @"p", GSA_ERR_HTTP, 0); g_now += 2; a = try(@"g@x.at", @"p", GSA_ERR_HTTP, 0);
        check("daemon: no answer, not again at once", g_logins == l + 1 && a.count == 0, a);
        g_now += 9; try(@"g@x.at", @"p", GSA_ERR_HTTP, 0); check("ten seconds later", g_logins == l + 2, nil);
        g_now += 2; try(@"g@x.at", @"r", GSA_ERR_HTTP, 0); check("another password goes at once", g_logins == l + 3, nil);
        g_now += 2; try(@"f@x.at", @"q", 0, 0); g_now += 20;
        [NSProcessInfo processInfo].processName = @"Preferences";
        try(@"h@x.at", @"p", GSA_ERR_HTTP, 0); g_now += 1; try(@"h@x.at", @"p", GSA_ERR_HTTP, 0);
        check("in an app somebody tapped: goes", g_logins == l + 5, nil);
        g_now += 20; a = try(@"k@x.at", @"p", GSA_ERR_ANISETTE, 0); check("service away: says so", one(a, @"sign-in service didn't answer"), a);
        a = try(@"k@x.at", @"p2", GSA_ERR_PROTO, -1); check("apple busy: says so", one(a, @"Apple's sign-in server"), a);
        // many at once: one login
        l = g_logins; g_ret = GSA_ERR_SERVER; g_ec = -22406;
        dispatch_apply(12, dispatch_get_global_queue(0, 0), ^(size_t i) { AIFPetForTimeout(@"i@x.at", @"p", 5); });
        check("twelve callers at once, one login", g_logins == l + 1, @[@(g_logins - l)]);
        printf("%d/%d alert checks ok\n", checks - fails, checks);
    }
    return fails ? 1 : 0;
}
