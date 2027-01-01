// Copyright (c) 2026 aronsz26 / Classic Project. All rights reserved.
// Source available, see LICENSE: read only, no copying or changing without permission.
#import "AIFCore.h"
#include <sys/stat.h>

#include <CommonCrypto/CommonDigest.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>
#include <notify.h>
#include "gsa.h"
#include "gsa_crypto.h"
#include "gsa_http.h"

// CFUserNotification isn't in the iOS sdk headers
typedef struct __CFUserNotification *CFUserNotificationRef;
extern CFUserNotificationRef CFUserNotificationCreate(CFAllocatorRef, CFTimeInterval, CFOptionFlags, SInt32 *, CFDictionaryRef);
extern SInt32 CFUserNotificationReceiveResponse(CFUserNotificationRef, CFTimeInterval, CFOptionFlags *);
extern CFStringRef CFUserNotificationGetResponseValue(CFUserNotificationRef, CFStringRef, CFIndex);
extern const CFStringRef kCFUserNotificationAlertHeaderKey;
extern const CFStringRef kCFUserNotificationAlertMessageKey;
extern const CFStringRef kCFUserNotificationDefaultButtonTitleKey;
extern const CFStringRef kCFUserNotificationAlternateButtonTitleKey;
extern const CFStringRef kCFUserNotificationTextFieldTitlesKey;
extern const CFStringRef kCFUserNotificationTextFieldValuesKey;
#define kCFUserNotificationPlainAlertLevel 3
#define kCFUserNotificationDefaultResponse 0

static NSDictionary *g_prefs;
static NSMutableDictionary *g_cache; // key -> @{pet, exp, adsid}
static NSMutableDictionary *g_bad;   // key -> @{until, why}: not trying again before that
static BOOL g_oldVersion;
enum { BAD_PASSWORD = 1, BAD_SMS, BAD_NEWER_DEVICE, BAD_SHORT };
#define AIF_BAD_PW_WAIT 900
// apple locked the account: leave it alone in every process. user hash -> until, no id or password inside
#define AIF_LOCKED_WAIT 900
#define AIF_LOCKED_FILE @"/var/mobile/Library/Caches/GameKit/aif-locked.plist"
static NSMutableDictionary *g_locked;
static dispatch_queue_t g_gsaq;

// sandboxed daemons (gamed) cannot read /var/mobile/Library/Preferences, but they can read their
// own cache folder. processes that can read the real prefs leave a copy there.
#define AIF_PREFS_MAIN @"/var/mobile/Library/Preferences/" AIF_DOMAIN ".plist"
#define AIF_PREFS_GK   @"/var/mobile/Library/Caches/GameKit/" AIF_DOMAIN ".plist"

static id prefsLock(void);

void AIFLoadPrefs(void) {
    NSDictionary *d = [NSDictionary dictionaryWithContentsOfFile:AIF_PREFS_MAIN];
    // no prefs file at all (normally postinst makes one via aif-roots prefs-init): processes running as
    // mobile create it, so the per-device anisette works without opening the settings first. never as
    // root, the file has to stay writable for Preferences.
    if (!d && getuid() == 501) d = @{};
    if (d && ![d[@"deviceID"] length]) {
        // random id for the per-device anisette service, made once, nothing personal in it
        uint8_t r[16];
        arc4random_buf(r, sizeof r);
        NSMutableString *hex = [NSMutableString string];
        for (int i = 0; i < 16; i++) [hex appendFormat:@"%02x", r[i]];
        NSMutableDictionary *m = [d mutableCopy];
        m[@"deviceID"] = hex;
        if ([m writeToFile:AIF_PREFS_MAIN atomically:YES]) d = m;
    }
    if (d) {
        NSDictionary *old = [NSDictionary dictionaryWithContentsOfFile:AIF_PREFS_GK];
        if (![old isEqualToDictionary:d] && [[NSFileManager defaultManager] fileExistsAtPath:@"/var/mobile/Library/Caches/GameKit"])
            [d writeToFile:AIF_PREFS_GK atomically:YES];
    } else {
        d = [NSDictionary dictionaryWithContentsOfFile:AIF_PREFS_GK];
    }
    NSDictionary *n = [d copy] ?: @{};
    // reloads come from the darwin notification while other threads read
    @synchronized(prefsLock()) { g_prefs = n; }
}

static id prefsLock(void) {
    static id l;
    static dispatch_once_t o;
    dispatch_once(&o, ^{ l = [NSObject new]; });
    return l;
}

static NSString *ask2(NSString *title, NSString *msg, BOOL field, BOOL info);

static id pref(NSString *k, id def) {
    NSDictionary *p;
    @synchronized(prefsLock()) { p = g_prefs; }
    return p[k] ?: def;
}

// active right after installing
BOOL AIFEnabled(void) { return [pref(@"enabled", @YES) boolValue]; }
BOOL AIFServiceOn(NSString *k) { return [pref([@"svc_" stringByAppendingString:k], @YES) boolValue]; }

// apple ids in the log as a***@domain, people post logs
NSString *AIFMask(NSString *s) {
    if (![s isKindOfClass:[NSString class]] || !s.length) return s;
    NSRange at = [s rangeOfString:@"@"];
    NSString *head = [s substringToIndex:1];
    return at.location == NSNotFound ? [head stringByAppendingString:@"***"]
                                     : [NSString stringWithFormat:@"%@***%@", head, [s substringFromIndex:at.location]];
}

void AIFLog(NSString *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    NSLog(@"[AppleIDFix] %@", s);
    // no usb syslog on the test phone, so also append to a file (sandboxed daemons may not get there).
    // capped: past 512 KB the file becomes .old and a new one starts
    const char *paths[] = {"/var/mobile/Library/Logs/AppleIDFix.log", "/var/mobile/Library/Caches/GameKit/AppleIDFix.log",
#ifndef AIF_NOFT
                           "/var/mobile/Library/Caches/com.apple.VideoConference/AppleIDFix.log",  // mediaserverd
#endif
    };
    FILE *f = NULL;
    for (size_t i = 0; i < sizeof paths / sizeof *paths && !f; i++) {
        struct stat st;
        if (!stat(paths[i], &st) && st.st_size > 512 * 1024) {
            char old[160];
            snprintf(old, sizeof old, "%s.old", paths[i]);
            rename(paths[i], old);
        }
        f = fopen(paths[i], "a");
    }
    // sandboxed apps (find my friends in /var/mobile/Applications): the app's own Library/Caches
    if (!f) {
        NSString *own = [NSHomeDirectory() stringByAppendingPathComponent:@"Library/Caches/AppleIDFix.log"];
        f = fopen(own.fileSystemRepresentation, "a");
    }
    if (f) {
        time_t t = time(NULL);
        char ts[16];
        strftime(ts, sizeof ts, "%H:%M:%S", localtime(&t));
        fprintf(f, "%s %s[%d] %s\n", ts, [NSProcessInfo processInfo].processName.UTF8String, getpid(), s.UTF8String);
        fclose(f);
    }
}

// the service can't know where the device is and always says UTC. send the device's real time zone, in the
// same short form ios and macos use ("GMT+1", "PST"). goes to apple only, our service never sees it.
static NSDictionary *withTimeZone(NSDictionary *an) {
    Class tz = NSClassFromString(@"NSTimeZone");  // other framework on iOS 6 than in the sdk
    [tz resetSystemTimeZone];
    NSString *ab = [[tz systemTimeZone] abbreviation];
    if (!an || !ab.length) return an;
    NSMutableDictionary *m = [an mutableCopy];
    for (NSString *k in an)
        if ([k caseInsensitiveCompare:@"X-Apple-I-TimeZone"] == NSOrderedSame) m[k] = ab;
    return m;
}

NSDictionary *AIFAnisette(void) {
    NSString *url = AIF_DEFAULT_ANISETTE;
#ifdef DEBUG
    // test servers only in debug builds, release always uses ours
    if ([pref(@"anisetteURL", @"") length]) url = pref(@"anisetteURL", @"");
#endif
    gsa_anisette_url au;  // per call, several threads fetch at once
    memset(&au, 0, sizeof au);
    au.client = AIF_CLIENT;
    snprintf(au.url, sizeof au.url, "%s", url.UTF8String);
    // per-device service (our public one): the first call may provision this device's identity,
    // which sends two requests straight to gsa.apple.com
    NSString *dev = pref(@"deviceID", @"");
    // the public service only knows the per-device mode
    if (dev.length == 32) {
        snprintf(au.device, sizeof au.device, "%s", dev.UTF8String);
        gsa_http_allow_apple(1);
    }
    NSDictionary *an = CFBridgingRelease(gsa_anisette_from_url(&au));
    if (!an) AIFLog(@"anisette: none (service status %d)", au.last_status);
    g_oldVersion = au.last_status == 426;  // has its own notice
    if (au.last_status == 426) {
        static dispatch_once_t once;
        dispatch_once(&once, ^{
            dispatch_async(dispatch_get_global_queue(0, 0), ^{
                ask2(@"Update AppleIDFix Classic", @"This version can't sign in anymore. Please install the update in Cydia, then try again.", NO, YES);
            });
        });
    }
    return withTimeZone(an);
}

void AIFDecorate(NSMutableURLRequest *r) {
    NSDictionary *an = AIFAnisette();
    if (!an) { AIFLog(@"no anisette for %@", r.URL.host); return; }
    // the windows anisette needs the windows X-MMe-Client-Info next to it: with the device's own iPhone
    // one loginDelegates answers status 1 ("try again later") and imessage never gets its token.
    // pref keepDeviceClientInfo (default off) keeps the iPhone one, only for debugging.
    BOOL keepCI = [[NSDictionary dictionaryWithContentsOfFile:@"/var/mobile/Library/Preferences/" AIF_DOMAIN ".plist"][@"keepDeviceClientInfo"] ?: @NO boolValue];
    for (NSString *k in an) {
        if (keepCI && [k caseInsensitiveCompare:@"X-MMe-Client-Info"] == NSOrderedSame &&
            [r valueForHTTPHeaderField:@"X-MMe-Client-Info"].length)
            continue;
        [r setValue:an[k] forHTTPHeaderField:k];
    }
}

static CFDictionaryRef anisette_cb(void *ctx) {
    return (CFDictionaryRef)CFBridgingRetain(AIFAnisette());
}

// sandboxed daemons (gamed) may not open a CFUserNotification. they hand the question to SpringBoard:
// request file in gamed's cache folder (both can reach it), darwin notification, answer file back.
#define AIF_ASK_DIR @"/var/mobile/Library/Caches/GameKit"
static NSString *askViaSpringBoard(NSString *title, NSString *msg, BOOL field, BOOL info) {
    NSString *rid = [[NSUUID UUID] UUIDString];
    NSString *req = [AIF_ASK_DIR stringByAppendingPathComponent:@"aif-ask.plist"];
    NSString *ans = [AIF_ASK_DIR stringByAppendingPathComponent:[NSString stringWithFormat:@"aif-answer-%@.plist", rid]];
    if (![@{@"id": rid, @"title": title, @"message": msg, @"field": @(field), @"info": @(info), @"t": @(time(NULL))} writeToFile:req atomically:YES]) {
        AIFLog(@"ask: cannot write request");
        return nil;
    }
    notify_post("com.aronsz26.appleidfix/ask");
    AIFLog(@"ask: handed to SpringBoard");
    for (int i = 0; i < 360; i++) {  // 3 min
        usleep(500000);
        NSDictionary *a = [NSDictionary dictionaryWithContentsOfFile:ans];
        if (!a) continue;
        [[NSFileManager defaultManager] removeItemAtPath:ans error:NULL];
        return [a[@"ok"] boolValue] ? (a[@"value"] ?: @"") : nil;
    }
    AIFLog(@"ask: no answer from SpringBoard");
    return nil;
}

// info: only an OK button
static NSString *ask2(NSString *title, NSString *msg, BOOL field, BOOL info) {
    // gamed is sandboxed, its alerts never show up
    if ([[NSProcessInfo processInfo].processName isEqualToString:@"gamed"]) return askViaSpringBoard(title, msg, field, info);
    NSMutableDictionary *d = [@{
        (__bridge id)kCFUserNotificationAlertHeaderKey: title,
        (__bridge id)kCFUserNotificationAlertMessageKey: msg,
        (__bridge id)kCFUserNotificationDefaultButtonTitleKey: @"OK",
        (__bridge id)kCFUserNotificationAlternateButtonTitleKey: @"Cancel",
    } mutableCopy];
    if (info) [d removeObjectForKey:(__bridge id)kCFUserNotificationAlternateButtonTitleKey];
    if (field) d[(__bridge id)kCFUserNotificationTextFieldTitlesKey] = @[@"Code"];
    SInt32 err = 0;
    CFUserNotificationRef n = CFUserNotificationCreate(NULL, 180, kCFUserNotificationPlainAlertLevel, &err, (__bridge CFDictionaryRef)d);
    if (!n) return askViaSpringBoard(title, msg, field, info);
    CFOptionFlags resp = 0;
    if (CFUserNotificationReceiveResponse(n, 180, &resp) != 0) {
        CFRelease(n);
        return askViaSpringBoard(title, msg, field, info);
    }
    NSString *v = nil;
    if ((resp & 3) == kCFUserNotificationDefaultResponse)
        v = field ? [(__bridge NSString *)CFUserNotificationGetResponseValue(n, kCFUserNotificationTextFieldValuesKey, 0) copy] : @"";
    CFRelease(n);
    return v;
}

static NSString *ask(NSString *title, NSString *msg, BOOL field) { return ask2(title, msg, field, NO); }

NSString *AIFAskUser(NSString *title, NSString *msg, BOOL field) {
    return ask(title, msg, field);
}

static NSString *cacheKey(NSString *user, NSString *pw) {
    NSData *d = [[NSString stringWithFormat:@"%@\n%@", user.lowercaseString, pw] dataUsingEncoding:NSUTF8StringEncoding];
    unsigned char h[32];
    CC_SHA256(d.bytes, (CC_LONG)d.length, h);
    char hex[33];
    gsa_hex(h, 16, hex);
    return @(hex);
}

static void petLogin(NSString *user, NSString *password, NSString *key);

static void tell(NSString *title, NSString *msg) {
    dispatch_async(dispatch_get_global_queue(0, 0), ^{ ask2(title, msg, NO, YES); });
}

void AIFTell(NSString *title, NSString *msg) { tell(title, msg); }

static BOOL isDaemon(void) {
    return [@[@"accountsd", @"imagent", @"gamed", @"apsd", @"itunesstored", @"aosnotifyd"] containsObject:[NSProcessInfo processInfo].processName];
}

// alert about a sign-in that failed or has to wait. in an app somebody just tapped sign in, so show it
// every time. daemons try again on their own for hours: once per hour and password, or it never stops
static void tellFailed(NSString *key, NSString *kind, BOOL always, NSString *title, NSString *msg) {
    static NSMutableDictionary *last;
    static BOOL open;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ last = [NSMutableDictionary new]; });
    BOOL daemon = isDaemon();
    NSString *k = [kind stringByAppendingString:key];
    @synchronized(last) {
        double now = CFAbsoluteTimeGetCurrent(), ago = last[k] ? now - [last[k] doubleValue] : -1;
        if (!always && (open || (ago >= 0 && ago < (daemon ? 3600 : 5)))) return;
        last[k] = @(now);
        open = YES;
    }
    AIFLog(@"alert: %@", kind);
    dispatch_async(dispatch_get_global_queue(0, 0), ^{
        ask2(title, msg, NO, YES);
        @synchronized(last) { open = NO; }
    });
}

static NSString *minutes(double left) {
    int m = (int)((left + 59) / 60);
    return m <= 1 ? @"1 minute" : [NSString stringWithFormat:@"%d minutes", m];
}

// with g_cache locked
static void dropOld(void) {
    for (NSString *k in g_bad.allKeys) if ([g_bad[k][@"until"] doubleValue] <= CFAbsoluteTimeGetCurrent()) [g_bad removeObjectForKey:k];
}
static void setBad(NSString *key, int why) {
    @synchronized(g_cache) { dropOld(); g_bad[key] = @{@"until": @(CFAbsoluteTimeGetCurrent() + AIF_BAD_PW_WAIT), @"why": @(why)}; }
}

// canceled, no answer, apple busy: a daemon that asks again right away would send the password (and the code window) again.
// ten seconds, and nothing to tell. in an app somebody tapped, that goes through
static void setShort(NSString *key) {
    if (!isDaemon()) return;
    @synchronized(g_cache) {
        double until = CFAbsoluteTimeGetCurrent() + 10;
        dropOld();
        if ([g_bad[key][@"until"] doubleValue] < until) g_bad[key] = @{@"until": @(until), @"why": @(BAD_SHORT)};
    }
}

static void tellWait(NSString *user, NSString *key, int why, double left) {
    if (why == BAD_SHORT) return;
    NSString *m = minutes(left), *msg;
    if (why == BAD_SMS)
        msg = [NSString stringWithFormat:@"Apple didn't send a text message to %@. You can try again in %@.", user, m];
    else if (why == BAD_NEWER_DEVICE)
        msg = [NSString stringWithFormat:@"Apple only lets %@ sign in on newer devices. You can try again in %@.\n\n"
            @"If Advanced Data Protection is on, turn it off on a newer iPhone, iPad or Mac first.", user, m];
    else
        msg = [NSString stringWithFormat:@"Apple said this password for %@ is wrong. You can try the same password again in %@.\n\n"
            @"If it was a typo, enter the correct password now. The wait is there so Apple doesn't lock your account.", user, m];
    tellFailed(key, @"wait", NO, @"Please Wait", msg);
}

static double lockedLeft(NSString *user) {
    NSString *k = cacheKey(user, @"");
    @synchronized(g_cache) {
        double u = [g_locked[k] doubleValue];
        id f = [NSDictionary dictionaryWithContentsOfFile:AIF_LOCKED_FILE][k];
        if ([f isKindOfClass:[NSNumber class]]) u = MAX(u, [f doubleValue]);
        double left = u - CFAbsoluteTimeGetCurrent();
        return left > 0 && left <= AIF_LOCKED_WAIT ? left : 0;  // clock changes must not block forever
    }
}

static void setLocked(NSString *user) {
    @synchronized(g_cache) {
        NSNumber *until = @(CFAbsoluteTimeGetCurrent() + AIF_LOCKED_WAIT);
        g_locked[cacheKey(user, @"")] = until;
        NSMutableDictionary *f = [NSMutableDictionary dictionaryWithContentsOfFile:AIF_LOCKED_FILE] ?: [NSMutableDictionary dictionary];
        f[cacheKey(user, @"")] = until;
        if (![f writeToFile:AIF_LOCKED_FILE atomically:YES]) AIFLog(@"locked: no shared note, only this process waits");
    }
    // ios itself only says "incorrect password" here
    tellFailed(cacheKey(user, @""), @"locked", YES, @"Apple Account Locked",
        [NSString stringWithFormat:@"Apple locked %@ for security reasons. Your password may still be correct.\n\n"
            @"Unlock it at iforgot.apple.com on another device. Then wait 15 minutes before you sign in here again.", user]);
}

static NSString *cachedPet(NSString *user, NSString *password) {
    @synchronized(g_cache) {
        NSDictionary *c = g_cache[cacheKey(user, password)];
        if (c && [c[@"exp"] doubleValue] > CFAbsoluteTimeGetCurrent()) return c[@"pet"];
    }
    return nil;
}

// runs gsa (+2fa alert) on a background queue. the caller waits at most `timeout` s, so a pending
// 2fa code never blocks the request thread into the watchdog. a timed-out login keeps running and
// caches the pet for the next attempt. one login per user/password at a time.
NSString *AIFPetForTimeout(NSString *user, NSString *password, double timeout) {
    if (!user.length || !password.length) return nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        g_cache = [NSMutableDictionary new];
        g_bad = [NSMutableDictionary new];
        g_locked = [NSMutableDictionary new];
        g_gsaq = dispatch_queue_create("aif.gsa", NULL);
    });
    NSString *hit = cachedPet(user, password);
    if (hit) return hit;

    double locked = lockedLeft(user);
    if (locked > 0) {
        AIFLog(@"apple locked this account, not trying (%.0f s left)", locked);
        tellFailed(cacheKey(user, @""), @"locked", NO, @"Please Wait",
            [NSString stringWithFormat:@"Apple locked %@ for security reasons. You can try again here in %@.\n\n"
                @"Unlock it first at iforgot.apple.com on another device.", user, minutes(locked)]);
        return nil;
    }

    NSString *key = cacheKey(user, password);
    // daemons retry on their own (our dead end looks like a network error to them). every retry with
    // the same wrong password would count towards apple locking the id, so wait before trying it again
    @synchronized(g_cache) {
        double left = [g_bad[key][@"until"] doubleValue] - CFAbsoluteTimeGetCurrent();
        if (left > 0) {
            AIFLog(@"failed a moment ago, not trying again yet (%.0f s left)", left);
            tellWait(user, key, [g_bad[key][@"why"] intValue], left);
            return nil;
        }
    }
    // key -> group of the running login, so a second caller wakes up when it ends
    static NSMutableDictionary *inflight;
    static dispatch_once_t io;
    dispatch_once(&io, ^{ inflight = [NSMutableDictionary new]; });
    dispatch_group_t g;
    @synchronized(inflight) {
        g = inflight[key];
        if (!g) {
            g = dispatch_group_create();
            inflight[key] = g;
            dispatch_group_async(g, g_gsaq, ^{
                // the one before us may just have finished, after we looked
                BOOL again;
                @synchronized(g_cache) { again = [g_bad[key][@"until"] doubleValue] > CFAbsoluteTimeGetCurrent(); }
                if (!again && !cachedPet(user, password) && lockedLeft(user) <= 0) petLogin(user, password, key);
                @synchronized(inflight) { [inflight removeObjectForKey:key]; }
            });
        }
    }
    dispatch_group_wait(g, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(timeout * NSEC_PER_SEC)));
    return cachedPet(user, password);
}

BOOL AIFHasPet(NSString *user, NSString *password) {
    return user.length && password.length && g_cache && cachedPet(user, password) != nil;
}

NSString *AIFPetFor(NSString *user, NSString *password) {
    // on the main thread cap the wait well under the ~20s watchdog
    return AIFPetForTimeout(user, password, [NSThread isMainThread] ? 12 : 90);
}

// sends the code, asks for it (again when it was wrong, 3 times at most) and signs in with it.
// code: already typed behind the password, else nil
static int secondFactor(gsa_session *s, int need, NSString *user, NSString *pw, NSString *code, NSString *key) {
    BOOL sms = need == GSA_NEED_2FA_SMS;
    int phone = 1, sent = GSA_OK;
    if (!code) {
        for (int i = 0; i < 2; i++) {
            if (i) sleep(2);
            sent = sms ? gsa_sms_start(s, &phone) : gsa_2fa_request_push(s);
            AIFLog(@"%s code: request -> %s %s", sms ? "sms" : "device", gsa_strerror(sent), sent ? gsa_last_em(s) : "");
            if (sent == GSA_OK) break;
        }
        if (sent != GSA_OK && sms) {
            // ios would only say "can't connect", and its daemons try again and again
            setBad(key, BAD_SMS);
            tell(@"Text Message Codes", [NSString stringWithFormat:@"Apple didn't send a text message to %@. Please try again later.\n\n"
                @"It also works with an Apple account that is signed in on a newer iPhone, iPad or Mac.", user]);
            return need;
        }
    }
    NSString *msg = sms ? [NSString stringWithFormat:@"Enter the verification code sent by text message for %@.", user]
        : sent == GSA_OK ? [NSString stringWithFormat:@"Enter the verification code shown on your other device for %@.", user]
        : [NSString stringWithFormat:@"Apple didn't send a code for %@. Get one on a newer iPhone, iPad or Mac: Settings, your name, Sign-In & Security, Get Verification Code.", user];
    for (int i = 0; i < 3; i++) {
        if (!code) code = ask(@"Apple ID Verification", msg, YES);
        if (!code.length) { AIFLog(@"code: canceled"); return need; }
        int v = sms ? gsa_sms_submit(s, phone, code.UTF8String) : gsa_2fa_submit_code(s, code.UTF8String);
        AIFLog(@"code: %s (ec %ld) %s", gsa_strerror(v), gsa_last_ec(s), v ? gsa_last_em(s) : "");
        if (v == GSA_OK) return gsa_login(s, pw.UTF8String);
        // wrong code: device -21669, sms http 4xx. anything else (network, no answer) won't get better by typing again
        if (!(v == GSA_ERR_HTTP || (v == GSA_ERR_SERVER && gsa_last_ec(s) == -21669))) return need;
        code = nil;
        msg = [NSString stringWithFormat:@"That code was not correct. Enter the verification code for %@ again.", user];
    }
    return need;
}

static void petLogin(NSString *user, NSString *password, NSString *key) {
    @autoreleasepool {
        __block NSString *pet = nil;
        {
            NSString *pw = password, *code = nil;
        if ([pref(@"codeMode", @"ask") isEqual:@"appended"]) {
            char *p = NULL, *cd = NULL;
            if (gsa_split_appended_code(password.UTF8String, &p, &cd)) {
                NSString *a = [NSString stringWithUTF8String:p], *b = [NSString stringWithUTF8String:cd];
                if (a && b) { pw = a; code = b; }
                memset(p, 0, strlen(p));
            }
            free(p); free(cd);
        }
        gsa_http_allow_apple(1);
        gsa_session *s = gsa_session_create(user.UTF8String);
        gsa_session_set_anisette(s, anisette_cb, NULL);
#ifdef DEBUG
        NSString *ua = pref(@"userAgent", @"");
        if (ua.length) gsa_session_set_user_agent(s, ua.UTF8String);
#endif
        int r = gsa_login(s, pw.UTF8String);
        AIFLog(@"gsa login: %s (ec %ld)", gsa_strerror(r), gsa_last_ec(s));
        if (r == GSA_NEED_2FA_DEVICE || r == GSA_NEED_2FA_SMS) r = secondFactor(s, r, user, pw, code, key);
        if (r == GSA_OK && gsa_pet(s)) {
            pet = [(__bridge NSString *)gsa_pet(s) copy];
            NSString *adsid = [(__bridge NSString *)gsa_adsid(s) copy] ?: @"";
            @synchronized(g_cache) { g_cache[user.lowercaseString] = adsid; }
            AIFLog(@"got pet (%lu chars)", (unsigned long)pet.length);
        } else {
            long ec = gsa_last_ec(s);
            AIFLog(@"no pet: %s ec %ld %s", gsa_strerror(r), ec, gsa_last_em(s));
            // -20209 / -20751: locked by apple. the daemons would go on trying for minutes
            if (r == GSA_ERR_SERVER && (ec == -20209 || ec == -20751)) setLocked(user);
            // -22406 / -20101: apple id or password wrong
            if (r == GSA_ERR_SERVER && (ec == -22406 || ec == -20101)) setBad(key, BAD_PASSWORD);
            // ios would show both as a wrong password. -20970: no such apple id, or apple wants something new in the request
            if (r == GSA_ERR_SERVER && ec == -20970)
                tellFailed(key, @"-20970", NO, @"Can't Sign In", [NSString stringWithFormat:@"Apple didn't accept the sign-in for %@ (error -20970).\n\n"
                    @"Check that the Apple ID is spelled correctly. If it is, please send a report in Settings > AppleIDFix Classic.", user]);
            // -29004: apple doesn't like the machine identity from our service
            if (r == GSA_ERR_SERVER && ec == -29004)
                tellFailed(key, @"-29004", NO, @"Can't Sign In", [NSString stringWithFormat:@"Apple refused the sign-in for %@ (error -29004). This is not about your password.\n\n"
                    @"Try again in a few minutes. If it keeps happening, please send a report in Settings > AppleIDFix Classic.", user]);
            // nobody answered: ios makes "incorrect password" or nothing at all out of it
            if (r == GSA_ERR_ANISETTE && !g_oldVersion)
                tellFailed(key, @"service", NO, @"Can't Sign In", @"The AppleIDFix sign-in service didn't answer. This is not about your password.\n\n"
                    @"Check your internet connection and try again in a few minutes.");
            if (r == GSA_ERR_TRANSPORT || r == GSA_ERR_HTTP || r == GSA_ERR_PROTO)
                tellFailed(key, @"apple", NO, @"Can't Sign In", @"Apple's sign-in server didn't answer properly. Your password may be correct.\n\n"
                    @"Check your internet connection and try again in a few minutes.");
            // -27952: apple wants a newer device for this account. never works from here, so say it once and slow down
            if (r == GSA_ERR_SERVER && ec == -27952) {
                setBad(key, BAD_NEWER_DEVICE);
                static dispatch_once_t once;
                dispatch_once(&once, ^{ tell(@"Can't Sign In", [NSString stringWithFormat:@"Apple only lets %@ sign in on newer devices.\n\n"
                    @"This can happen when Advanced Data Protection is on. You can turn it off on a newer iPhone, iPad or Mac, or use another Apple account here.", user]); });
            }
        }
        gsa_session_free(s);
        }
        if (!pet) setShort(key);
        if (pet) {
            @synchronized(g_cache) {
                NSString *adsid = g_cache[user.lowercaseString] ?: @"";
                g_cache[key] = @{@"pet": pet, @"exp": @(CFAbsoluteTimeGetCurrent() + 240), @"adsid": adsid};
            }
        }
    }
}

NSString *AIFAdsidFor(NSString *user) {
    if (!g_cache) return nil;
    @synchronized(g_cache) { return g_cache[user.lowercaseString]; }
}

BOOL AIFParseBasic(NSString *auth, NSString **user, NSString **pw) {
    if (![auth hasPrefix:@"Basic "]) return NO;
    // no NSData base64 api on iOS 6
    size_t n = 0;
    uint8_t *raw = gsa_b64_decode([auth substringFromIndex:6].UTF8String, &n);
    NSString *s = raw ? [[NSString alloc] initWithBytes:raw length:n encoding:NSUTF8StringEncoding] : nil;
    if (raw) { memset(raw, 0, n); free(raw); }
    NSRange c = [s rangeOfString:@":"];
    if (c.location == NSNotFound) return NO;
    *user = [s substringToIndex:c.location];
    *pw = [s substringFromIndex:c.location + 1];
    return YES;
}

NSString *AIFMakeBasic(NSString *user, NSString *pw) {
    NSData *d = [[NSString stringWithFormat:@"%@:%@", user, pw] dataUsingEncoding:NSUTF8StringEncoding];
    char *b = gsa_b64_encode(d.bytes, d.length);
    NSString *r = b ? [@"Basic " stringByAppendingString:@(b)] : nil;
    free(b);
    return r;
}

// called from the prefs bundle (dlsym), the tweak is loaded in Preferences. our mbedtls client because
// ios 6's own tls can't reach cloudflare. not an apple host, so the apple switch doesn't matter
__attribute__((visibility("default"))) int AIFPostReport(CFDataRef gz, CFDataRef *answer) {
    if (answer) *answer = NULL;
    if (!gz) return -1;
    NSDictionary *h = @{@"Content-Type" : @"application/gzip", @"User-Agent" : @"AppleIDFix-Report/1"};
    gsa_http_req rq = {"POST", "https://report.classicproject.app/v1/report", (__bridge CFDictionaryRef)h, gz};
    gsa_http_resp rs;
    int r = gsa_http_send(NULL, &rq, &rs);
    if (r) { AIFLog(@"report: send failed (%d)", r); return r; }
    int st = rs.status;
    if (answer && rs.body) *answer = CFRetain(rs.body);
    gsa_http_resp_free(&rs);
    AIFLog(@"report: http %d", st);
    return st == 200 ? 0 : st;
}
