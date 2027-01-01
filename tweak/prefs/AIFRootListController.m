// Copyright (c) 2026 aronsz26 / Classic Project. All rights reserved.
// Source available, see LICENSE: read only, no copying or changing without permission.
#import <UIKit/UIKit.h>
#include <spawn.h>
#include <sys/wait.h>
#include <sys/sysctl.h>
#include <dlfcn.h>
#include <objc/runtime.h>
#include <objc/message.h>
#include <zlib.h>

extern char ***_NSGetEnviron(void);  // crt_externs.h is not in the ios sdk

// own minimal decl, theos' Preferences headers don't build against the 9.3 sdk
@interface PSSpecifier : NSObject
- (NSString *)identifier;
- (void)setProperty:(id)value forKey:(NSString *)key;
@end

@interface PSListController : UIViewController
- (NSArray *)loadSpecifiersFromPlistName:(NSString *)name target:(id)target;
- (void)reloadSpecifiers;
- (void)reloadSpecifierID:(NSString *)i;
- (PSSpecifier *)specifierForID:(NSString *)i;
- (void)setPreferenceValue:(id)v specifier:(PSSpecifier *)s;
- (id)readPreferenceValue:(PSSpecifier *)s;
@end

@interface AIFRootListController : PSListController <UIAlertViewDelegate>
@end

enum { kAskRepair = 1, kAskDeactivate, kAskReport, kAskFaceTime };

// runs /usr/libexec/aif-push, returns its exit code (-1 if it didn't run)
static int aifPush(NSArray *args, NSString **out, NSString **err) {
    int o[2], e[2];
    if (pipe(o)) return -1;
    if (pipe(e)) { close(o[0]); close(o[1]); return -1; }
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_adddup2(&fa, o[1], 1);
    posix_spawn_file_actions_adddup2(&fa, e[1], 2);
    posix_spawn_file_actions_addclose(&fa, o[0]);
    posix_spawn_file_actions_addclose(&fa, e[0]);
    char *argv[4] = {"/usr/libexec/aif-push", NULL, NULL, NULL};
    for (NSUInteger i = 0; i < args.count && i < 2; i++) argv[i + 1] = (char *)[args[i] UTF8String];
    pid_t pid;
    int r = posix_spawn(&pid, argv[0], &fa, NULL, argv, *_NSGetEnviron());
    posix_spawn_file_actions_destroy(&fa);
    close(o[1]);
    close(e[1]);
    NSFileHandle *ho = [[NSFileHandle alloc] initWithFileDescriptor:o[0] closeOnDealloc:YES];
    NSFileHandle *he = [[NSFileHandle alloc] initWithFileDescriptor:e[0] closeOnDealloc:YES];
    if (r) return -1;
    NSData *dout = [ho readDataToEndOfFile], *derr = [he readDataToEndOfFile];
    int st = 0;
    waitpid(pid, &st, 0);
    NSCharacterSet *ws = [NSCharacterSet whitespaceAndNewlineCharacterSet];
    if (out) *out = [[[NSString alloc] initWithData:dout encoding:NSUTF8StringEncoding] stringByTrimmingCharactersInSet:ws];
    if (err) *err = [[[NSString alloc] initWithData:derr encoding:NSUTF8StringEncoding] stringByTrimmingCharactersInSet:ws];
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

// status.classicproject.app (http, ios 6 can't do its tls), blocking, nil = couldn't load.
// NSURLRequest/NSURLConnection by name: the 9.3 sdk puts them in CFNetwork, ios 6 in Foundation
static NSDictionary *statusJSON(void) {
    Class req = NSClassFromString(@"NSURLRequest"), conn = NSClassFromString(@"NSURLConnection");
    if (!req || !conn) return nil;
    id rq = [req requestWithURL:[NSURL URLWithString:@"http://status.classicproject.app/api/status.json"]
                    cachePolicy:NSURLRequestReloadIgnoringLocalCacheData timeoutInterval:8];
    NSData *d = [conn sendSynchronousRequest:rq returningResponse:NULL error:NULL];
    id j = d ? [NSJSONSerialization JSONObjectWithData:d options:0 error:NULL] : nil;
    return [j isKindOfClass:[NSDictionary class]] ? j : nil;
}

// apple's activation service as mirrored there, nil = couldn't check
static NSString *appleActivationState(void) {
    NSDictionary *j = statusJSON();
    if (![j[@"apple"] isKindOfClass:[NSArray class]]) return nil;
    for (id a in j[@"apple"])
        if ([a isKindOfClass:[NSDictionary class]] && [a[@"name"] isEqual:@"iOS Device Activation"]
            && [a[@"state"] isKindOfClass:[NSString class]])
            return a[@"state"];
    return nil;
}

// ---- report for the developer ----

static NSString *sysctlStr(const char *name) {
    char b[128];
    size_t n = sizeof b;
    if (sysctlbyname(name, b, &n, NULL, 0)) return @"?";
    return [NSString stringWithUTF8String:b] ?: @"?";
}

// installed packages ("name version") and our own version, from dpkg's status file
static NSArray *dpkgPackages(NSString **ours) {
    NSString *st = [NSString stringWithContentsOfFile:@"/var/lib/dpkg/status" encoding:NSUTF8StringEncoding error:NULL];
    NSMutableArray *out = [NSMutableArray array];
    for (NSString *blk in [st componentsSeparatedByString:@"\n\n"]) {
        NSString *pkg = nil, *ver = nil;
        BOOL inst = NO;
        for (NSString *l in [blk componentsSeparatedByString:@"\n"]) {
            if ([l hasPrefix:@"Package: "]) pkg = [l substringFromIndex:9];
            else if ([l hasPrefix:@"Version: "]) ver = [l substringFromIndex:9];
            else if ([l hasPrefix:@"Status: "]) inst = [l hasSuffix:@" installed"];
        }
        if (!pkg || !inst) continue;
        [out addObject:[NSString stringWithFormat:@"%@ %@", pkg, ver ?: @"?"]];
        if (ours && [pkg isEqualToString:@"com.aronsz26.appleidfix"]) *ours = ver;
    }
    [out sortUsingSelector:@selector(compare:)];
    return out;
}

static NSString *prettyVersion(NSString *v) {
    if (!v) return nil;
    NSRange dash = [v rangeOfString:@"-" options:NSBackwardsSearch];  // debian revision isn't shown
    if (dash.location != NSNotFound) v = [v substringToIndex:dash.location];
    return [v stringByReplacingOccurrencesOfString:@"~beta" withString:@" beta "];
}

static NSString *readTail(NSString *path, unsigned long long max) {
    NSFileHandle *h = [NSFileHandle fileHandleForReadingAtPath:path];
    if (!h) return nil;
    unsigned long long end = [h seekToEndOfFile];
    [h seekToFileOffset:end > max ? end - max : 0];
    NSData *d = [h readDataToEndOfFile];
    [h closeFile];
    return [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding]
        ?: [[NSString alloc] initWithData:d encoding:NSISOLatin1StringEncoding];
}

// last safety net before anything leaves the phone: apple ids masked like the log does,
// long numbers (phone numbers, dsids) and token-like strings out, the device name out
static NSString *scrub(NSString *s) {
    if (!s.length) return s;
    NSMutableString *m = [s mutableCopy];
    NSString *dev = [UIDevice currentDevice].name;
    if (dev.length > 2) [m replaceOccurrencesOfString:dev withString:@"<device name>" options:0 range:NSMakeRange(0, m.length)];
    NSString *devDash = [dev stringByReplacingOccurrencesOfString:@" " withString:@"-"];
    if (devDash.length > 2) [m replaceOccurrencesOfString:devDash withString:@"<device name>" options:0 range:NSMakeRange(0, m.length)];
    NSRegularExpression *mail = [NSRegularExpression regularExpressionWithPattern:@"([A-Za-z0-9])[A-Za-z0-9._%+-]*@(?=[A-Za-z0-9-]+\\.)" options:0 error:NULL];
    [mail replaceMatchesInString:m options:0 range:NSMakeRange(0, m.length) withTemplate:@"$1***@"];
    // hex ids (udid in store urls, guid=...) anywhere, even glued to other text
    NSRegularExpression *hexid = [NSRegularExpression regularExpressionWithPattern:@"[0-9a-fA-F]{32,}" options:0 error:NULL];
    [hexid replaceMatchesInString:m options:0 range:NSMakeRange(0, m.length) withTemplate:@"[redacted]"];
    // old log lines had the length of the password field
    NSRegularExpression *pwlen = [NSRegularExpression regularExpressionWithPattern:@"((?:password|token)[A-Za-z-]*:__?[A-Za-z]+?)[0-9]+" options:NSRegularExpressionCaseInsensitive error:NULL];
    [pwlen replaceMatchesInString:m options:0 range:NSMakeRange(0, m.length) withTemplate:@"$1"];
    NSRegularExpression *num = [NSRegularExpression regularExpressionWithPattern:@"\\+?\\b[0-9]{9,}\\b" options:0 error:NULL];
    [num replaceMatchesInString:m options:0 range:NSMakeRange(0, m.length) withTemplate:@"[number]"];
    // tokens: long runs with digits and mixed case, or long hex
    NSRegularExpression *tok = [NSRegularExpression regularExpressionWithPattern:@"[A-Za-z0-9+/=_-]{32,}" options:0 error:NULL];
    NSArray *hits = [tok matchesInString:m options:0 range:NSMakeRange(0, m.length)];
    NSCharacterSet *dig = [NSCharacterSet decimalDigitCharacterSet], *up = [NSCharacterSet uppercaseLetterCharacterSet],
                   *lo = [NSCharacterSet lowercaseLetterCharacterSet],
                   *nonhex = [[NSCharacterSet characterSetWithCharactersInString:@"0123456789abcdefABCDEF"] invertedSet];
    for (NSTextCheckingResult *r in [hits reverseObjectEnumerator]) {
        NSString *t = [m substringWithRange:r.range];
        BOOL mixed = [t rangeOfCharacterFromSet:dig].location != NSNotFound && [t rangeOfCharacterFromSet:up].location != NSNotFound
                     && [t rangeOfCharacterFromSet:lo].location != NSNotFound;
        BOOL hex = [t rangeOfCharacterFromSet:nonhex].location == NSNotFound;
        if (mixed || hex) [m replaceCharactersInRange:r.range withString:@"[redacted]"];
    }
    return m;
}

static id plistAt(NSString *name) {
    return [NSDictionary dictionaryWithContentsOfFile:[@"/var/mobile/Library/Preferences/" stringByAppendingString:name]];
}

// find my iphone on for an icloud account? repairing then hits apple's activation lock.
// unreadable counts as on, so the repair stays hidden when we're not sure.
static BOOL findMyOn(void) {
    // the account store knows the real switch state, the plist below is the fallback
    dlopen("/System/Library/Frameworks/Accounts.framework/Accounts", RTLD_LAZY);
    Class storeClass = objc_getClass("ACAccountStore");
    if (storeClass) {
        id store = [[storeClass alloc] init];
        id type = ((id (*)(id, SEL, id))objc_msgSend)(store, sel_registerName("accountTypeWithAccountTypeIdentifier:"),
                                                     @"com.apple.account.AppleAccount");
        id list = type ? ((id (*)(id, SEL, id))objc_msgSend)(store, sel_registerName("accountsWithAccountType:"), type) : nil;
        SEL en = sel_registerName("isEnabledForDataclass:");
        for (id acc in [list isKindOfClass:[NSArray class]] ? list : @[])
            if ([acc respondsToSelector:en] &&
                ((BOOL (*)(id, SEL, id))objc_msgSend)(acc, en, @"com.apple.Dataclass.DeviceLocator"))
                return YES;
    }
    id accs = plistAt(@"com.apple.accountsettings.plist")[@"Accounts"];
    if (![accs isKindOfClass:[NSArray class]]) return [[NSFileManager defaultManager]
        fileExistsAtPath:@"/var/mobile/Library/Preferences/com.apple.accountsettings.plist"];
    for (id a in accs) {
        if (![a isKindOfClass:[NSDictionary class]] || ![a[@"Short Type String"] isEqual:@"iCloud"]) continue;
        id dc = a[@"Enabled Dataclasses"];
        if ([dc isKindOfClass:[NSDictionary class]]) dc = [dc allKeys];
        if (![dc isKindOfClass:[NSArray class]] || [dc containsObject:@"com.apple.Dataclass.DeviceLocator"]) return YES;
    }
    return NO;
}

// 3GS and the older iPods have no front camera, iOS has no FaceTime there. then the switch isn't shown
static BOOL hasFaceTime(void) {
    dlopen("/System/Library/PrivateFrameworks/FTServices.framework/FTServices", RTLD_LAZY);
    id d = [NSClassFromString(@"FTDeviceSupport") performSelector:@selector(sharedInstance)];
    SEL s = NSSelectorFromString(@"faceTimeSupported");
    return [d respondsToSelector:s] && ((BOOL (*)(id, SEL))objc_msgSend)(d, s);
}

static NSString *simState(void) {
    void *ct = dlopen("/System/Library/Frameworks/CoreTelephony.framework/CoreTelephony", RTLD_LAZY);
    CFStringRef (*f)(void) = ct ? (CFStringRef(*)(void))dlsym(ct, "CTSIMSupportGetSIMStatus") : NULL;
    NSString *s = f ? (__bridge NSString *)f() : nil;
    return s ? [s stringByReplacingOccurrencesOfString:@"kCTSIMSupportSIMStatus" withString:@""] : @"?";
}

// newest crash and sandbox reports of the processes we touch, last 14 days
static NSArray *crashReports(void) {
    NSArray *procs = @[@"Preferences", @"accountsd", @"imagent", @"apsd", @"gamed", @"itunesstored", @"SpringBoard",
                       @"AppStore", @"MobileStore", @"Setup", @"Sandbox-"];
    NSFileManager *fm = [NSFileManager defaultManager];
    NSMutableArray *found = [NSMutableArray array];
    for (NSString *dir in @[@"/var/mobile/Library/Logs/CrashReporter", @"/var/mobile/Library/Logs/CrashReporter/Retired"]) {
        for (NSString *f in [fm contentsOfDirectoryAtPath:dir error:NULL]) {
            BOOL want = NO;
            for (NSString *p in procs) if ([f hasPrefix:p]) want = YES;
            if (!want || !([f hasSuffix:@".plist"] || [f hasSuffix:@".ips"])) continue;
            NSString *path = [dir stringByAppendingPathComponent:f];
            NSDate *d = [fm attributesOfItemAtPath:path error:NULL].fileModificationDate;
            if (d && -[d timeIntervalSinceNow] < 14 * 86400) [found addObject:@{@"p" : path, @"d" : d}];
        }
    }
    // real crashes first, sandbox notes only fill up what's left. newest first in both
    [found sortUsingComparator:^NSComparisonResult(id a, id b) {
        BOOL sa = [[a[@"p"] lastPathComponent] hasPrefix:@"Sandbox-"], sb = [[b[@"p"] lastPathComponent] hasPrefix:@"Sandbox-"];
        return sa != sb ? (sa ? NSOrderedDescending : NSOrderedAscending) : [b[@"d"] compare:a[@"d"]];
    }];
    NSMutableArray *out = [NSMutableArray array];
    for (NSDictionary *c in found) {
        if (out.count >= 8) break;
        NSString *t = readTail(c[@"p"], 48 * 1024);
        if (t) [out addObject:@{@"file" : scrub([c[@"p"] lastPathComponent]), @"text" : scrub(t)}];
    }
    return out;
}

static NSData *gzipData(NSData *in) {
    z_stream z;
    memset(&z, 0, sizeof z);
    if (deflateInit2(&z, 9, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY) != Z_OK) return nil;
    NSMutableData *out = [NSMutableData dataWithLength:deflateBound(&z, in.length) + 64];
    z.next_in = (Bytef *)in.bytes;
    z.avail_in = (uInt)in.length;
    z.next_out = out.mutableBytes;
    z.avail_out = (uInt)out.length;
    int r = deflate(&z, Z_FINISH);
    out.length = z.total_out;
    deflateEnd(&z);
    return r == Z_STREAM_END ? out : nil;
}

@implementation AIFRootListController {
    NSString *_push;
    NSDictionary *_status;
    BOOL _statusLoading;
    UIAlertView *_sending;
    NSDate *_lastReport;
}

// status rows load in the background, the page shows right away
- (void)loadStatus {
    if (_status || _statusLoading) return;
    _statusLoading = YES;
    dispatch_async(dispatch_get_global_queue(0, 0), ^{
        NSDictionary *j = statusJSON();
        dispatch_async(dispatch_get_main_queue(), ^{
            _statusLoading = NO;
            _status = j;
            [self reloadSpecifierID:@"statusSignin"];
            [self reloadSpecifierID:@"statusApple"];
        });
    });
}

- (id)signinStatus:(id)spec {
    if (_statusLoading) return @"Checking…";
    for (id sv in ([_status[@"services"] isKindOfClass:[NSArray class]] ? _status[@"services"] : nil))
        if ([sv isKindOfClass:[NSDictionary class]] && [sv[@"id"] isEqual:@"signin"])
            return [sv[@"up"] boolValue] ? @"Running" : @"Down";
    return @"Unknown";
}

- (id)appleStatus:(id)spec {
    if (_statusLoading) return @"Checking…";
    if (![_status[@"apple"] isKindOfClass:[NSArray class]]) return @"Unknown";
    NSMutableArray *bad = [NSMutableArray array];
    NSString *first = nil;
    for (id a in _status[@"apple"]) {
        if (![a isKindOfClass:[NSDictionary class]] || [a[@"state"] isEqual:@"ok"]) continue;
        if (!first) first = [NSString stringWithFormat:@"%@ %@", a[@"name"], a[@"state"]];
        [bad addObject:a];
    }
    if (!bad.count) return @"No problems";
    return bad.count == 1 ? first : [NSString stringWithFormat:@"%@ +%lu", first, (unsigned long)bad.count - 1];
}

- (id)specifiers {
    id s = [self valueForKey:@"_specifiers"];
    if (!s) {
        NSString *state = nil;
        aifPush(@[@"status"], &state, NULL);
        _push = state.length ? state : @"error";
        NSMutableArray *m = [[self loadSpecifiersFromPlistName:@"Root" target:self] mutableCopy];
        for (PSSpecifier *sp in [m copy]) {
            NSString *i = [sp identifier];
            if ([i isEqualToString:@"pushGroup"])
                [sp setProperty:[self pushFooter] forKey:@"footerText"];
            else if ([i isEqualToString:@"pushRepair"] && (![_push isEqualToString:@"broken"] || findMyOn()))
                [m removeObject:sp];
            else if ([i isEqualToString:@"pushReconnect"] && ![_push isEqualToString:@"ok"])
                [m removeObject:sp];
            else if (([i isEqualToString:@"faceTimeGroup"] || [i isEqualToString:@"faceTime"]) && !hasFaceTime())
                [m removeObject:sp];
            else if ([i isEqualToString:@"copyrightGroup"]) {
                NSString *v = nil;
                dpkgPackages(&v);
                if (v) [sp setProperty:[NSString stringWithFormat:@"AppleIDFix Classic %@\nCopyright \u00a9 2026 aronsz26 / Classic Project. All rights reserved.",
                                                                  prettyVersion(v)] forKey:@"footerText"];
            }
        }
        s = m;
        [self setValue:s forKey:@"_specifiers"];
        [self loadStatus];
    }
    return s;
}

- (NSString *)pushFooter {
    if ([_push isEqualToString:@"ok"])
        return @"iMessage needs Apple Push. On this iPhone it is ready. Messages don't arrive after signing in? "
               @"Tap Reconnect iMessage.";
    if ([_push isEqualToString:@"broken"] && findMyOn())
        return @"iMessage needs Apple Push, and it can't work on this iPhone: the activation files don't match "
               @"(this happens after restoring with old activation files). To repair it, first turn off Find My "
               @"iPhone in Settings > iCloud, otherwise Apple's activation lock blocks the iPhone.";
    if ([_push isEqualToString:@"broken"])
        return @"iMessage needs Apple Push, and it can't work on this iPhone: the activation files don't match "
               @"(this happens after restoring with old activation files). Repair activates the iPhone again.";
    if ([_push isEqualToString:@"broken-9900"])
        return @"iMessage needs Apple Push, and it can't work on this iPhone. This iPhone (IMEI starting with 9900) "
               @"can't be activated on iOS 6, so it can't be repaired here.";
    if ([_push hasPrefix:@"unactivated"])
        return @"This iPhone is not activated.";
    return @"Could not check Apple Push.";
}

- (id)pushStatus:(id)spec {
    if ([_push isEqualToString:@"ok"]) return @"Ready";
    if ([_push hasPrefix:@"broken"]) return @"Not working";
    if ([_push hasPrefix:@"unactivated"]) return @"Not activated";
    return @"Unknown";
}

- (void)ask:(NSString *)title message:(NSString *)msg ok:(NSString *)ok tag:(NSInteger)tag {
    UIAlertView *a = [[UIAlertView alloc] initWithTitle:title message:msg delegate:self
                                      cancelButtonTitle:(ok ? @"Cancel" : @"OK")
                                      otherButtonTitles:ok, nil];
    a.tag = tag;
    [a show];
}

- (id)faceTimeOn:(PSSpecifier *)spec {
    return [self readPreferenceValue:spec] ?: @NO;
}

- (void)setFaceTime:(id)v specifier:(PSSpecifier *)spec {
    if (![v boolValue]) {
        [self setPreferenceValue:@NO specifier:spec];
        return;
    }
    [self ask:@"Turn on FaceTime? (Beta)"
        message:@"Use an older Apple ID. Apple can block newer ones."
             ok:@"Turn On"
            tag:kAskFaceTime];
}

- (void)reconnectPush:(id)spec {
    NSString *err = nil;
    int r = aifPush(@[@"reconnect"], NULL, &err);
    [self ask:(r == 0 ? @"Reconnected" : @"Didn't work")
        message:(r == 0 ? @"Apple Push and iMessage were restarted. Give it a minute, then send yourself a message to check."
                        : (err.length ? err : [NSString stringWithFormat:@"The helper failed (%d).", r]))
             ok:nil
            tag:0];
}

- (void)sendReport:(id)spec {
    if (_lastReport && -[_lastReport timeIntervalSinceNow] < 60) {
        [self ask:@"Report already sent" message:@"Please wait a minute before sending another one." ok:nil tag:0];
        return;
    }
    UIAlertView *a = [[UIAlertView alloc] initWithTitle:@"Send Report?"
        message:@"This sends the AppleIDFix Classic log, crash reports of the sign-in services, your iPhone model, "
                @"iOS version, installed tweaks and which services are signed in to the developer. Apple IDs are masked. "
                @"Your password, codes and tokens are never sent.\n\nWhat went wrong? (optional)"
        delegate:self cancelButtonTitle:@"Cancel" otherButtonTitles:@"Send", nil];
    a.alertViewStyle = UIAlertViewStylePlainTextInput;
    [a textFieldAtIndex:0].placeholder = @"e.g. iMessage doesn't activate";
    a.tag = kAskReport;
    [a show];
}

// everything that goes into the report, built on a background queue
- (NSDictionary *)reportWithNote:(NSString *)note {
    NSString *ours = nil;
    NSArray *pkgs = dpkgPackages(&ours);
    NSDictionary *fs = [[NSFileManager defaultManager] attributesOfFileSystemForPath:@"/var" error:NULL];
    NSMutableDictionary *dev = [@{
        @"model" : sysctlStr("hw.machine"),
        @"ios" : [UIDevice currentDevice].systemVersion ?: @"?",
        @"build" : sysctlStr("kern.osversion"),
        @"language" : [NSLocale preferredLanguages].count ? [NSLocale preferredLanguages][0] : @"?",
        @"region" : [[NSLocale currentLocale] localeIdentifier] ?: @"?",
        @"freeMB" : @([fs[NSFileSystemFreeSize] unsignedLongLongValue] / (1024 * 1024)),
        @"sim" : simState(),
    } mutableCopy];
    // sign-in states, only yes/no and status codes
    NSMutableArray *ims = [NSMutableArray array];
    NSDictionary *im = plistAt(@"com.apple.imservice.iMessage.plist");
    for (id a in [im[@"Accounts"] isKindOfClass:[NSDictionary class]] ? [im[@"Accounts"] allValues] : @[]) {
        if (![a isKindOfClass:[NSDictionary class]]) continue;
        NSDictionary *r = [a[@"Registration"] isKindOfClass:[NSDictionary class]] ? a[@"Registration"] : @{};
        [ims addObject:[NSString stringWithFormat:@"status %@ error %@", r[@"Status"] ?: @"-", r[@"ErrorCode"] ?: @"-"]];
    }
    NSMutableArray *icloud = [NSMutableArray array];
    NSArray *accs = plistAt(@"com.apple.accountsettings.plist")[@"Accounts"];
    for (id a in [accs isKindOfClass:[NSArray class]] ? accs : @[])
        if ([a isKindOfClass:[NSDictionary class]])
            [icloud addObject:[NSString stringWithFormat:@"%@ (%lu services)", a[@"Short Type String"] ?: @"?",
                                                         (unsigned long)[a[@"Enabled Dataclasses"] count]]];
    NSDictionary *gk = plistAt(@"com.apple.gamed.plist");
    BOOL store = NO;
    for (NSString *k in plistAt(@"com.apple.itunesstored.plist"))
        if ([k hasPrefix:@"ISURLBagExpire_0-"] && ![k hasPrefix:@"ISURLBagExpire_0-nil"]) store = YES;
    NSDictionary *ours_prefs = plistAt(@"com.aronsz26.appleidfix.plist");
    NSMutableDictionary *prefs = [NSMutableDictionary dictionary];
    for (NSString *k in ours_prefs) if (![k isEqualToString:@"deviceID"]) prefs[k] = [ours_prefs[k] description];
    NSDictionary *st = @{
        @"applePush" : _push ?: @"?",
        @"imessage" : ims,
        @"imessageOnline" : @([im[@"OnlineAccounts"] count]),
        @"icloud" : icloud,
        @"gameCenter" : [NSString stringWithFormat:@"authenticated %@, user %@", gk[@"GKHasAuthenticatedUserKeyV2"] ?: @"-",
                                                   [gk[@"username"] length] ? @"yes" : @"no"],
        @"store" : store ? @"signed in" : @"not signed in",
        @"signinService" : [self signinStatus:nil],
        @"apple" : [self appleStatus:nil],
        @"prefs" : prefs,
    };
    NSMutableString *log = [NSMutableString string];
    NSString *old = readTail(@"/var/mobile/Library/Logs/AppleIDFix.log.old", 128 * 1024);
    if (old.length) [log appendFormat:@"==== AppleIDFix.log.old (end)\n%@\n", old];
    NSString *cur = readTail(@"/var/mobile/Library/Logs/AppleIDFix.log", 600 * 1024);
    [log appendFormat:@"==== AppleIDFix.log\n%@\n", cur ?: @"(none)"];
    NSString *gk2 = readTail(@"/var/mobile/Library/Caches/GameKit/AppleIDFix.log", 64 * 1024);
    if (gk2.length) [log appendFormat:@"==== GameKit/AppleIDFix.log\n%@\n", gk2];
    NSString *vc = readTail(@"/var/mobile/Library/Caches/com.apple.VideoConference/AppleIDFix.log", 64 * 1024);
    if (vc.length) [log appendFormat:@"==== VideoConference/AppleIDFix.log\n%@\n", vc];
    return @{
        @"v" : @1,
        @"app" : @"AppleIDFix Classic",
        @"version" : ours ?: @"?",
        @"time" : @((long long)[[NSDate date] timeIntervalSince1970]),
        @"note" : scrub(note ?: @""),
        @"device" : dev,
        @"status" : st,
        @"packages" : pkgs,
        @"log" : scrub(log),
        @"crashes" : crashReports(),
    };
}

- (void)sendReportWithNote:(NSString *)note {
    _sending = [[UIAlertView alloc] initWithTitle:@"Sending Report…" message:nil delegate:nil cancelButtonTitle:nil otherButtonTitles:nil];
    [_sending show];
    dispatch_async(dispatch_get_global_queue(0, 0), ^{
        NSString *rid = nil, *fail = nil;
        @autoreleasepool {
            NSDictionary *rep = [self reportWithNote:note];
            NSData *js = [NSJSONSerialization dataWithJSONObject:rep options:0 error:NULL];
            NSData *gz = js ? gzipData(js) : nil;
            // the tweak is loaded in Preferences and has the tls client
            int (*post)(CFDataRef, CFDataRef *) = (int (*)(CFDataRef, CFDataRef *))dlsym(RTLD_DEFAULT, "AIFPostReport");
            CFDataRef ans = NULL;
            int r = !gz ? -100 : !post ? -101 : post((__bridge CFDataRef)gz, &ans);
            NSData *a = CFBridgingRelease(ans);
            id j = a ? [NSJSONSerialization JSONObjectWithData:a options:0 error:NULL] : nil;
            if (r == 0 && [j isKindOfClass:[NSDictionary class]] && [j[@"id"] isKindOfClass:[NSString class]]) rid = j[@"id"];
            else if (r == 429) fail = @"Too many reports from this network. Try again later.";
            else if (r == -101) fail = @"AppleIDFix Classic is turned off or not loaded. Turn it on, close Settings and try again.";
            else if (r < 0) fail = [NSString stringWithFormat:@"Couldn't reach the report service (%d). Check the internet connection.", r];
            else fail = [NSString stringWithFormat:@"The report service answered %d.", r];
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            [_sending dismissWithClickedButtonIndex:0 animated:NO];
            _sending = nil;
            if (rid) {
                _lastReport = [NSDate date];
                [self ask:@"Report Sent"
                    message:[NSString stringWithFormat:@"Thanks! Your report number is\n%@\n\nMention it when you ask for help on Discord.", rid]
                         ok:nil
                        tag:0];
            } else {
                [self ask:@"Report Not Sent" message:fail ok:nil tag:0];
            }
        });
    });
}

- (void)repairPush:(id)spec {
    [self ask:@"Repair Apple Push?"
        message:@"This activates your iPhone again, like after a restore.\n\n"
                @"1. AppleIDFix saves your activation files.\n"
                @"2. It deactivates the iPhone. This doesn't erase it.\n"
                @"3. iOS activates it again over the internet within a few seconds. The home screen restarts, "
                @"just unlock the iPhone again.\n\n"
                @"If Apple doesn't activate it (no internet, a carrier-locked iPhone without its SIM, or an iPhone "
                @"locked to an Apple ID), the activation screen stays until Apple activates it or the saved files are put back.\n\n"
                @"Bought this iPhone used? If it might still be in the previous owner's Find My, don't continue."
             ok:@"Continue"
            tag:kAskRepair];
}

- (void)alertView:(UIAlertView *)a clickedButtonAtIndex:(NSInteger)i {
    if (a.tag == kAskFaceTime) {
        PSSpecifier *sp = [self specifierForID:@"faceTime"];
        if (i != a.cancelButtonIndex && sp) [self setPreferenceValue:@YES specifier:sp];
        [self reloadSpecifierID:@"faceTime"];  // after Cancel the switch has to go back
        return;
    }
    if (i == a.cancelButtonIndex) return;
    if (a.tag == kAskReport) {
        [self sendReportWithNote:[a textFieldAtIndex:0].text];
        return;
    }
    if ((a.tag == kAskRepair || a.tag == kAskDeactivate) && findMyOn()) {
        [self ask:@"Turn off Find My iPhone first"
            message:@"With Find My iPhone on, Apple's activation lock would block this iPhone after repairing. "
                    @"Turn it off in Settings > iCloud, then try again. Nothing was changed."
                 ok:nil
                tag:0];
        [self reloadSpecifiers];
        return;
    }
    if (a.tag == kAskRepair) {
        // don't deactivate while apple's activation is down, the iphone would hang on the activation screen
        dispatch_async(dispatch_get_global_queue(0, 0), ^{
            NSString *st = appleActivationState();
            dispatch_async(dispatch_get_main_queue(), ^{
                if (st && ![st isEqualToString:@"ok"]) {
                    [self ask:@"Not now"
                        message:@"Apple reports a problem with iPhone activation right now. Repairing would leave this "
                                @"iPhone on the activation screen until Apple fixes it. Nothing was changed. "
                                @"Try again later, see status.classicproject.app."
                             ok:nil
                            tag:0];
                    return;
                }
                [self ask:@"Deactivate this iPhone now?"
                    message:[NSString stringWithFormat:@"Make sure it's on Wi-Fi. Only continue if you could put the saved "
                                                       @"activation files back (over SSH) if activation fails.%@",
                                                       st ? @"" : @"\n\nCouldn't check Apple's activation status. If Apple's "
                                                                  @"activation is down, the iPhone waits on the activation screen."]
                         ok:@"Deactivate"
                        tag:kAskDeactivate];
            });
        });
    } else if (a.tag == kAskDeactivate) {
        NSString *out = nil, *err = nil;
        int r = aifPush(@[@"deactivate", @"--confirm"], &out, &err);
        NSArray *lines = [out componentsSeparatedByString:@"\n"];
        NSString *path = lines.count ? lines[0] : @"?";
        if (r == 0) [self reloadSpecifiers];  // status row + button follow the new state
        if (r == 0 && [lines.lastObject isEqualToString:@"reactivated"]) {
            [self ask:@"Done"
                message:[NSString stringWithFormat:@"This iPhone is activated again and Apple Push is ready. "
                                                   @"The home screen may restart.\n\nActivation files saved to %@", path]
                     ok:nil
                    tag:0];
        } else if (r == 0) {
            [self ask:@"Not activated yet"
                message:[NSString stringWithFormat:@"Connect to Wi-Fi. iOS shows the activation screen until Apple "
                                                   @"activates this iPhone.\n\nActivation files saved to %@", path]
                     ok:nil
                    tag:0];
        } else {
            [self ask:@"Nothing was changed"
                message:(err.length ? err : [NSString stringWithFormat:@"The helper failed (%d).", r])
                     ok:nil
                    tag:0];
        }
    }
}

@end
