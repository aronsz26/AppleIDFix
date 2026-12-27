// Copyright (c) 2026 aronsz26 / Classic Project. All rights reserved.
// Source available, see LICENSE: read only, no copying or changing without permission.
// Find My iPhone (com.apple.mobileme.fmip1) and Find My Friends (com.apple.mobileme.fmf1): apple refuses the old iOS 6 app versions with a forced
// "Update Find My iPhone" alert. the app sends its versions in the json clientContext of every
// fmipmobile.icloud.com request, so those go out as a newer app on a newer iOS.
// logs only hosts, paths, versions and key names, never device names or locations.
#import <objc/runtime.h>
#import <objc/message.h>
#import "AIFCore.h"

extern void MSHookMessageEx(Class c, SEL s, IMP n, IMP *o);

static NSString *const kMark = @"com.aronsz26.appleidfix.fmip";
static char kConn, kStatus, kBuf, kInner;
static BOOL g_daemon;

static id prefVal(NSString *k, id def) {
    id v = [NSDictionary dictionaryWithContentsOfFile:@"/var/mobile/Library/Preferences/" AIF_DOMAIN ".plist"][k];
    return v ?: def;
}
static BOOL g_friends;
static BOOL fixOn(void) { return AIFEnabled() && [prefVal(g_friends ? @"findMyFriendsFix" : @"findMyFix", @YES) boolValue]; }
// debug: pass everything through unchanged, only log
static BOOL logOnly(void) { return g_daemon ? YES : [prefVal(@"findMyLogOnly", @NO) boolValue]; }
// what we pretend to be. apple checks clientContext only: appVersion >= 5.0 and osVersion >= 9.0 pass,
// anything older gets 503 {"url": support page} = the update screen (curl, 14.12.2026)
// Find My Friends (fmfmobile.icloud.com): appVersion >= 3.0 and osVersion >= 7.0 pass (curl, 14.12.2026)
static NSString *appVer(void) { return g_friends ? prefVal(@"findMyFriendsAppVersion", @"3.0") : prefVal(@"findMyAppVersion", @"5.0"); }
static NSString *osVer(void) { return g_friends ? prefVal(@"findMyFriendsOSVersion", @"7.0") : prefVal(@"findMyOSVersion", @"9.0"); }
static NSString *osBuild(void) { return prefVal(@"findMyOSBuild", @"13A344"); }

// aosnotifyd registers this device for find my (fmip.icloud.com). there only logging for now
static BOOL isFindMy(NSURL *u) {
    NSString *h = u.host.lowercaseString;
    if (g_daemon) return ([h hasSuffix:@".icloud.com"] || [h hasSuffix:@".me.com"]) && [h rangeOfString:@"fmip"].location != NSNotFound;
    // find my friends signs in at setup.icloud.com first (FMFAuthenticateRequest)
    if (g_friends && [h isEqualToString:@"setup.icloud.com"]) return YES;
    return [h hasSuffix:g_friends ? @"fmfmobile.icloud.com" : @"fmipmobile.icloud.com"];
}

// "FindMyiPhone/376 CFNetwork/609.1.4 Darwin/13.0.0" style: only the version after the first slash
static NSString *newUA(NSString *ua) {
    if (!ua.length) return ua;
    NSRange s = [ua rangeOfString:@"/"];
    if (s.location == NSNotFound) return ua;
    NSRange sp = [ua rangeOfString:@" " options:0 range:NSMakeRange(s.location, ua.length - s.location)];
    NSUInteger end = sp.location == NSNotFound ? ua.length : sp.location;
    NSString *ver = prefVal(@"findMyUABuild", @"376.1");
    return [NSString stringWithFormat:@"%@%@%@", [ua substringToIndex:s.location + 1], ver, [ua substringFromIndex:end]];
}

// "<iPhone4,1> <iPhone OS;6.1.3;10B329> <com.apple.AppleAccount/1.0 (com.apple.mobileme.fmip1/xxx)>"
static NSString *newClientInfo(NSString *ci) {
    if (!ci.length) return ci;
    NSRegularExpression *os = [NSRegularExpression regularExpressionWithPattern:@"<iPhone OS;[^;>]*;[^>]*>" options:0 error:NULL];
    ci = [os stringByReplacingMatchesInString:ci options:0 range:NSMakeRange(0, ci.length)
                                 withTemplate:[NSString stringWithFormat:@"<iPhone OS;%@;%@>", osVer(), osBuild()]];
    NSRegularExpression *app = [NSRegularExpression regularExpressionWithPattern:@"(com\\.apple\\.mobileme\\.fmip1/)[0-9.]+" options:0 error:NULL];
    ci = [app stringByReplacingMatchesInString:ci options:0 range:NSMakeRange(0, ci.length)
                                  withTemplate:[NSString stringWithFormat:@"$1%@", prefVal(@"findMyUABuild", @"376.1")]];
    return ci;
}

// the app sends "Basic appleid:password" with every request. with 2fa apple wants "adsid:PET" instead,
// so one gsa login (+code) per app session, then the same PET until apple refuses it.
static NSString *g_user, *g_pw, *g_adsid, *g_pet;
static double g_petAt;

static NSString *b64(NSString *s) {
    NSData *d = [s dataUsingEncoding:NSUTF8StringEncoding];
    static const char *t = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const uint8_t *b = d.bytes; NSUInteger n = d.length;
    NSMutableString *o = [NSMutableString string];
    for (NSUInteger i = 0; i < n; i += 3) {
        uint32_t v = b[i] << 16 | (i + 1 < n ? b[i + 1] << 8 : 0) | (i + 2 < n ? b[i + 2] : 0);
        [o appendFormat:@"%c%c%c%c", t[v >> 18 & 63], t[v >> 12 & 63], i + 1 < n ? t[v >> 6 & 63] : '=', i + 2 < n ? t[v & 63] : '='];
    }
    return o;
}

static BOOL petAuth(NSMutableURLRequest *m, NSString *what) {
    if (![prefVal(@"findMyPET", @YES) boolValue]) return YES;
    NSString *u = nil, *p = nil;
    if (!AIFParseBasic([m valueForHTTPHeaderField:@"Authorization"], &u, &p)) {
        AIFLog(@"find my: %@ without basic auth", what);
        return YES;
    }
    // already a dsid (digits): leave it
    if ([u rangeOfCharacterFromSet:[[NSCharacterSet decimalDigitCharacterSet] invertedSet]].location == NSNotFound) return YES;
    @synchronized(kMark) {
        BOOL same = [g_user isEqualToString:u] && [g_pw isEqualToString:p];
        if (!same || !g_pet) {
            NSString *pet = AIFPetFor(u, p);
            NSString *adsid = AIFAdsidFor(u);
            if (!pet || !adsid.length) {
                AIFLog(@"find my: no pet for %@, not sending the password", AIFMask(u));
                return NO;
            }
            g_user = u; g_pw = p; g_pet = pet; g_adsid = adsid; g_petAt = CFAbsoluteTimeGetCurrent();
            AIFLog(@"find my: signed in with pet for %@", AIFMask(u));
        }
        // setup.icloud.com takes apple id + PET (like /setup/authenticate), the find my hosts adsid + PET
        BOOL setup = [m.URL.host.lowercaseString isEqualToString:@"setup.icloud.com"];
        [m setValue:[@"Basic " stringByAppendingString:b64([NSString stringWithFormat:@"%@:%@", setup ? u : g_adsid, g_pet])]
 forHTTPHeaderField:@"Authorization"];
    }
    return YES;
}

// short name for a request: never the apple id or dsid from the path
static NSString *safeWhat(NSURL *u) {
    NSArray *pc = u.path.pathComponents;
    if ([u.host.lowercaseString isEqualToString:@"setup.icloud.com"])
        return [NSString stringWithFormat:@"setup %@", pc.count > 2 ? pc[2] : u.path];
    // find my friends: /fmipservice/friends/<dsid>/<client id>/minCallback/selFriend/refreshClient -> the words after the ids
    if ([u.host.lowercaseString hasSuffix:@"fmfmobile.icloud.com"] && pc.count > 5) {
        NSMutableArray *ws = [NSMutableArray array];
        for (NSUInteger i = 5; i < pc.count; i++) {
            NSString *c = pc[i];
            BOOL isId = c.length > 16 || [c rangeOfString:@"@"].location != NSNotFound ||
                      [c rangeOfCharacterFromSet:[[NSCharacterSet letterCharacterSet] invertedSet]].location != NSNotFound;
            [ws addObject:isId ? @"<id>" : c];
        }
        // the last word (initClient, refreshClient) is never an id
        if (ws.count) ws[ws.count - 1] = pc.lastObject;
        return [ws componentsJoinedByString:@"/"];
    }
    NSString *w = u.path.lastPathComponent ?: @"?";
    return [w rangeOfString:@"@"].location != NSNotFound ? AIFMask(w) : w;
}

static NSString *sortedKeys(id d) {
    if (![d isKindOfClass:[NSDictionary class]]) return @"-";
    return [[[d allKeys] sortedArrayUsingSelector:@selector(compare:)] componentsJoinedByString:@","];
}

// aosnotifyd: register/unregister go out as "Basic dsid:fmip token". on some devices that token is old and
// apple answers 401 forever (xpb4me, iPhone 5 on 6.0.1). after a 401 the next try takes the icloud token
// of the same account instead. pref findMyRegToken: auto (default), fmip, icloud
@interface NSObject (AIFFMIP)
- (id)fmipAuthToken;
@end
static __weak id g_fmAcc;
static int g_regAlt;  // 0 = as ios sends it, 1 = icloud token
void AIFFindMySetAccount(id acc) {
    // the find my friends account comes through the same hook, only the device account has an fmip token
    if (acc == g_fmAcc || ![acc respondsToSelector:@selector(fmipAuthToken)]) return;
    g_fmAcc = acc;
    NSMutableArray *has = [NSMutableArray array];
    for (NSString *k in @[@"dsid", @"fmipAuthToken", @"iCloudAuthToken", @"authToken"]) {
        id v = nil;
        @try { v = [acc valueForKey:k]; } @catch (id e) { continue; }
        [has addObject:[NSString stringWithFormat:@"%@:%@", k, [v length] ? @"yes" : @"empty"]];
    }
    AIFLog(@"find my device: account %s %@", object_getClassName(acc), [has componentsJoinedByString:@" "]);
}

static NSString *accVal(NSString *k) {
    id acc = g_fmAcc, v = nil;
    if (!acc) return nil;
    @try { v = [acc valueForKey:k]; } @catch (id e) { return nil; }
    return [v isKindOfClass:[NSString class]] && [v length] ? v : nil;
}

static void daemonAuth(NSMutableURLRequest *m, NSString *what) {
    NSString *u = nil, *p = nil;
    if (!AIFParseBasic([m valueForHTTPHeaderField:@"Authorization"], &u, &p)) { AIFLog(@"find my: %@ without basic auth", what); return; }
    NSString *fmip = accVal(@"fmipAuthToken"), *ic = accVal(@"iCloudAuthToken");
    NSString *kind = [p isEqualToString:fmip] ? @"fmip" : [p isEqualToString:ic] ? @"icloud" : @"other";
    NSString *mode = prefVal(@"findMyRegToken", @"auto");
    BOOL alt = [mode isEqualToString:@"icloud"] || ([mode isEqualToString:@"auto"] && g_regAlt == 1);
    if (alt && ic && ![p isEqualToString:ic]) {
        [m setValue:AIFMakeBasic(u, ic) forHTTPHeaderField:@"Authorization"];
        objc_setAssociatedObject(m, &kInner, @"icloud", OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        AIFLog(@"find my: %@ token %@ -> icloud", what, kind);
    } else {
        AIFLog(@"find my: %@ token %@%@", what, kind, alt && !ic ? @" (no icloud token)" : @"");
    }
}

static BOOL stayOn(void) { return !g_daemon && !g_friends && [prefVal(@"findMyStaySignedIn", @YES) boolValue]; }

// the app also signs out when the passcode was turned on or off since the last time (its default "s1" against
// isPasscodeSet). bring "s1" up to date before it looks
static void (*o_active)(id, SEL, id);
static void h_active(id self, SEL _cmd, id app) {
    Class mc = objc_getClass("MCProfileConnection");
    SEL sh = sel_registerName("sharedConnection"), set = sel_registerName("isPasscodeSet");
    id conn = stayOn() && [mc respondsToSelector:sh] ? ((id (*)(id, SEL))objc_msgSend)(mc, sh) : nil;
    NSUserDefaults *ud = [NSClassFromString(@"NSUserDefaults") standardUserDefaults];
    if ([conn respondsToSelector:set] && [ud objectForKey:@"s1"]) {
        BOOL now = ((BOOL (*)(id, SEL))objc_msgSend)(conn, set);
        if ([ud boolForKey:@"s1"] != now) {
            AIFLog(@"find my: passcode turned %s, staying signed in", now ? "on" : "off");
            [ud setBool:now forKey:@"s1"];
        }
    }
    o_active(self, _cmd, app);
}

static BOOL fm_canInit(id cls, SEL _cmd, NSURLRequest *r) {
    if (!isFindMy(r.URL) || !fixOn()) return NO;
    return ![NSClassFromString(@"NSURLProtocol") propertyForKey:kMark inRequest:r];
}
static id fm_canonical(id cls, SEL _cmd, id r) { return r; }

static void fm_start(id self, SEL _cmd) {
    NSURLRequest *req = [self request];
    NSMutableURLRequest *m = [req mutableCopy];
    [NSClassFromString(@"NSURLProtocol") setProperty:@YES forKey:kMark inRequest:m];
    NSString *path = req.URL.path;
    // the path carries the dsid: only the last part
    NSString *what = safeWhat(req.URL);
    if (g_daemon) what = [NSString stringWithFormat:@"%@ %@", req.URL.host, [path.pathComponents.count > 3 ? path.pathComponents[3] : @"" stringByAppendingFormat:@"/%@", what]];
    NSData *body = req.HTTPBody;
    if (body.length) {
        id j = [NSJSONSerialization JSONObjectWithData:body options:NSJSONReadingMutableContainers error:NULL];
        if ([j isKindOfClass:[NSDictionary class]] && [j[@"clientContext"] isKindOfClass:[NSDictionary class]]) {
            NSMutableDictionary *cc = j[@"clientContext"];
            AIFLog(@"find my: %@ app %@ os %@ -> %@ / %@ (cc %@)", what, cc[@"appVersion"], cc[@"osVersion"],
                   logOnly() ? @"same" : appVer(), logOnly() ? @"same" : osVer(), sortedKeys(cc));
            // which other parts the request has (names only), and whether a friend is selected
            if (g_friends) AIFLog(@"find my: %@ body %@ | dataContext %@ | serverContext %@ | selected %@", what, sortedKeys(j),
                                  sortedKeys(j[@"dataContext"]), sortedKeys(j[@"serverContext"]),
                                  ([j[@"selectedFriend"] isKindOfClass:[NSString class]] && [j[@"selectedFriend"] length]) ? @"yes" : @"no");
            if (!logOnly()) {
            cc[@"appVersion"] = appVer();
            cc[@"osVersion"] = osVer();
            NSData *nb = [NSJSONSerialization dataWithJSONObject:j options:0 error:NULL];
            if (nb) m.HTTPBody = nb;
            }
        } else {
            AIFLog(@"find my: %@ body without clientContext (%@)", what, sortedKeys(j));
        }
    } else {
        AIFLog(@"find my: %@ %@ no body", req.HTTPMethod, what);
    }
    NSString *ua = [req valueForHTTPHeaderField:@"User-Agent"];
    NSString *ci = [req valueForHTTPHeaderField:@"X-MMe-Client-Info"];
    NSString *api = [req valueForHTTPHeaderField:@"X-Apple-Find-API-Ver"];
    NSString *nua = newUA(ua), *nci = newClientInfo(ci);
    if (logOnly()) { nua = ua; nci = ci; }
    else {
    if (nua) [m setValue:nua forHTTPHeaderField:@"User-Agent"];
    if (nci) [m setValue:nci forHTTPHeaderField:@"X-MMe-Client-Info"];
    if (api) [m setValue:prefVal(@"findMyAPIVersion", @"3.0") forHTTPHeaderField:@"X-Apple-Find-API-Ver"];
    }
    // the app only stays signed in ("Forever") when the phone has a passcode and the app uses the phone's own icloud
    // account. otherwise it asks as "Guest" and apple ends the session after 15 minutes (sessionLifespan 900000).
    // we always ask for "Forever", so the app stays signed in until "Sign Out". pref findMyStaySignedIn (default on)
    NSString *scheme = [req valueForHTTPHeaderField:@"X-Apple-AuthScheme"];
    if (!g_daemon && !logOnly() && [scheme isEqualToString:@"Guest"] && stayOn()) {
        [m setValue:@"Forever" forHTTPHeaderField:@"X-Apple-AuthScheme"];
        scheme = @"Guest -> Forever";
    }
    if (scheme && [what hasSuffix:@"initClient"]) AIFLog(@"find my: %@ scheme %@", what, scheme);
    BOOL usedAlt = NO;
    if (g_daemon && [what rangeOfString:@"register"].location != NSNotFound) {
        daemonAuth(m, what);
        usedAlt = objc_getAssociatedObject(m, &kInner) != nil;
        objc_setAssociatedObject(m, &kInner, nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
    objc_setAssociatedObject(self, &kStatus, usedAlt ? @(-1) : nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    if (!logOnly() && !petAuth(m, what)) {
        id r = [[NSClassFromString(@"NSHTTPURLResponse") alloc] initWithURL:req.URL statusCode:401 HTTPVersion:@"HTTP/1.1" headerFields:@{}];
        [[self client] URLProtocol:self didReceiveResponse:r cacheStoragePolicy:NSURLCacheStorageNotAllowed];
        [[self client] URLProtocolDidFinishLoading:self];
        return;
    }
    static BOOL shown;
    if (!shown) {
        shown = YES;
        // the headers hold no personal data (device model, os, app build)
        AIFLog(@"find my: ua '%@' -> '%@'", ua, nua);
        AIFLog(@"find my: client info '%@' -> '%@', api %@", ci, nci, api);
        AIFLog(@"find my: headers %@", sortedKeys([req allHTTPHeaderFields]));
    }
    id c = [[NSClassFromString(@"NSURLConnection") alloc] initWithRequest:m delegate:self startImmediately:YES];
    objc_setAssociatedObject(self, &kConn, c, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}

static void fm_stop(id self, SEL _cmd) {
    [objc_getAssociatedObject(self, &kConn) cancel];
    objc_setAssociatedObject(self, &kConn, nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}

static void fm_response(id self, SEL _cmd, id conn, NSURLResponse *r) {
    long st = [r respondsToSelector:@selector(statusCode)] ? (long)[(NSHTTPURLResponse *)r statusCode] : 0;
    BOOL usedAlt = [objc_getAssociatedObject(self, &kStatus) intValue] == -1;
    objc_setAssociatedObject(self, &kStatus, @(st), OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    if (g_daemon && [[[[self request] URL] path] rangeOfString:@"register"].location != NSNotFound) {
        int was = g_regAlt;
        if (st == 401) g_regAlt = usedAlt ? 0 : 1;  // flip for the next try
        else if (st >= 200 && st < 300) g_regAlt = usedAlt ? 1 : 0;  // keep what worked
        if (was != g_regAlt) AIFLog(@"find my: next register with %@ token", g_regAlt ? @"icloud" : @"ios'");
    }
    AIFLog(@"find my: %@ -> %ld", safeWhat([[self request] URL]), st);
    // pet expired or refused: the next request does a fresh gsa login
    if (st == 401 || st == 403) @synchronized(kMark) { if (g_pet) AIFLog(@"find my: pet refused, dropping it"); g_pet = nil; }
    [[self client] URLProtocol:self didReceiveResponse:r cacheStoragePolicy:NSURLCacheStorageNotAllowed];
}

static NSURLRequest *fm_redirect(id self, SEL _cmd, id conn, NSURLRequest *req, NSURLResponse *rr) {
    if (!rr) return req;
    // hand the redirect to the app, it starts a new request that comes through here again
    NSMutableURLRequest *m = [req mutableCopy];
    [NSClassFromString(@"NSURLProtocol") removePropertyForKey:kMark inRequest:m];
    [[self client] URLProtocol:self wasRedirectedToRequest:m redirectResponse:rr];
    return nil;
}

// the app answers an auth challenge (scheme UserIdGuest) with apple id + password. the challenge goes to
// the app with us as sender, and the credential it gives back goes out as adsid + PET.
static void fm_challenge(id self, SEL _cmd, id conn, NSURLAuthenticationChallenge *ch) {
    objc_setAssociatedObject(self, &kInner, ch, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    id wrap = [[NSClassFromString(@"NSURLAuthenticationChallenge") alloc] initWithAuthenticationChallenge:ch sender:self];
    AIFLog(@"find my: auth challenge %@ (failures %ld)", ch.protectionSpace.authenticationMethod, (long)ch.previousFailureCount);
    [[self client] URLProtocol:self didReceiveAuthenticationChallenge:wrap];
}

static BOOL isDigits(NSString *u) {
    return u.length && [u rangeOfCharacterFromSet:[[NSCharacterSet decimalDigitCharacterSet] invertedSet]].location == NSNotFound;
}

static void fm_useCred(id self, SEL _cmd, NSURLCredential *cred, NSURLAuthenticationChallenge *outer) {
    NSURLAuthenticationChallenge *ch = objc_getAssociatedObject(self, &kInner);
    if (!ch) return;
    NSString *u = cred.user, *p = cred.password;
    if (logOnly() || ![prefVal(@"findMyPET", @YES) boolValue] || !u.length || !p.length || isDigits(u)) {
        [ch.sender useCredential:cred forAuthenticationChallenge:ch];
        return;
    }
    // gsa (+ 2fa code alert) must not block the thread the app answered on
    dispatch_async(dispatch_get_global_queue(0, 0), ^{
        NSString *adsid = nil, *pet = nil;
        @synchronized(kMark) {
            if (g_pet && [g_user isEqualToString:u] && [g_pw isEqualToString:p] && ch.previousFailureCount == 0) {
                adsid = g_adsid; pet = g_pet;
            }
        }
        if (!pet) {
            pet = AIFPetForTimeout(u, p, 150);
            adsid = AIFAdsidFor(u);
            if (pet && adsid.length) {
                @synchronized(kMark) { g_user = u; g_pw = p; g_pet = pet; g_adsid = adsid; g_petAt = CFAbsoluteTimeGetCurrent(); }
                AIFLog(@"find my: signed in with pet for %@", AIFMask(u));
            }
        }
        if (!pet || !adsid.length) {
            AIFLog(@"find my: no pet for %@, not sending the password", AIFMask(u));
            [ch.sender cancelAuthenticationChallenge:ch];
            return;
        }
        BOOL setup = [ch.protectionSpace.host.lowercaseString isEqualToString:@"setup.icloud.com"];
        NSURLCredential *c = [NSClassFromString(@"NSURLCredential") credentialWithUser:setup ? u : adsid password:pet persistence:NSURLCredentialPersistenceNone];
        [ch.sender useCredential:c forAuthenticationChallenge:ch];
    });
}

static void fm_noCred(id self, SEL _cmd, NSURLAuthenticationChallenge *outer) {
    NSURLAuthenticationChallenge *ch = objc_getAssociatedObject(self, &kInner);
    [ch.sender continueWithoutCredentialForAuthenticationChallenge:ch];
}
static void fm_cancelCh(id self, SEL _cmd, NSURLAuthenticationChallenge *outer) {
    NSURLAuthenticationChallenge *ch = objc_getAssociatedObject(self, &kInner);
    [ch.sender cancelAuthenticationChallenge:ch];
}
static void fm_defaultCh(id self, SEL _cmd, NSURLAuthenticationChallenge *outer) {
    NSURLAuthenticationChallenge *ch = objc_getAssociatedObject(self, &kInner);
    if ([ch.sender respondsToSelector:@selector(performDefaultHandlingForAuthenticationChallenge:)])
        [ch.sender performDefaultHandlingForAuthenticationChallenge:ch];
    else [ch.sender continueWithoutCredentialForAuthenticationChallenge:ch];
}
static void fm_rejectCh(id self, SEL _cmd, NSURLAuthenticationChallenge *outer) {
    NSURLAuthenticationChallenge *ch = objc_getAssociatedObject(self, &kInner);
    if ([ch.sender respondsToSelector:@selector(rejectProtectionSpaceAndContinueWithChallenge:)])
        [ch.sender rejectProtectionSpaceAndContinueWithChallenge:ch];
    else [ch.sender continueWithoutCredentialForAuthenticationChallenge:ch];
}

static void fm_data(id self, SEL _cmd, id conn, NSData *d) {
    NSMutableData *b = objc_getAssociatedObject(self, &kBuf);
    if (!b) { b = [NSMutableData data]; objc_setAssociatedObject(self, &kBuf, b, OBJC_ASSOCIATION_RETAIN_NONATOMIC); }
    if (b.length < 65536) [b appendData:d];
    [[self client] URLProtocol:self didLoadData:d];
}

// only the shape of the answer: key names, status fields and alert texts. never content (devices, locations)
static void logAnswer(id self) {
    NSData *b = objc_getAssociatedObject(self, &kBuf);
    id j = b.length ? [NSJSONSerialization JSONObjectWithData:b options:0 error:NULL] : nil;
    NSString *what = safeWhat([[self request] URL]);
    if (![j isKindOfClass:[NSDictionary class]]) { AIFLog(@"find my: %@ answer %lu bytes, not json", what, (unsigned long)b.length); return; }
    NSMutableArray *extra = [NSMutableArray array];
    for (NSString *k in @[@"statusCode", @"alert"]) {
        id v = j[k];
        if ([v isKindOfClass:[NSString class]] || [v isKindOfClass:[NSNumber class]]) [extra addObject:[NSString stringWithFormat:@"%@=%@", k, v]];
        else if ([v isKindOfClass:[NSDictionary class]] && [k isEqualToString:@"alert"]) [extra addObject:[NSString stringWithFormat:@"alert=%@", v]];
    }
    id content = j[@"content"];
    if ([content isKindOfClass:[NSArray class]]) {
        // per device only flags, no names, no coordinates
        NSMutableArray *ds = [NSMutableArray array];
        for (id d in content) {
            if (![d isKindOfClass:[NSDictionary class]]) continue;
            id loc = d[@"location"];
            [ds addObject:[NSString stringWithFormat:@"%@/%@ status %@ locEnabled %@ loc %@ locating %@ this %@",
                d[@"deviceClass"], d[@"rawDeviceModel"], d[@"deviceStatus"], d[@"locationEnabled"],
                [loc isKindOfClass:[NSDictionary class]] ? @"yes" : @"no", d[@"isLocating"], d[@"thisDevice"]]];
        }
        static NSString *last;
        NSString *line = [ds componentsJoinedByString:@" | "];
        if (![line isEqualToString:last]) { last = line; AIFLog(@"find my: %lu devices: %@", (unsigned long)ds.count, line); }
    }
    id locs = j[@"locations"];
    if ([locs isKindOfClass:[NSArray class]]) {
        // find my friends: only whether a location came, never the location or who
        NSUInteger with = 0; NSMutableSet *keys = [NSMutableSet set], *lkeys = [NSMutableSet set];
        for (id l in locs) {
            if (![l isKindOfClass:[NSDictionary class]]) continue;
            [keys addObjectsFromArray:[l allKeys]];
            // status codes only (no id, no location)
            id ls = l[@"locationStatus"], st = l[@"status"];
            [keys addObject:[NSString stringWithFormat:@"[status %@ locationStatus %@]", st, [ls isKindOfClass:[NSDictionary class]] ? [[ls allKeys] componentsJoinedByString:@"+"] : ls]];
            if ([l[@"location"] isKindOfClass:[NSDictionary class]]) { with++; [lkeys addObjectsFromArray:[l[@"location"] allKeys]]; }
        }
        AIFLog(@"find my: %@ locations %lu, with location %lu | keys %@ | location keys %@", what, (unsigned long)[locs count], (unsigned long)with,
               [[keys.allObjects sortedArrayUsingSelector:@selector(compare:)] componentsJoinedByString:@","],
               [[lkeys.allObjects sortedArrayUsingSelector:@selector(compare:)] componentsJoinedByString:@","]);
    }
    // the newer fields: plain numbers and status words only, never ids
    if (g_friends) {
        NSMutableArray *nf = [NSMutableArray array];
        for (NSString *k in @[@"fetchStatus", @"fallbackToLegacyIntervalInSec", @"liveAnimationInterval"]) {
            id v = j[k];
            if (v) [nf addObject:[NSString stringWithFormat:@"%@=%@", k, [v isKindOfClass:[NSString class]] || [v isKindOfClass:[NSNumber class]] ? v : [v class]]];
        }
        id lip = j[@"locateInProgress"];
        if ([lip isKindOfClass:[NSArray class]]) {
            NSMutableArray *sts = [NSMutableArray array];
            for (id e in lip) [sts addObject:[e isKindOfClass:[NSDictionary class]] ? [NSString stringWithFormat:@"%@(%@)", e[@"status"], sortedKeys(e)] : @"?"];
            [nf addObject:[NSString stringWithFormat:@"locateInProgress=[%@]", [sts componentsJoinedByString:@" "]]];
        } else if (lip) [nf addObject:[NSString stringWithFormat:@"locateInProgress=%@", [lip class]]];
        id cfg = j[@"config"];
        if ([cfg isKindOfClass:[NSDictionary class]]) [nf addObject:[NSString stringWithFormat:@"config %@", sortedKeys(cfg)]];
        if (nf.count) AIFLog(@"find my: %@ %@", what, [nf componentsJoinedByString:@" "]);
    }
    id fol = j[@"following"];
    if ([fol isKindOfClass:[NSArray class]]) AIFLog(@"find my: following %lu", (unsigned long)[fol count]);
    id sc = j[@"serverContext"];
    AIFLog(@"find my: %@ answer keys %@ %@ | serverContext %@", what, sortedKeys(j), [extra componentsJoinedByString:@" "], sortedKeys(sc));
    if ([sc isKindOfClass:[NSDictionary class]]) {
        NSMutableArray *ver = [NSMutableArray array];
        for (NSString *k in sc) {
            NSString *lk = k.lowercaseString;
            if ([lk rangeOfString:@"version"].location != NSNotFound || [lk rangeOfString:@"update"].location != NSNotFound ||
                [lk rangeOfString:@"min"].location != NSNotFound || [lk rangeOfString:@"lifespan"].location != NSNotFound || [lk rangeOfString:@"upgrade"].location != NSNotFound)
                [ver addObject:[NSString stringWithFormat:@"%@=%@", k, sc[k]]];
        }
        if (ver.count) AIFLog(@"find my: serverContext %@", [ver componentsJoinedByString:@" "]);
    }
}

static void fm_done(id self, SEL _cmd, id conn) {
    logAnswer(self);
    [[self client] URLProtocolDidFinishLoading:self];
    objc_setAssociatedObject(self, &kConn, nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    objc_setAssociatedObject(self, &kInner, nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}

static void fm_fail(id self, SEL _cmd, id conn, NSError *e) {
    AIFLog(@"find my: %@ failed %@ %ld", safeWhat([[self request] URL]), e.domain, (long)e.code);
    [[self client] URLProtocol:self didFailWithError:e];
    objc_setAssociatedObject(self, &kConn, nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}

void AIFInstallFindMy(BOOL daemon, BOOL friends) {
    static BOOL done;
    g_daemon = daemon;
    g_friends = friends;
    Class base = NSClassFromString(@"NSURLProtocol");
    if (done || !base || !NSClassFromString(@"NSURLConnection")) return;
    done = YES;
    // the apps keep core data in ~/Documents. outside the app store (/Applications) that's /var/mobile/Documents,
    // missing on some devices -> crash at launch. postinst makes it too, this covers apps installed later
    if (!daemon) {
        NSString *docs = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents"];
        if (![[NSFileManager defaultManager] fileExistsAtPath:docs]) {
            BOOL ok = [[NSFileManager defaultManager] createDirectoryAtPath:docs withIntermediateDirectories:YES attributes:nil error:NULL];
            AIFLog(@"find my: no Documents folder, created %d", ok);
        }
    }
    Class c = objc_allocateClassPair(base, "AIFFindMyProtocol", 0);
    if (!c) return;
    Class meta = object_getClass(c);
    class_addMethod(meta, @selector(canInitWithRequest:), (IMP)fm_canInit, "c@:@");
    class_addMethod(meta, @selector(canonicalRequestForRequest:), (IMP)fm_canonical, "@@:@");
    class_addMethod(c, @selector(startLoading), (IMP)fm_start, "v@:");
    class_addMethod(c, @selector(stopLoading), (IMP)fm_stop, "v@:");
    class_addMethod(c, @selector(connection:willSendRequest:redirectResponse:), (IMP)fm_redirect, "@@:@@@");
    class_addMethod(c, @selector(connection:didReceiveResponse:), (IMP)fm_response, "v@:@@");
    class_addMethod(c, @selector(connection:didReceiveData:), (IMP)fm_data, "v@:@@");
    class_addMethod(c, @selector(connection:willSendRequestForAuthenticationChallenge:), (IMP)fm_challenge, "v@:@@");
    class_addMethod(c, @selector(useCredential:forAuthenticationChallenge:), (IMP)fm_useCred, "v@:@@");
    class_addMethod(c, @selector(continueWithoutCredentialForAuthenticationChallenge:), (IMP)fm_noCred, "v@:@");
    class_addMethod(c, @selector(cancelAuthenticationChallenge:), (IMP)fm_cancelCh, "v@:@");
    class_addMethod(c, @selector(performDefaultHandlingForAuthenticationChallenge:), (IMP)fm_defaultCh, "v@:@");
    class_addMethod(c, @selector(rejectProtectionSpaceAndContinueWithChallenge:), (IMP)fm_rejectCh, "v@:@");
    Protocol *sp = objc_getProtocol("NSURLAuthenticationChallengeSender");
    if (sp) class_addProtocol(c, sp);
    class_addMethod(c, @selector(connectionDidFinishLoading:), (IMP)fm_done, "v@:@");
    class_addMethod(c, @selector(connection:didFailWithError:), (IMP)fm_fail, "v@:@@");
    objc_registerClassPair(c);
    [base registerClass:c];
    Class ad = objc_getClass("AppDelegate");
    if (stayOn() && fixOn() && objc_getClass("FMIPAccount") && class_getInstanceMethod(ad, @selector(applicationDidBecomeActive:)))
        MSHookMessageEx(ad, @selector(applicationDidBecomeActive:), (IMP)h_active, (IMP *)&o_active);
    AIFLog(@"find my: url protocol on %d (app %@, os %@)", fixOn(), appVer(), osVer());
}
