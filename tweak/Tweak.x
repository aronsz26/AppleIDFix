// Copyright (c) 2026 aronsz26 / Classic Project. All rights reserved.
// Source available, see LICENSE: read only, no copying or changing without permission.
// hooks for the iOS 6 sign-in paths
// on by default after installing, the Enabled switch turns everything off.
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#import <dlfcn.h>
#import <fcntl.h>
#import <Security/Security.h>
#import <CommonCrypto/CommonDigest.h>
#import "RootG2.h"
#import "AIFCore.h"

@interface AARequest : NSObject
- (id)urlRequest;
@end
@interface AAAuthenticateRequest : AARequest
- (id)initWithUsername:(NSString *)user password:(NSString *)password;
@end
@interface AAUpdateProvisioningRequest : AARequest
@end
@interface AASetupAssistantDelegateTokenFetchRequest : AARequest
@end
@interface AASetupAssistantSetupDelegatesRequest : AARequest
@end
@interface AAResponse : NSObject
@end
@interface AARequester : NSObject
@end
@interface IMDAppleIDRegistrationCenter : NSObject
@end
@interface FTProfileAuthenticationMessage : NSObject
- (id)messageBody;
@end
@interface GKClientProxy : NSObject
@end
@interface AuthenticateAttemptOperation : NSObject
- (id)requestProperties;
- (BOOL)_shouldUseHeadlessRequest;
- (BOOL)_sendAuthenticateRequest:(NSError **)error;
- (void)operation:(id)op willSendRequest:(id)req;
- (id)operation:(id)op processData:(id)data error:(NSError **)error;
- (id)signInResponse;
@end
// itunesstored: what the user typed in the sign-in prompt
@interface SignInResponse : NSObject
- (NSString *)password;
- (void)setPassword:(NSString *)password;
@end
// in itunesstored itself (not the framework): the device's own FairPlay SAP session
@interface ISFairPlaySAPSession : NSObject
- (id)exchangeData:(id)data error:(NSError **)error;
- (BOOL)isComplete;
- (id)signatureStringForData:(id)data error:(NSError **)error;
@end
@interface SetupFairPlaySAPSessionOperation : NSObject
- (id)initWithAuthenticationContext:(id)ctx;
- (void)run;
- (ISFairPlaySAPSession *)SAPSession;
- (BOOL)usedCachedSession;
@end
@interface SSMutableAuthenticationContext : NSObject
@end
@interface ISCertificate : NSObject
- (BOOL)isValid;
- (void)setCertificateData:(id)data;
@end
@interface ISLoadURLBagOperation : NSObject
@end
@interface ISDevice : NSObject
- (BOOL)checkCapabilities:(id)caps withMismatches:(void *)mismatches;
@end

// the 9.3 sdk puts NSMutableURLRequest in CFNetwork, on iOS 6 it lives in Foundation -> look it up by name
static id g_prefsBool(NSString *k, id def) {
    id v = [NSDictionary dictionaryWithContentsOfFile:@"/var/mobile/Library/Preferences/" AIF_DOMAIN ".plist"][k];
    return v ?: def;
}

static Class MReq(void) {
    static Class c;
    if (!c) c = NSClassFromString(@"NSMutableURLRequest");
    return c;
}

static BOOL active(NSString *svc) {
    return AIFEnabled() && AIFServiceOn(svc);
}

static BOOL appleHost(NSURL *u) {
    NSString *h = u.host.lowercaseString;
    return [h hasSuffix:@".apple.com"] || [h hasSuffix:@".icloud.com"];
}

// without a PET the plain password must never reach apple: it is refused anyway and every refusal
// counts towards locking the apple id. so the request goes nowhere and ios shows a network error.
static void deadEnd(NSMutableURLRequest *m, NSString *why) {
    AIFLog(@"no pet (%@): request not sent to apple", why);
    m.URL = [NSURL URLWithString:@"http://127.0.0.1:9/appleidfix-no-pet"];
    m.HTTPBody = nil;
    [m setValue:nil forHTTPHeaderField:@"Authorization"];
}

// --- iCloud / Apple ID (Preferences, Setup, accountsd) ---
%group AA

%hook AARequest
- (id)urlRequest {
    id r = %orig;
    if (![r isKindOfClass:MReq()]) return r;
    NSMutableURLRequest *m = r;
    AIFLog(@"AA %@ -> %@", NSStringFromClass([self class]), m.URL.path);
    BOOL isLoginOrCreate = [m.URL.path rangeOfString:@"login_or_create_account"].location != NSNotFound;
    // experiment: skip anisette on login_or_create_account (pref), it may 500 on the extra headers
    // login_or_create_account 500s when it carries the GSA anisette headers; it only needs the
    // credential (PET via the authenticate step). default on, pref can turn it off.
    BOOL skipAnisetteHere = isLoginOrCreate &&
        [g_prefsBool(@"skipAnisetteOnLoginCreate", @YES) boolValue];
    // configurations/init needs no credential. with the windows client-info apple hands back a
    // windows config without the iosbuddy loginDelegates url, and the token fetch then posts to "/"
    BOOL isConfig = [m.URL.path hasPrefix:@"/configurations"];
    if (active(@"icloud") && appleHost(m.URL) && ![NSThread isMainThread] && !skipAnisetteHere && !isConfig) AIFDecorate(m);
    if (isLoginOrCreate || [m.URL.path rangeOfString:@"createDelegateAccounts"].location != NSNotFound) {
        NSArray *hk = [[m allHTTPHeaderFields] allKeys];
        AIFLog(@"   req headers: %@", [[hk sortedArrayUsingSelector:@selector(compare:)] componentsJoinedByString:@","]);
        id body = m.HTTPBody ? [NSPropertyListSerialization propertyListWithData:m.HTTPBody options:0 format:NULL error:NULL] : nil;
        if ([body isKindOfClass:[NSDictionary class]])
            AIFLog(@"   req body keys: %@", [[body allKeys] componentsJoinedByString:@","]);
    }
    return m;
}
%end

%hook AAAuthenticateRequest
- (id)urlRequest {
    NSMutableURLRequest *m = %orig;
    NSString *u = nil, *p = nil;
    if (![m isKindOfClass:MReq()]) return m;
    if (AIFParseBasic([m valueForHTTPHeaderField:@"Authorization"], &u, &p)) {
        AIFLog(@"authenticate: password auth for %@", AIFMask(u));
        if (active(@"icloud")) {
            NSString *pet = AIFPetFor(u, p);
            if (pet) [m setValue:AIFMakeBasic(u, pet) forHTTPHeaderField:@"Authorization"];
            else deadEnd(m, @"authenticate");
        }
    }
    return m;
}
%end

// get_account_settings signs in with "dsid:token". without a token ios falls back to "apple id:password",
// and without a saved password that is literally "(null)": a wrong password for apple, every time the
// icloud page opens. never let that out.
static BOOL aifIsDsid(NSString *u) {
    return u.length && [u rangeOfCharacterFromSet:[[NSCharacterSet decimalDigitCharacterSet] invertedSet]].location == NSNotFound;
}

%hook AAUpdateProvisioningRequest
- (id)urlRequest {
    NSMutableURLRequest *m = %orig;
    NSString *u = nil, *p = nil;
    if (![m isKindOfClass:MReq()] || !AIFParseBasic([m valueForHTTPHeaderField:@"Authorization"], &u, &p)) return m;
    BOOL empty = !p.length || [p isEqualToString:@"(null)"];
    AIFLog(@"account settings: %@ auth%@", aifIsDsid(u) ? @"token" : @"password", empty ? @", but it's empty" : @"");
    if (!active(@"icloud")) return m;
    if (aifIsDsid(u) && !empty) {
        // sign-in service down: without its data apple says 401 and ios asks for a password it can't use.
        // a network error is the honest answer then
        if (![NSThread isMainThread] && ![m valueForHTTPHeaderField:@"X-Apple-I-MD"]) deadEnd(m, @"account settings, no anisette");
        return m;
    }
    // only a pet that's already there, opening a settings page must not start a login
    NSString *pet = !empty && AIFHasPet(u, p) ? AIFPetFor(u, p) : nil;
    if (pet) [m setValue:AIFMakeBasic(u, pet) forHTTPHeaderField:@"Authorization"];
    else deadEnd(m, @"account settings");
    return m;
}
%end

// apple doesn't put the icloud token into loginDelegates any more (mobileme: status 1 "exception while
// creating delegate account"). ios saves the answer anyway, drops the token it had and asks for the password
// again every time. /setup/authenticate still hands it out, so get it there and put it into the answer.
static NSString *g_dlUser, *g_dlPw;  // only between the request and its answer
static NSObject *dlLock(void) { static NSObject *l; static dispatch_once_t o; dispatch_once(&o, ^{ l = [NSObject new]; }); return l; }

static NSDictionary *aifICloudLogin(NSString *user, NSString *pw) {
    Class c = objc_getClass("AAAuthenticateRequest");
    // never a second gsa login for this, only with the pet that's already there
    if (!c || !AIFHasPet(user, pw)) return nil;
    NSMutableURLRequest *m = [[(AAAuthenticateRequest *)[c alloc] initWithUsername:user password:pw] urlRequest];
    if (![m isKindOfClass:MReq()] || ![m.URL.scheme isEqualToString:@"https"] || !appleHost(m.URL)) return nil;
    m.timeoutInterval = [NSThread isMainThread] ? 8 : 15;
    NSHTTPURLResponse *r = nil;
    NSData *d = [NSClassFromString(@"NSURLConnection") sendSynchronousRequest:m returningResponse:&r error:NULL];
    id p = d.length ? [NSPropertyListSerialization propertyListWithData:d options:0 format:NULL error:NULL] : nil;
    AIFLog(@"icloud token: authenticate -> %ld", (long)([r respondsToSelector:@selector(statusCode)] ? r.statusCode : -1));
    return [p isKindOfClass:[NSDictionary class]] ? p : nil;
}

static NSData *aifAddICloudToken(NSData *data) {
    NSString *user, *pw;
    @synchronized(dlLock()) { user = g_dlUser; pw = g_dlPw; g_dlUser = g_dlPw = nil; }
    if (!user || !pw || !data.length) return data;
    NSMutableDictionary *d = [NSPropertyListSerialization propertyListWithData:data options:NSPropertyListMutableContainers format:NULL error:NULL];
    if (![d isKindOfClass:[NSMutableDictionary class]] || [[d[@"status"] description] intValue] != 0) return data;
    NSMutableDictionary *del = d[@"delegates"];
    if (![del isKindOfClass:[NSMutableDictionary class]]) return data;
    NSDictionary *mm = del[@"com.apple.mobileme"];
    if (![mm isKindOfClass:[NSDictionary class]]) return data;  // not asked for
    id sd = mm[@"service-data"], t = [sd isKindOfClass:[NSDictionary class]] ? sd[@"tokens"] : nil;
    if ([t isKindOfClass:[NSDictionary class]] && [t[@"mmeAuthToken"] length]) return data;

    NSDictionary *a = aifICloudLogin(user, pw);
    NSDictionary *tokens = a[@"tokens"], *info = a[@"appleAccountInfo"];
    if (![tokens isKindOfClass:[NSDictionary class]] || ![tokens[@"mmeAuthToken"] isKindOfClass:[NSString class]] || ![tokens[@"mmeAuthToken"] length]) {
        AIFLog(@"icloud token: none, answer left alone");
        return data;
    }
    if (![info isKindOfClass:[NSDictionary class]]) info = nil;
    NSString *mine = [info[@"dsPrsID"] description], *theirs = [d[@"dsid"] description];
    if (mine.length && theirs.length && ![mine isEqualToString:theirs]) { AIFLog(@"icloud token: other account, not used"); return data; }
    NSMutableDictionary *s = [@{@"tokens": tokens} mutableCopy];
    if (info) s[@"appleAccountInfo"] = info;
    del[@"com.apple.mobileme"] = @{@"status": @0, @"service-data": s};
    NSData *out = [NSPropertyListSerialization dataWithPropertyList:d format:NSPropertyListXMLFormat_v1_0 options:0 error:NULL];
    AIFLog(@"icloud token: added to the loginDelegates answer %d", out != nil);
    return out ?: data;
}

// loginDelegates (iOS 6) and createDelegateAccounts (iOS 5 + 6) carry the password in the plist body
static void swapBodyPassword(NSMutableURLRequest *m, NSString *what) {
    if (![m isKindOfClass:MReq()] || !m.HTTPBody) return;
    NSMutableDictionary *d = [NSPropertyListSerialization propertyListWithData:m.HTTPBody
        options:NSPropertyListMutableContainers format:NULL error:NULL];
    if (![d isKindOfClass:[NSMutableDictionary class]]) return;
    NSString *u = d[@"apple-id"], *p = d[@"password"];
    if (![u isKindOfClass:[NSString class]]) u = nil;  // only plain strings go any further
    if (![p isKindOfClass:[NSString class]]) p = nil;
    AIFLog(@"%@ for %@, delegates %@", what, AIFMask(u),
        [d[@"delegates"] isKindOfClass:[NSDictionary class]] ? [d[@"delegates"] allKeys] : nil);
    // field names + kind only, never values (password may be a token here)
    NSMutableArray *kinds = [NSMutableArray array];
    // no size for secrets (password length is nobody's business, logs get sent)
    for (NSString *k in d) {
        BOOL secret = [k.lowercaseString rangeOfString:@"password"].location != NSNotFound || [k.lowercaseString rangeOfString:@"token"].location != NSNotFound;
        [kinds addObject:[NSString stringWithFormat:@"%@:%@%lu", k, NSStringFromClass([d[k] class]),
            (unsigned long)(!secret && [d[k] respondsToSelector:@selector(length)] ? [d[k] length] : 0)]];
    }
    AIFLog(@"   req fields %@", [kinds componentsJoinedByString:@" "]);
    // per delegate: which parameters ios sends (names + kind/size, no values)
    if ([d[@"delegates"] isKindOfClass:[NSDictionary class]])
        for (NSString *dk in d[@"delegates"]) {
            id dv = d[@"delegates"][dk];
            NSMutableArray *pk = [NSMutableArray array];
            if ([dv isKindOfClass:[NSDictionary class]])
                for (NSString *k in dv) {
                    BOOL secret = [k.lowercaseString rangeOfString:@"password"].location != NSNotFound || [k.lowercaseString rangeOfString:@"token"].location != NSNotFound;
                    [pk addObject:[NSString stringWithFormat:@"%@:%@%lu", k, NSStringFromClass([dv[k] class]),
                        (unsigned long)(!secret && [dv[k] respondsToSelector:@selector(length)] ? [dv[k] length] : 0)]];
                }
            AIFLog(@"   delegate %@ params %@", dk, pk.count ? [pk componentsJoinedByString:@" "] : @"(none)");
        }
    AIFLog(@"   req headers %@", [[[[m allHTTPHeaderFields] allKeys] sortedArrayUsingSelector:@selector(compare:)] componentsJoinedByString:@","]);
    if (!active(@"icloud") || !u || !p) return;
    NSString *pet = AIFPetFor(u, p);
    if (!pet) { deadEnd(m, what); return; }
    if ([what isEqualToString:@"loginDelegates"]) @synchronized(dlLock()) { g_dlUser = [u copy]; g_dlPw = [p copy]; }
    d[@"password"] = pet;
    m.HTTPBody = [NSPropertyListSerialization dataWithPropertyList:d format:NSPropertyListXMLFormat_v1_0 options:0 error:NULL];
}

%hook AASetupAssistantDelegateTokenFetchRequest
- (id)urlRequest {
    NSMutableURLRequest *m = %orig;
    swapBodyPassword(m, @"loginDelegates");
    return m;
}
%end

// response logging: http status, field names and status messages only, never values of tokens
%hook AARequester
- (void)connection:(NSURLConnection *)c didReceiveResponse:(NSURLResponse *)r {
    NSInteger code = [r respondsToSelector:@selector(statusCode)] ? [(NSHTTPURLResponse *)r statusCode] : -1;
    AIFLog(@"<- %ld %@", (long)code, r.URL.path);
    %orig;
}
- (void)connection:(NSURLConnection *)c didFailWithError:(NSError *)e {
    AIFLog(@"<- failed %@: %@", c.originalRequest.URL.path, e);
    if ([c.originalRequest.URL.path hasSuffix:@"loginDelegates"]) @synchronized(dlLock()) { g_dlUser = g_dlPw = nil; }
    %orig;
}
%end

%hook AAResponse
- (id)initWithHTTPResponse:(id)resp data:(NSData *)data bodyIsPlist:(BOOL)plist {
    if (plist && [resp respondsToSelector:@selector(URL)] && [[[resp URL] path] hasSuffix:@"loginDelegates"]) data = aifAddICloudToken(data);
    id r = %orig(resp, data, plist);
    if (plist && data.length) {
        id d = [NSPropertyListSerialization propertyListWithData:data options:0 format:NULL error:NULL];
        if ([d isKindOfClass:[NSDictionary class]]) {
            NSMutableArray *msgs = [NSMutableArray array];
            for (NSString *k in @[@"status", @"status-message", @"statusMessage", @"error", @"title", @"message"])
                if (d[k]) [msgs addObject:[NSString stringWithFormat:@"%@=%@", k, d[k]]];
            AIFLog(@"   body keys %@ %@", [[d allKeys] componentsJoinedByString:@","], [msgs componentsJoinedByString:@" "]);
#ifdef DEBUG
            AIFDebugBody(d);
#endif
        }
    } else {
        AIFLog(@"   body %lu bytes (plist %d)", (unsigned long)data.length, plist);
    }
    return r;
}
%end

%hook AASetupAssistantSetupDelegatesRequest
- (id)urlRequest {
    NSMutableURLRequest *m = %orig;
    swapBodyPassword(m, @"createDelegateAccounts");
    return m;
}
%end

%end

// --- iMessage / FaceTime registration (imagent) ---
%group IDS

%hook IMDAppleIDRegistrationCenter
- (void)__reallySendAuthentication:(id)reg password:(id)pw {
    NSString *email = [reg respondsToSelector:@selector(email)] ? [reg performSelector:@selector(email)] : nil;
    AIFLog(@"ids auth for %@ (has password %d)", AIFMask(email), [pw length] > 0);
    if (!active(@"ids") || ![pw length] || !email) {
        %orig;
        return;
    }
    // gsa can wait for a 2fa code, so do it off the imagent main thread
    dispatch_async(dispatch_get_global_queue(0, 0), ^{
        NSString *pet = AIFPetFor(email, pw);
        dispatch_async(dispatch_get_main_queue(), ^{
            if (!pet) { AIFLog(@"no pet (ids): not sending the password to apple"); return; }
            %orig(reg, pet);
        });
    });
}
%end

%hook FTProfileAuthenticationMessage
- (id)messageBody {
    id b = %orig;
    AIFLog(@"vc-profile-authenticate body keys %@", [b isKindOfClass:[NSDictionary class]] ? [b allKeys] : nil);
    return b;
}
%end

%end

// --- Game Center (gamed) ---
%group GK

%hook GKClientProxy
- (void)_authenticateUsername:(id)user password:(id)pw validateOnly:(BOOL)validate handler:(id)handler {
    AIFLog(@"gk-authenticate-user for %@ validateOnly %d", AIFMask(user), validate);
    if (!active(@"gamecenter") || ![pw length]) {
        %orig;
        return;
    }
    AIFLog(@"gk: hook on main thread %d", [NSThread isMainThread]);
    if (![NSThread isMainThread]) {
        // gamed answers its xpc clients on a background queue: wait for the PET right here, that also
        // keeps gamed busy (it exits when idle) and keeps the reply on the queue it came from
        NSString *pet = AIFPetFor(user, pw);
        if (!pet) { AIFLog(@"no pet (gk): not sending the password to apple"); return; }
        AIFLog(@"gk: calling original with pet");
        %orig(user, pet, validate, handler);
        AIFLog(@"gk: original returned");
        return;
    }
    // main thread: gamed's main queue is not drained, so stay on a background queue and hold a
    // transaction so gamed does not exit meanwhile
    static void (*tb)(void), (*te)(void);
    if (!tb) { tb = (void (*)(void))dlsym(RTLD_DEFAULT, "xpc_transaction_begin"); te = (void (*)(void))dlsym(RTLD_DEFAULT, "xpc_transaction_end"); }
    if (tb && te) tb();
    dispatch_async(dispatch_get_global_queue(0, 0), ^{
        NSString *pet = AIFPetFor(user, pw);
        if (!pet) { AIFLog(@"no pet (gk): not sending the password to apple"); if (tb && te) te(); return; }
        AIFLog(@"gk: calling original with pet (bg)");
        %orig(user, pet, validate, handler);
        AIFLog(@"gk: original returned");
        if (tb && te) te();
    });
}
%end

%end

// gamed checks the signed Game Center bag (init.gc.apple.com) against the system roots. today it
// chains to DigiCert Global Root G2, which iOS 6 does not have -> "Could not connect to Game Center
// server". add that one root as an extra anchor; chain and SHA-1 signature are still checked.
%group GKBag

%hook GKStoreBag
- (SecTrustRef)_createTrustForCertificates:(id)certs host:(id)host {
    SecTrustRef t = %orig;
    if (!t) return t;
    static NSArray *anchors;
    if (!anchors) {
        NSData *der = [NSData dataWithBytes:aif_root_g2 length:aif_root_g2_len];
        SecCertificateRef c = SecCertificateCreateWithData(NULL, (__bridge CFDataRef)der);
        if (c) anchors = [[NSArray alloc] initWithObjects:(__bridge_transfer id)c, nil];
    }
    if (anchors) {
        SecTrustSetAnchorCertificates(t, (__bridge CFArrayRef)anchors);
        SecTrustSetAnchorCertificatesOnly(t, false);
    }
    AIFLog(@"gc bag trust for %@: added G2 anchor %d", host, anchors != nil);
    return t;
}
- (BOOL)_checkData:(id)data againstSignature:(id)sig withTrust:(SecTrustRef)trust {
    BOOL ok = %orig;
    AIFLog(@"gc bag signature check: %d", ok);
    return ok;
}
%end

%end

// --- App Store / iTunes (itunesstored) ---
static char kAIFNativeOp;   // on the ISStoreURLOperation: this is our native/fast request
static char kAIFStoreResp;  // on the AuthenticateAttemptOperation: what native/fast answered
static char kAIFStoreParams; // on the AuthenticateAttemptOperation: last authenticate parameters (iOS 6.0 body)

// iOS 6.0 (10A403/10A407/...) differs from 6.1 (itunesstored 842.8 vs 858.20, checked in both binaries):
//  - AuthenticateAttemptOperation has NO operation:willSendRequest: and NO operation:processData:error:.
//    the Store hooks on them were never installed, so nothing signed or filtered the request there
//    (and the log showed no "store willSendRequest" line although the request did go out).
//  - _newAuthenticateAccountURLOperation sends the parameters as multipart/form-data
//    (setMultiPartFormDataWithDictionary:), 6.1 as POST application/x-apple-plist.
// iOS 6.0's ISURLOperation still asks its delegate for both (respondsToSelector: in _sendRequestToDelegate:
// and _handleFinishedLoading, like PurchaseOperation uses it), so on 6.0 the tweak adds the two methods
// as plain pass-throughs before the Store hooks are installed. then the same hooks as on 6.1 run, and the
// willSendRequest hook turns the multipart body into the 6.1 plist body before signing it. on 6.1 both
// methods exist, nothing is added and nothing changes.
static BOOL g_store60;

static void aifStoreWillSendPassThrough(id self, SEL _cmd, id op, id req) {}
static id aifStoreProcessDataPassThrough(id self, SEL _cmd, id op, id data, NSError **error) { return data; }

static void aifStorePrepare60(void) {
    Class c = objc_getClass("AuthenticateAttemptOperation");
    if (!c) return;
    BOOL ws = class_getInstanceMethod(c, @selector(operation:willSendRequest:)) != NULL;
    BOOL pd = class_getInstanceMethod(c, @selector(operation:processData:error:)) != NULL;
    if (ws && pd) return;
    if (!ws) class_addMethod(c, @selector(operation:willSendRequest:), (IMP)aifStoreWillSendPassThrough, "v@:@@");
    if (!pd) class_addMethod(c, @selector(operation:processData:error:), (IMP)aifStoreProcessDataPassThrough, "@@:@@^@");
    g_store60 = YES;
    AIFLog(@"store: iOS 6.0 authenticate, added delegate methods (willSendRequest %d, processData %d)", !ws, !pd);
}

// native/fast answer -> small summary (no token values) + a copy for iOS 6 without the fields that
// made iOS 6 fail with "Cannot connect" in nov (StoreFix6: nested subscriptionStatus/accountFlags; status
// -128 -> dialog loop). no whitelist: the full answer worked on 8.12., only drop the known trouble.
static NSData *aifFilterAuthResponse(NSData *data, NSDictionary **summary) {
    id p = data.length ? [NSPropertyListSerialization propertyListWithData:data options:NSPropertyListMutableContainers format:NULL error:NULL] : nil;
    if (![p isKindOfClass:[NSMutableDictionary class]]) { if (summary) *summary = @{@"empty": @YES}; return data; }
    NSMutableDictionary *d = p;
    NSString *ft = [d[@"failureType"] description] ?: @"", *cm = [d[@"customerMessage"] description] ?: @"";
    id pt = d[@"passwordToken"];
    BOOL token = [pt isKindOfClass:[NSString class]] && [pt length] > 0;  // apple's answer, don't trust its types
    if (summary) *summary = @{@"failureType": ft, @"customerMessage": cm, @"token": @(token)};
    NSMutableArray *removed = [NSMutableArray array];
    if ([g_prefsBool(@"storeFilterResponse", @YES) boolValue]) {
        for (NSString *k in @[@"subscriptionStatus", @"accountFlags", @"metrics"])
            if (d[k]) { [d removeObjectForKey:k]; [removed addObject:k]; }
        id st = d[@"status"];
        if (token && [st respondsToSelector:@selector(integerValue)] && [st integerValue] != 0) {
            d[@"status"] = @0;
            [removed addObject:@"status->0"];
        }
    }
    AIFLog(@"store response: token %d dsid %d failureType '%@' message '%@' | keys %@%@", token,
        d[@"dsPersonId"] != nil, ft, cm.length > 120 ? [cm substringToIndex:120] : cm,
        [[d allKeys] componentsJoinedByString:@","],
        removed.count ? [@" | filtered " stringByAppendingString:[removed componentsJoinedByString:@","]] : @"");
    if (!removed.count) return data;
    NSData *out = [NSPropertyListSerialization dataWithPropertyList:d format:NSPropertyListXMLFormat_v1_0 options:0 error:NULL];
    return out ?: data;
}

// apple wants the 2fa code: ipatool sees failureType "" + MZFinance.BadLogin.Configurator_message; with
// the iOS 6 client the first answer was failureType -5000 + "Check the account information you entered
// and try again." while the code already appeared on the other device (8.12. 21:07). no token either way.
// last native/fast request went out with a sap signature? unsigned ones get -5000 and apple sends no code
static BOOL g_storeSigned;

static BOOL aifLooksLike2FA(NSDictionary *r) {
    if (!r || [r[@"token"] boolValue] || r[@"empty"]) return NO;
    NSString *ft = r[@"failureType"], *cm = [r[@"customerMessage"] lowercaseString];
    if ([cm rangeOfString:@"disabled"].location != NSNotFound) return NO;
    return [cm rangeOfString:@"badlogin"].location != NSNotFound ||
           [cm rangeOfString:@"check the account information"].location != NSNotFound ||
           [ft isEqualToString:@"-5000"] || (!ft.length && cm.length);
}

// the user already typed password + 6-digit code (the "appended" way that worked by hand)
static BOOL aifEndsWithCode(NSString *pw) {
    if (pw.length < 7) return NO;
    NSString *t = [pw substringFromIndex:pw.length - 6];
    return [t rangeOfCharacterFromSet:[[NSCharacterSet decimalDigitCharacterSet] invertedSet]].location == NSNotFound;
}

%group Store

// iOS 6's AuthenticateAttemptOperation has two paths (found in itunesstored):
//   _sendAuthenticateRequest: -> _shouldUseHeadlessRequest ?
//       YES -> _newAuthenticateSrvURLOperation  (bag authenticateSrv -> old MZFinance /authenticate/,
//              NOT sap-signed -> modern server 403s)
//       NO  -> _newAuthenticateAccountURLOperation (bag authenticateAccount -> auth.itunes.apple.com/
//              auth/v1/native/fast). that op's delegate is the operation itself, so iOS calls
//              operation:willSendRequest: -> signRequest:forOperation:error:, which SAP-signs the
//              request with the device's own FairPlay (ISFairPlaySAPSession) and sets
//              X-Apple-ActionSignature. no mac service is needed, the device signs itself.
// on the device (8.12.) iOS' signRequest:forOperation: did not sign, so the tweak signs the body itself
// (aifSapSign), normalizes the url, filters the answer for iOS 6 and asks for the 2fa code (see below).
%hook AuthenticateAttemptOperation

// force native/fast instead of the old unsigned MZFinance path
- (BOOL)_shouldUseHeadlessRequest {
    BOOL orig = %orig;
    if (active(@"store") && [g_prefsBool(@"storeNativeAuth", @YES) boolValue]) {
        AIFLog(@"store: _shouldUseHeadlessRequest %d -> 0 (force native/fast)", orig);
        return NO;
    }
    AIFLog(@"store: _shouldUseHeadlessRequest %d", orig);
    return orig;
}

// result of the whole send step. if native/fast wants the 2fa code: ask for it (alert with code field),
// append it to the password like ipatool and let iOS send the request again itself, so iOS keeps
// handling cookies, account and dialogs exactly as on the successful 8.12. sign-in. one retry only,
// never without a code from the user: a wrong password is not sent a second time.
- (BOOL)_sendAuthenticateRequest:(NSError **)error {
    objc_setAssociatedObject(self, &kAIFStoreResp, nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    BOOL ok = %orig;
    NSError *e = error ? *error : nil;
    AIFLog(@"store: send authenticate -> %d, error %@ %ld %@", ok, e.domain, (long)e.code,
        e.userInfo[NSLocalizedDescriptionKey] ?: @"");
    NSDictionary *r = objc_getAssociatedObject(self, &kAIFStoreResp);
    if (ok || !r || !active(@"store") || ![g_prefsBool(@"store2FAPrompt", @YES) boolValue] || !aifLooksLike2FA(r))
        return ok;
    if (!g_storeSigned) {
        AIFLog(@"store 2fa: request was not signed, apple sends no code -> not asking");
        return ok;
    }
    id sr = [self signInResponse];
    NSString *pw = [sr respondsToSelector:@selector(password)] ? [sr password] : nil;
    if (!pw.length || aifEndsWithCode(pw)) {
        AIFLog(@"store 2fa: not asking (password %@)", pw.length ? @"already ends with 6 digits" : @"missing");
        return ok;
    }
    AIFLog(@"store 2fa: apple wants a code, asking");
    NSString *code = AIFAskUser(@"Apple ID Verification",
        @"Enter the verification code shown on your other Apple device.\n\nIf no code appeared, the password may be wrong: tap Cancel.", YES);
    code = [[code componentsSeparatedByCharactersInSet:[[NSCharacterSet decimalDigitCharacterSet] invertedSet]] componentsJoinedByString:@""];
    if (code.length != 6) {
        AIFLog(@"store 2fa: no code entered (%lu digits), giving up", (unsigned long)code.length);
        return ok;
    }
    [sr setPassword:[pw stringByAppendingString:code]];
    if (error) *error = nil;
    objc_setAssociatedObject(self, &kAIFStoreResp, nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    AIFLog(@"store 2fa: sending again with the code");
    ok = %orig;
    e = error ? *error : nil;
    AIFLog(@"store 2fa: second send -> %d, error %@ %ld", ok, e.domain, (long)e.code);
    if (!ok) [sr setPassword:pw];
    return ok;
}

// iOS 6's bag sends the authenticate request to the old MZFinance endpoint, which 403s. redirect it
// to auth.itunes.apple.com/auth/v1/native/fast BEFORE %orig, so iOS' own signRequest:forOperation:
// signs the native/fast request with the device FairPlay. default endpoint pref storeNativeAuth.
static NSString *const kAIFNativeFast = @"https://auth.itunes.apple.com/auth/v1/native/fast";

// iOS 6's own signRequest:forOperation: does not set up a SAP session for the authenticate op, so the
// native/fast request goes out unsigned (-> 204 empty). sign it ourselves with the device FairPlay,
// over the exact request body (ipatool/bridge: X-Apple-ActionSignature = SAP-sign of the POST body;
// signatureStringForData: already returns base64). the SAP session is cached after the first setup.
static NSString *aifSapSign(NSData *body) {
    Class setupCls = objc_getClass("SetupFairPlaySAPSessionOperation");
    if (!setupCls || !body.length) return nil;
    static ISFairPlaySAPSession *cached;
    static NSObject *lock;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ lock = [NSObject new]; });
    @synchronized (lock) {
        if (!cached || ![cached isComplete]) {
            @try {
                id ctx = [[objc_getClass("SSMutableAuthenticationContext") alloc] init];
                id op = [[setupCls alloc] initWithAuthenticationContext:ctx];
                [op run];
                cached = [op SAPSession];
            } @catch (NSException *x) {
                AIFLog(@"store sign: setup exception %@: %@", x.name, x.reason);
                cached = nil;
            }
        }
    }
    if (!cached) return nil;
    NSError *e = nil;
    NSString *sig = [cached signatureStringForData:body error:&e];
    if (!sig) AIFLog(@"store sign: signatureStringForData error %@ %ld", e.domain, (long)e.code);
    return sig;
}

// runs after iOS signed the request: show which endpoint and whether the device produced the SAP
// signature. never log the signature value itself, only its length.
- (void)operation:(id)op willSendRequest:(id)req {
    if (active(@"store") && [g_prefsBool(@"storeNativeAuth", @YES) boolValue] && [req isKindOfClass:MReq()]) {
        NSMutableURLRequest *m = req;
        NSString *p = m.URL.path;
        // old path -> native/fast; and normalize native/fast/ (trailing slash, from today's bag) to the
        // exact url without slash: the working nov request used .../native/fast, the device's
        // .../native/fast/ gets a silent 204. the signature is over the body, so the url change is safe.
        BOOL isAuth = [p rangeOfString:@"MZFinance"].location != NSNotFound || [p hasSuffix:@"/authenticate"]
            || [p rangeOfString:@"native/fast"].location != NSNotFound;
        if (isAuth && ![m.URL.absoluteString isEqualToString:kAIFNativeFast]) {
            AIFLog(@"store: endpoint %@ -> native/fast (no trailing slash)", m.URL.absoluteString);
            m.URL = [NSURL URLWithString:kAIFNativeFast];
        }
    }
    @try {
        %orig;
    } @catch (NSException *x) {
        AIFLog(@"store willSendRequest: exception %@: %@", x.name, x.reason);
        @throw;
    }
    if (![req isKindOfClass:MReq()]) return;
    NSMutableURLRequest *m = req;
    NSString *sig = [m valueForHTTPHeaderField:@"X-Apple-ActionSignature"];
    BOOL nativeFast = [m.URL.path rangeOfString:@"native/fast"].location != NSNotFound;
    if (nativeFast) objc_setAssociatedObject(op, &kAIFNativeOp, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    // iOS 6.0 built a multipart/form-data body: send the same parameters as the 6.1 plist body instead,
    // before signing (the signature is over the exact body)
    if (g_store60 && nativeFast && !sig.length && active(@"store") && [g_prefsBool(@"storeNativeAuth", @YES) boolValue]) {
        NSDictionary *params = objc_getAssociatedObject(self, &kAIFStoreParams);
        NSData *body = params ? [NSPropertyListSerialization dataWithPropertyList:params
            format:NSPropertyListXMLFormat_v1_0 options:0 error:NULL] : nil;
        if (body.length) {
            NSString *oldType = [m valueForHTTPHeaderField:@"Content-Type"];
            m.HTTPMethod = @"POST";
            m.HTTPBody = body;
            [m setValue:@"application/x-apple-plist" forHTTPHeaderField:@"Content-Type"];
            [m setValue:nil forHTTPHeaderField:@"Content-Length"];
            AIFLog(@"store 6.0: body %@ -> plist (%lu)", [[oldType componentsSeparatedByString:@";"] firstObject] ?: @"none",
                (unsigned long)body.length);
        } else {
            AIFLog(@"store 6.0: no authenticate parameters, body left as is");
        }
    }
    // iOS did not sign it: do it ourselves over the request body (device FairPlay)
    if (!sig.length && nativeFast && active(@"store") && [g_prefsBool(@"storeNativeAuth", @YES) boolValue]) {
        NSString *s = aifSapSign(m.HTTPBody);
        if (s.length) {
            [m setValue:s forHTTPHeaderField:@"X-Apple-ActionSignature"];
            sig = s;
            AIFLog(@"store: signed request ourselves (body %lu, sig len %lu)", (unsigned long)m.HTTPBody.length, (unsigned long)s.length);
        } else {
            AIFLog(@"store: could not sign request (body %lu)", (unsigned long)m.HTTPBody.length);
        }
    }
    if (nativeFast) g_storeSigned = sig.length > 0;
    AIFLog(@"store willSendRequest %@%@ sap-sig %@ (len %lu)", m.URL.host, m.URL.path,
        sig.length ? @"yes" : @"no", (unsigned long)sig.length);
}

// raw native/fast answer before iOS parses it: remember what apple said (for the 2fa retry above) and
// hand iOS a copy without the fields iOS 6 cannot handle
- (id)operation:(id)op processData:(id)data error:(NSError **)error {
    id r = %orig;
    if (!objc_getAssociatedObject(op, &kAIFNativeOp) || ![r isKindOfClass:[NSData class]]) return r;
    NSDictionary *summary = nil;
    NSData *out = aifFilterAuthResponse(r, &summary);
    objc_setAssociatedObject(self, &kAIFStoreResp, summary, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    return active(@"store") ? out : r;
}

- (id)_newAuthenticateAccountRequestParameters {
    NSMutableDictionary *d = %orig;
    if ([d isKindOfClass:[NSMutableDictionary class]]) {
        BOOL hasId = [d[@"appleId"] length] > 0, hasPw = [d[@"password"] length] > 0;
        if (active(@"store") && [g_prefsBool(@"storeNativeAuth", @YES) boolValue]) {
            // native/fast expects why=signIn (ipatool/bridge). the password stays as typed; the 2fa code
            // is added by the retry in _sendAuthenticateRequest: (or typed behind the password).
            if (!d[@"why"]) d[@"why"] = @"signIn";
        }
        // iOS 6.0: keep them for the plist body in operation:willSendRequest: (copy, values not logged)
        if (g_store60) objc_setAssociatedObject(self, &kAIFStoreParams, [d copy], OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        AIFLog(@"store authenticate params %@ (appleId %d password %d)", [d allKeys], hasId, hasPw);
    }
    return d;
}
%end

%end

// --- store bag (itunesstored, AppStore, MobileStore) ---
// apple ships the store bag (bag.xml) with a broken signing certificate: every byte >= 0x80 was
// replaced by U+FFFD (EF BF BD), so the DER no longer parses. it is also expired since 2018-05-30
// ("iTunes Store URL Bag", issuer "iTunes Store Root"). iOS 6 rejects the bag -> "Cannot connect to
// iTunes Store". StoreFix6 turned the check off everywhere, but the first bag request is plain http,
// so anyone on the network could hand out their own bag (e.g. send authenticateAccount elsewhere).
// here the bag is only accepted without a usable certificate when
//   1. the certificate is exactly apple's damaged one (pattern below), and
//   2. the bag arrived over https from an apple.com host (TLS checked by iOS, EV for the store).
// every other bag goes through apple's normal check unchanged.
static NSString *const kAIFBagOrigin = @"com.aronsz26.appleidfix.bagFromAppleTLS";
static char kAIFDamagedCert;

// apple's server decoded the DER as UTF-8: valid sequences stayed, invalid ones became U+FFFD. so the
// damaged blob is valid UTF-8 throughout with many EF BF BD. a real certificate never is: one of this
// size starts 30 82, and 0x82 is no valid UTF-8 lead byte. checked against all bag variants (damaged:
// yes) and real roots (no).
static BOOL aifIsAppleDamagedCert(NSData *d) {
    const uint8_t *b = d.bytes;
    NSUInteger n = d.length, rep = 0;
    if (n < 64 || b[0] != 0x30) return NO;
    for (NSUInteger i = 0; i < n;) {
        uint8_t c = b[i];
        NSUInteger k;
        if (c < 0x80) { i++; continue; }
        if (c >= 0xC2 && c <= 0xDF) k = 1;
        else if (c >= 0xE0 && c <= 0xEF) k = 2;
        else if (c >= 0xF0 && c <= 0xF4) k = 3;
        else return NO;
        if (i + k >= n) return NO;
        for (NSUInteger j = 1; j <= k; j++)
            if (b[i + j] < 0x80 || b[i + j] > 0xBF) return NO;
        if (k == 2 && c == 0xEF && b[i + 1] == 0xBF && b[i + 2] == 0xBD) rep++;
        i += 1 + k;
    }
    if (rep < 8) return NO;
    NSData *a = [@"Apple Inc" dataUsingEncoding:NSASCIIStringEncoding];
    NSData *t = [@"iTunes Store" dataUsingEncoding:NSASCIIStringEncoding];
    return [d rangeOfData:a options:0 range:NSMakeRange(0, n)].location != NSNotFound &&
           [d rangeOfData:t options:0 range:NSMakeRange(0, n)].location != NSNotFound;
}

static BOOL aifBagFromAppleTLS(void) {
    return [[[NSThread currentThread] threadDictionary][kAIFBagOrigin] boolValue];
}

static BOOL aifBagFixOn(void) {
    return AIFEnabled() && [g_prefsBool(@"storeBagFix", @YES) boolValue];
}

static BOOL aifAcceptDamaged(id cert, NSString *what) {
    BOOL tls = aifBagFromAppleTLS(), on = aifBagFixOn();
    AIFLog(@"store bag: %@ on apple's damaged certificate, from apple https %d, fix on %d -> %@",
        what, tls, on, (tls && on) ? @"accept" : @"reject");
    return tls && on;
}

// iOS 6's EV root list (Security.framework/EVRoots.plist) has no DigiCert G2/G3, so apple's EV certs
// of today never count as EV and the store gives up with "Invalid EV trust" (-1012, "Cannot connect").
// only then: EV when iOS' own check accepts the chain, the leaf is *.apple.com or *.mzstatic.com (apple's
// static host, sap cert), the issuer is apple's
// "Apple Public EV Server ..." ca and the root is exactly DigiCert G2 or G3 (sha-1, roots/roots_data.h).
static const uint8_t kAIFEVRoots[2][CC_SHA1_DIGEST_LENGTH] = {
    {0xdf,0x3c,0x24,0xf9,0xbf,0xd6,0x66,0x76,0x1b,0x26,0x80,0x73,0xfe,0x06,0xd1,0xcc,0x8d,0x4f,0x82,0xa4},
    {0x7e,0x04,0xde,0x89,0x6a,0x3e,0x66,0x6d,0x00,0xe6,0x87,0xd3,0x3f,0xfa,0xd9,0x3b,0xe8,0x3d,0x34,0x9e},
};

static BOOL aifChainsToG2Only(SecCertificateRef leaf, SecCertificateRef ca) {
    if (!leaf || !ca) return NO;
    SecCertificateRef g2 = SecCertificateCreateWithData(NULL,
        (__bridge CFDataRef)[NSData dataWithBytes:aif_root_g2 length:aif_root_g2_len]);
    SecPolicyRef pol = SecPolicyCreateBasicX509();
    SecTrustRef t = NULL;
    BOOL ok = NO;
    NSArray *certs = @[(__bridge id)leaf, (__bridge id)ca];
    if (g2 && pol && SecTrustCreateWithCertificates((__bridge CFArrayRef)certs, pol, &t) == errSecSuccess && t) {
        SecTrustSetAnchorCertificates(t, (__bridge CFArrayRef)@[(__bridge id)g2]);
        SecTrustSetAnchorCertificatesOnly(t, true);
        SecTrustResultType r = 0;
        ok = SecTrustEvaluate(t, &r) == errSecSuccess && (r == kSecTrustResultProceed || r == kSecTrustResultUnspecified);
        AIFLog(@"store tls: short chain, G2-only check %d (%d)", ok, (int)r);
    }
    if (t) CFRelease(t);
    if (pol) CFRelease(pol);
    if (g2) CFRelease(g2);
    return ok;
}

static BOOL aifAppleEVChain(SecTrustRef trust) {
    SecTrustResultType r = 0;
    if (!trust || SecTrustEvaluate(trust, &r) != errSecSuccess ||
        (r != kSecTrustResultProceed && r != kSecTrustResultUnspecified)) {
        AIFLog(@"store tls: chain not trusted (%d)", (int)r);
        return NO;
    }
    CFIndex n = SecTrustGetCertificateCount(trust);
    if (n < 2) { AIFLog(@"store tls: chain too short (%ld)", (long)n); return NO; }
    NSString *leaf = CFBridgingRelease(SecCertificateCopySubjectSummary(SecTrustGetCertificateAtIndex(trust, 0)));
    NSString *ca = CFBridgingRelease(SecCertificateCopySubjectSummary(SecTrustGetCertificateAtIndex(trust, 1)));
    BOOL digicert;
    if (n >= 3) {
        NSData *root = CFBridgingRelease(SecCertificateCopyData(SecTrustGetCertificateAtIndex(trust, n - 1)));
        uint8_t h[CC_SHA1_DIGEST_LENGTH];
        CC_SHA1(root.bytes, (CC_LONG)root.length, h);
        digicert = !memcmp(h, kAIFEVRoots[0], sizeof h) || !memcmp(h, kAIFEVRoots[1], sizeof h);
    } else {
        // since 11.12. some store hosts send only leaf + intermediate, and iOS 6 does not list the
        // TrustStore root in the chain. so the root is not visible: check leaf + intermediate again
        // with DigiCert G2 as the ONLY anchor. passes only if the intermediate is really signed by G2.
        digicert = aifChainsToG2Only(SecTrustGetCertificateAtIndex(trust, 0), SecTrustGetCertificateAtIndex(trust, 1));
    }
    NSString *l = leaf.lowercaseString;
    BOOL apple = [l isEqualToString:@"apple.com"] || [l hasSuffix:@".apple.com"] || [l hasSuffix:@".mzstatic.com"];
    BOOL appleEV = [ca hasPrefix:@"Apple Public EV Server"];
    AIFLog(@"store tls: '%@' via '%@', digicert root %d", leaf, ca, digicert);
    return digicert && apple && appleEV;
}

%group StoreBag

%hook ISURLOperation
- (BOOL)_isTrustExtendedValidation:(SecTrustRef)trust {
    BOOL ok = %orig;
    if (ok || !aifBagFixOn()) return ok;
    BOOL ev = aifAppleEVChain(trust);
    AIFLog(@"store tls: no EV for iOS 6, apple EV chain %d -> %@", ev, ev ? @"accept" : @"reject");
    return ev;
}
%end

%hook ISLoadURLBagOperation
- (void)operation:(id)op finishedWithOutput:(id)output {
    id resp = [op respondsToSelector:@selector(response)] ? [op performSelector:@selector(response)] : nil;
    NSURL *u = [resp respondsToSelector:@selector(URL)] ? [resp URL] : nil;
    if (!u && [op respondsToSelector:@selector(_activeURL)]) u = [op performSelector:@selector(_activeURL)];
    NSInteger code = [resp respondsToSelector:@selector(statusCode)] ? [(NSHTTPURLResponse *)resp statusCode] : 0;
    NSString *h = u.host.lowercaseString;
    BOOL tls = [u.scheme.lowercaseString isEqualToString:@"https"] &&
        ([h isEqualToString:@"apple.com"] || [h hasSuffix:@".apple.com"]) && (code == 0 || code == 200);
    AIFLog(@"store bag: response %@://%@ %ld (%@), apple https %d", u.scheme, h, (long)code,
        NSStringFromClass([resp class]), tls);
    NSMutableDictionary *td = [[NSThread currentThread] threadDictionary];
    id prev = td[kAIFBagOrigin];
    td[kAIFBagOrigin] = @(tls);
    @try {
        %orig;
    } @finally {
        if (prev) td[kAIFBagOrigin] = prev;
        else [td removeObjectForKey:kAIFBagOrigin];
    }
}
%end

%hook ISCertificate
// gets the bag's certs: an array of DER blobs (log says "Could not create cert 0"), or a single one
- (void)setCertificateData:(id)d {
    NSData *first = [d isKindOfClass:[NSArray class]] ? ([d count] ? d[0] : nil) : d;
    BOOL dmg = [first isKindOfClass:[NSData class]] && aifIsAppleDamagedCert(first);
    objc_setAssociatedObject(self, &kAIFDamagedCert, dmg ? @YES : nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    AIFLog(@"store bag: certificate data %@ (%lu), damaged apple certificate %d, from apple https %d",
        NSStringFromClass([d class]), (unsigned long)([d respondsToSelector:@selector(count)] ? [d count] : [d length]),
        dmg, aifBagFromAppleTLS());
    %orig;
}
- (BOOL)isValid {
    BOOL ok = %orig;
    if (!ok && objc_getAssociatedObject(self, &kAIFDamagedCert) && aifAcceptDamaged(self, @"isValid")) return YES;
    return ok;
}
// the original reads the key of the certificate; the damaged one has none and the original would
// crash itunesstored (StoreFix6 note). so on the damaged certificate it never runs.
- (BOOL)checkData:(id)data againstSignature:(id)sig {
    if (objc_getAssociatedObject(self, &kAIFDamagedCert)) return aifAcceptDamaged(self, @"signature");
    return %orig;
}
- (BOOL)checkData:(id)data againstAppleSignature:(id)sig {
    if (objc_getAssociatedObject(self, &kAIFDamagedCert)) return aifAcceptDamaged(self, @"apple signature");
    return %orig;
}
%end

%end

// --- store capabilities (AppStore, MobileStore only) ---
// the purchased page asks -[SUScriptDevice checkCapabilitiesPropertyListString:showFailureDialog:] ->
// -[ISDevice checkCapabilities:withMismatches:] (MobileInstallationCheckCapabilitiesMatch) whether the
// device has the app's requiredCapabilities. today's apps want e.g. arm64, the iPhone 5 is 32-bit, so
// the page shows "This App is Incompatible With This iPhone" (capabilitiesDialog) and never tries the
// purchase. iOS 6's "download the last compatible version" offer comes from apple's server as the answer
// to that purchase, so let the attempt through and let the server decide. not in itunesstored: its own
// check before the actual download stays, so a binary that really does not fit is not downloaded.
static NSString *aifCompact(id o) {
    NSString *s = [[o description] stringByReplacingOccurrencesOfString:@"\n" withString:@" "];
    while ([s rangeOfString:@"  "].location != NSNotFound) s = [s stringByReplacingOccurrencesOfString:@"  " withString:@" "];
    return s.length > 300 ? [[s substringToIndex:300] stringByAppendingString:@"..."] : s;
}

%group StoreCaps

%hook ISDevice
- (BOOL)checkCapabilities:(id)caps withMismatches:(void *)mm {
    BOOL ok = %orig;
    if (ok) return ok;
    // out param holds the mismatches retained (+1), the caller releases it: leave it untouched
    id mis = mm ? *(__unsafe_unretained id *)mm : nil;
    BOOL on = active(@"store") && [g_prefsBool(@"storeIgnoreCapabilities", @YES) boolValue];
    AIFLog(@"store caps: required %@ | mismatched %@ -> %@", aifCompact(caps), aifCompact(mis),
        on ? @"let apple's server decide" : @"blocked");
    return on ? YES : ok;
}
%end

%end

// store front page: apple's shared store css now keys the swoosh rows ("see all" on the right, apps side
// by side) on a lang-ltr / lang-rtl class that only the iOS 7 start script sets. iOS 6's own script
// (dv6-storefront-p6bootstrap.js, k6 on ipad) never does, so featured shows one app per row. a small url
// protocol in the store apps loads apple's dv6 script unchanged and puts a line in front that sets the
// class. buttons and everything else stay iOS 6. pref storeFrontFix, default on.
// NSURLProtocol, NSURLConnection & co. are in CFNetwork in the 9.3 sdk but in Foundation on iOS 6, so
// nothing here names them directly: class made at runtime, everything else by name.
static NSString *const kAIFFrontMark = @"com.aronsz26.appleidfix.front";
static char kAIFFrontConn, kAIFFrontPrefix;

// debug (pref storeFrontDebug, default off): also put an error catcher in front. js errors come back as
// requests to aif-log.invalid, which the protocol answers itself and logs.
static NSString *const kAIFFrontLogHost = @"aif-log.invalid";
static BOOL aifFrontDebug(void) {
    return [g_prefsBool(@"storeFrontDebug", @NO) boolValue];
}

static BOOL aifFrontOn(void) {
    return active(@"store") && [g_prefsBool(@"storeFrontFix", @YES) boolValue];
}

static BOOL aifIsFrontScript(NSURL *u) {
    NSString *h = u.host.lowercaseString, *leaf = u.lastPathComponent;
    if (!([h isEqualToString:@"apple.com"] || [h hasSuffix:@".apple.com"] || [h hasSuffix:@".mzstatic.com"])) return NO;
    return [leaf isEqualToString:@"dv6-storefront-p6bootstrap.js"] || [leaf isEqualToString:@"dv6-storefront-k6bootstrap.js"];
}

static NSString *const kAIFFrontShim =
    @";(function(){function f(){var b=document.body,l;if(!b||/\\blang-(ltr|rtl)\\b/.test(b.className))return;"
    "l=(document.documentElement.lang||navigator.language||'').toLowerCase();"
    "b.classList.add(/^(ar|he|iw|fa|ur)/.test(l)?'lang-rtl':'lang-ltr')}"
    "f();document.addEventListener('DOMContentLoaded',f,!1);window.addEventListener('load',f,!1)})();\n";

static BOOL front_canInit(id cls, SEL _cmd, NSURLRequest *req) {
    if ([NSClassFromString(@"NSURLProtocol") propertyForKey:kAIFFrontMark inRequest:req]) return NO;
    if (aifFrontDebug() && [req.URL.host isEqualToString:kAIFFrontLogHost]) return YES;
    return aifIsFrontScript(req.URL) && aifFrontOn();
}

static NSURLRequest *front_canonical(id cls, SEL _cmd, NSURLRequest *req) {
    return req;
}

static void front_start(id self, SEL _cmd) {
    NSURLRequest *req = [self request];
    if ([req.URL.host isEqualToString:kAIFFrontLogHost]) {
        AIFLog(@"store js: %@", [req.URL.query stringByReplacingPercentEscapesUsingEncoding:NSUTF8StringEncoding]);
        id r = [[NSClassFromString(@"NSHTTPURLResponse") alloc] initWithURL:req.URL statusCode:204 HTTPVersion:@"HTTP/1.1" headerFields:@{}];
        [[self client] URLProtocol:self didReceiveResponse:r cacheStoragePolicy:NSURLCacheStorageNotAllowed];
        [[self client] URLProtocolDidFinishLoading:self];
        return;
    }
    objc_setAssociatedObject(self, &kAIFFrontPrefix, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    id m = [req mutableCopy];
    [NSClassFromString(@"NSURLProtocol") setProperty:@YES forKey:kAIFFrontMark inRequest:m];
    AIFLog(@"store front: %@ with lang class", req.URL.lastPathComponent);
    id c = [[NSClassFromString(@"NSURLConnection") alloc] initWithRequest:m delegate:self startImmediately:YES];
    objc_setAssociatedObject(self, &kAIFFrontConn, c, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}

static void front_stop(id self, SEL _cmd) {
    [objc_getAssociatedObject(self, &kAIFFrontConn) cancel];
    objc_setAssociatedObject(self, &kAIFFrontConn, nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}

// the body arrives decoded and gets a prefix, so drop length + encoding
static void front_response(id self, SEL _cmd, id conn, NSURLResponse *r) {
    Class http = NSClassFromString(@"NSHTTPURLResponse");
    if ([r isKindOfClass:http]) {
        NSMutableDictionary *hd = [[(NSHTTPURLResponse *)r allHeaderFields] mutableCopy];
        for (NSString *k in hd.allKeys)
            if ([k caseInsensitiveCompare:@"Content-Length"] == NSOrderedSame || [k caseInsensitiveCompare:@"Content-Encoding"] == NSOrderedSame)
                [hd removeObjectForKey:k];
        AIFLog(@"store front: script %ld", (long)[(NSHTTPURLResponse *)r statusCode]);
        r = [[http alloc] initWithURL:[[self request] URL] statusCode:[(NSHTTPURLResponse *)r statusCode]
                          HTTPVersion:@"HTTP/1.1" headerFields:hd];
    }
    [[self client] URLProtocol:self didReceiveResponse:r cacheStoragePolicy:NSURLCacheStorageNotAllowed];
    if (objc_getAssociatedObject(self, &kAIFFrontPrefix)) {
        objc_setAssociatedObject(self, &kAIFFrontPrefix, nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        NSString *js = kAIFFrontShim;
        if (aifFrontDebug())
            js = [@"window.onerror=function(m,u,l){try{(new Image).src='https://aif-log.invalid/?'+"
                "encodeURIComponent(m+' @'+u+':'+l)}catch(x){}};\n" stringByAppendingString:js];
        [[self client] URLProtocol:self didLoadData:[js dataUsingEncoding:NSUTF8StringEncoding]];
    }
}

static void front_data(id self, SEL _cmd, id conn, NSData *d) {
    [[self client] URLProtocol:self didLoadData:d];
}

static void front_done(id self, SEL _cmd, id conn) {
    [[self client] URLProtocolDidFinishLoading:self];
    objc_setAssociatedObject(self, &kAIFFrontConn, nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}

static void front_fail(id self, SEL _cmd, id conn, NSError *e) {
    AIFLog(@"store front: script failed %@ %ld", e.domain, (long)e.code);
    [[self client] URLProtocol:self didFailWithError:e];
    objc_setAssociatedObject(self, &kAIFFrontConn, nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}

static void installStoreFront(void) {
    static BOOL done;
    Class base = NSClassFromString(@"NSURLProtocol");
    if (done || !base || !NSClassFromString(@"NSURLConnection")) return;
    done = YES;
    Class c = objc_allocateClassPair(base, "AIFStoreFrontProtocol", 0);
    if (!c) return;
    Class meta = object_getClass(c);
    class_addMethod(meta, @selector(canInitWithRequest:), (IMP)front_canInit, "c@:@");
    class_addMethod(meta, @selector(canonicalRequestForRequest:), (IMP)front_canonical, "@@:@");
    class_addMethod(c, @selector(startLoading), (IMP)front_start, "v@:");
    class_addMethod(c, @selector(stopLoading), (IMP)front_stop, "v@:");
    class_addMethod(c, @selector(connection:didReceiveResponse:), (IMP)front_response, "v@:@@");
    class_addMethod(c, @selector(connection:didReceiveData:), (IMP)front_data, "v@:@@");
    class_addMethod(c, @selector(connectionDidFinishLoading:), (IMP)front_done, "v@:@");
    class_addMethod(c, @selector(connection:didFailWithError:), (IMP)front_fail, "v@:@@");
    objc_registerClassPair(c);
    [base registerClass:c];
    AIFLog(@"store front: url protocol on %d", aifFrontOn());
}

// iPhone without a SIM never gets a phone-number imessage account, and with no account the switch in
// settings flips straight back (iOS waits for the SIM). an iPod gets the apple id sign-in instead. so only
// while the switch is turned on and CoreTelephony says no SIM is in, settings hears "no sms device" and
// offers the sign-in. pref idsNoSIM, default on.
static BOOL g_msgsNoSIM;
static BOOL g_msgsSetupShown;

static BOOL aifNoSIM(void) {
    CFStringRef (*status)(void) = (CFStringRef (*)(void))dlsym(RTLD_DEFAULT, "CTSIMSupportGetSIMStatus");
    CFStringRef *notIn = (CFStringRef *)dlsym(RTLD_DEFAULT, "kCTSIMSupportSIMStatusNotInserted");
    if (!status || !notIn || !*notIn) return NO;
    CFStringRef st = status();
    return st && CFEqual(st, *notIn);
}

// sign out (CNFRegController signoutAccount: = _signOutAccount:delete:NO) leaves the imessage account behind,
// marked signed out. turning the switch on then activates only that account, iOS skips it as signed out and
// the switch flips back, with no sign-in offered. so without a SIM, imessage sign-out deletes the account,
// and accounts that are only left signed out get deleted when the switch is turned on. with no account
// left iOS still goes straight to reloadSpecifiers (imagent not connected yet), so we open the sign-in.
@interface CNFRegController : NSObject
- (NSInteger)serviceType;
- (id)initWithServiceType:(NSInteger)t;
- (NSArray *)accounts;
- (BOOL)_accountIsSignedOut:(id)a;
- (void)_signOutAccount:(id)a delete:(BOOL)d;
@end

@interface CKSettingsMessagesController : NSObject
- (void)_showMadridSetupIfNecessary:(BOOL)a;
@end

static BOOL aifMsgsNoSIMFix(void) {
    return active(@"ids") && [g_prefsBool(@"idsNoSIM", @YES) boolValue] && aifNoSIM();
}

static void aifDropSignedOutIMessage(void) {
    Class C = objc_getClass("CNFRegController");
    if (![C instancesRespondToSelector:@selector(initWithServiceType:)] ||
        ![C instancesRespondToSelector:@selector(_accountIsSignedOut:)] ||
        ![C instancesRespondToSelector:@selector(_signOutAccount:delete:)]) return;
    CNFRegController *rc = [[C alloc] initWithServiceType:1];
    NSArray *accs = [rc respondsToSelector:@selector(accounts)] ? [rc accounts] : nil;
    if (![accs isKindOfClass:[NSArray class]] || ![accs count]) return;
    for (id a in accs) if (![rc _accountIsSignedOut:a]) return;
    AIFLog(@"messages: no sim, deleting %lu signed-out account(s)", (unsigned long)[accs count]);
    for (id a in [accs copy]) [rc _signOutAccount:a delete:YES];
}

%group MsgSettings
%hook CNFRegController
- (void)signoutAccount:(id)a {
    if ([self serviceType] == 1 && aifMsgsNoSIMFix()) {
        AIFLog(@"messages: no sim, sign-out deletes the account");
        [self _signOutAccount:a delete:YES];
        return;
    }
    %orig;
}
%end

%hook CKSettingsMessagesController
- (void)setMadridEnabled:(id)v specifier:(id)spec {
    g_msgsNoSIM = [v respondsToSelector:@selector(boolValue)] && [v boolValue] && aifMsgsNoSIMFix();
    if (g_msgsNoSIM) {
        aifDropSignedOutIMessage();
        AIFLog(@"messages: no sim, offering the apple id sign-in");
    }
    g_msgsSetupShown = NO;
    %orig;
    // with no account left iOS can stop before the sign-in (seen after a sign-out): open it ourselves
    if (g_msgsNoSIM && !g_msgsSetupShown && [self respondsToSelector:@selector(_showMadridSetupIfNecessary:)]) {
        AIFLog(@"messages: no sim, sign-in not shown, opening it");
        [self _showMadridSetupIfNecessary:NO];
    }
    g_msgsNoSIM = NO;
}
- (BOOL)_isSMSDevice {
    return g_msgsNoSIM ? NO : %orig;
}
- (void)_showMadridSetupIfNecessary:(BOOL)a {
    g_msgsSetupShown = YES;
    %orig;
}
%end
%end

// UIAlertView by name (UIKit is looked up at runtime, the dylib also runs in daemons)
@protocol AIFAlertish
- (id)initWithTitle:(NSString *)t message:(NSString *)m delegate:(id)d cancelButtonTitle:(NSString *)c otherButtonTitles:(NSString *)o, ...;
- (void)setAlertViewStyle:(NSInteger)st;
- (id)textFieldAtIndex:(NSInteger)i;
- (NSInteger)cancelButtonIndex;
- (void)show;
- (void)setKeyboardType:(NSInteger)k;
- (void)setPlaceholder:(NSString *)p;
- (NSString *)text;
@end

// facetime isn't supported yet. registering it pushed imessage out on the iPhone 5 and left that apple id at
// 5092 for imessage. so the facetime switch in settings stays off while ids is active. pref blockFaceTime,
// default on. the plain setter calls the animated one.
@interface CNFRegSettingsController : NSObject
- (void)reloadSpecifierID:(NSString *)i;
@end
@interface CNFRegSignInController : NSObject
- (CNFRegController *)regController;
@end

static BOOL aifKeepFaceTimeOff(void) {
    return active(@"ids") && [g_prefsBool(@"blockFaceTime", @YES) boolValue];
}

static void aifFaceTimeAlert(void) {
    Class AV = NSClassFromString(@"UIAlertView");
    id<AIFAlertish> a = [[AV alloc] initWithTitle:@"FaceTime"
                                         message:@"AppleIDFix Classic doesn't support FaceTime yet. Turning it on can stop "
                                                 @"iMessage for your Apple ID, so it stays off for now."
                                        delegate:nil cancelButtonTitle:@"OK" otherButtonTitles:nil];
    [a show];
}

%group FTSettings
%hook CNFRegSettingsController
- (void)setFaceTimeEnabled:(id)v specifier:(id)spec animated:(BOOL)anim {
    if (![v respondsToSelector:@selector(boolValue)] || ![v boolValue] || !aifKeepFaceTimeOff()) {
        %orig;
        return;
    }
    AIFLog(@"facetime: switch turned on, kept off");
    aifFaceTimeAlert();
    if ([self respondsToSelector:@selector(reloadSpecifierID:)]) [self reloadSpecifierID:@"FACETIME_ENABLED_ID"];
}
%end

// devices without phone service (no SIM, iPod) get an apple id sign-in page for facetime instead of the switch.
// imessage uses the same controller with service type 1 (CKSettingsMessagesController: controllerForServiceType:1)
%hook CNFRegSignInController
- (void)signInTapped:(id)sender {
    CNFRegController *rc = [self respondsToSelector:@selector(regController)] ? [self regController] : nil;
    NSInteger t = [rc respondsToSelector:@selector(serviceType)] ? [rc serviceType] : -1;
    AIFLog(@"reg sign-in tapped, service type %ld", (long)t);
    if (t != 1 && t != -1 && aifKeepFaceTimeOff()) {
        AIFLog(@"facetime: sign-in refused");
        aifFaceTimeAlert();
        return;
    }
    %orig;
}
%end
%end

// imagent (IMFoundation, _IMLog*) and apsd (CommonUtilities, _CUTLog*) have their own verbose log:
// push token, courier, absinthe, registration. both can be forced on and to stdout, so point
// stdout at a file. pref imLog, default off (turn on to debug).
// the files can hold tokens, never copy them off the device unfiltered.
static void forceVerboseLog(void) {
    static BOOL done;
    if (done) return;
    NSString *proc = [NSProcessInfo processInfo].processName;
    const char *pre = [proc isEqualToString:@"imagent"] ? "IM" : [proc isEqualToString:@"apsd"] ? "CUT" : NULL;
    if (!pre || ![g_prefsBool(@"imLog", @NO) boolValue]) return;
    char n[64];
    snprintf(n, sizeof n, "_%sLogForceEnableEverything", pre);
    void (*all)(BOOL) = (void (*)(BOOL))dlsym(RTLD_DEFAULT, n);
    snprintf(n, sizeof n, "_%sLogForceEnable", pre);
    void (*on)(BOOL) = (void (*)(BOOL))dlsym(RTLD_DEFAULT, n);
    snprintf(n, sizeof n, "_%sLogForceWriteToStdout", pre);
    void (*out)(BOOL) = (void (*)(BOOL))dlsym(RTLD_DEFAULT, n);
    if (!all || !on || !out) return;
    done = YES;
    NSString *path = [NSString stringWithFormat:@"/var/mobile/Library/Logs/AppleIDFix-%@.log", proc];
    int fd = open(path.fileSystemRepresentation, O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (fd >= 0) {
        dup2(fd, 1);
        dup2(fd, 2);
        close(fd);
        setvbuf(stdout, NULL, _IOLBF, 0);
    }
    // _IMWillLog/_CUTWillLog only look at "everything" when force-enable is set too
    on(YES);
    all(YES);
    out(YES);
    AIFLog(@"%@ verbose log on", proc);
}

// game center bag fix, also used when the tweak is off or gamed cannot read the settings
static void initBag(void) {
    static BOOL gkb;
    if (!gkb && objc_getClass("GKStoreBag")) { gkb = YES; %init(GKBag); AIFLog(@"hooked gc bag"); }
}

// iOS 6's own store debug log (SSDebugLog in StoreServices) is off by default. while we look at the
// store sign-in, route it into our log: bag loading, which url is used, signing, errors. the original
// is not called (it would print nothing at the default level anyway). lines that mention a password
// or token are dropped. pref storeDebugLog, default off (turn on to debug). itunesstored + store apps.
static void aif_SSDebugLog(int level, NSString *fmt, ...) {
    if (![fmt isKindOfClass:[NSString class]]) return;
    va_list ap;
    va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    NSString *l = s.lowercaseString;
    if ([l rangeOfString:@"password"].location != NSNotFound || [l rangeOfString:@"token"].location != NSNotFound) {
        AIFLog(@"SS%d (line with credential dropped, %lu chars)", level, (unsigned long)s.length);
        return;
    }
    if (s.length > 600) s = [[s substringToIndex:600] stringByAppendingString:@"..."];
    AIFLog(@"SS%d %@", level, s);
}

// SAP self-test (no apple-id, no password): drive iOS 6's own SetupFairPlaySAPSessionOperation and
// sign a dummy string, to prove the device's FairPlay produces a SAP signature + the legacy setup
// (s.mzstatic.com cert, fpinit.../signSapSetup/legacy) still works. triggered by the darwin
// notification com.aronsz26.appleidfix/saptest (aif-roots notify ...). itunesstored only.
static void aifSapSelfTest(void) {
    Class setupCls = objc_getClass("SetupFairPlaySAPSessionOperation");
    if (!setupCls) { AIFLog(@"saptest: class missing"); return; }
    dispatch_async(dispatch_get_global_queue(0, 0), ^{
        @autoreleasepool {
            @try {
                id ctx = [[objc_getClass("SSMutableAuthenticationContext") alloc] init];
                SetupFairPlaySAPSessionOperation *op = [[setupCls alloc] initWithAuthenticationContext:ctx];
                AIFLog(@"saptest: running SAP setup (cert from s.mzstatic.com, setup via fpinit/legacy)...");
                [op run];
                ISFairPlaySAPSession *s = [op SAPSession];
                AIFLog(@"saptest: SAPSession %@, cached %d, complete %d", s ? @"ok" : @"nil",
                    [op usedCachedSession], s ? [s isComplete] : 0);
                if (s) {
                    NSError *e = nil;
                    id sig = [s signatureStringForData:[@"appleidfix-saptest" dataUsingEncoding:NSUTF8StringEncoding] error:&e];
                    AIFLog(@"saptest: signature %@ (len %lu), error %@ %ld", sig ? @"YES" : @"no",
                        (unsigned long)[sig length], e.domain, (long)e.code);
                }
            } @catch (NSException *x) {
                AIFLog(@"saptest: exception %@: %@", x.name, x.reason);
            }
        }
    });
}

static void sapTestNotify(CFNotificationCenterRef c, void *o, CFStringRef n, const void *obj, CFDictionaryRef i) {
    AIFLog(@"saptest: triggered");
    aifSapSelfTest();
}

static void hookStoreDebugLog(void) {
    static BOOL done;
    if (done || ![g_prefsBool(@"storeDebugLog", @NO) boolValue]) return;
    void *f = dlsym(RTLD_DEFAULT, "SSDebugLog");
    if (!f) { AIFLog(@"store: SSDebugLog not found"); return; }
    done = YES;
    MSHookFunction(f, (void *)aif_SSDebugLog, NULL);
    AIFLog(@"store: SSDebugLog routed to this log");
}

// store bag fix: iTunesStore.framework is in itunesstored and the store apps
static void initStoreBag(void) {
    static BOOL sb;
    if (!sb && objc_getClass("ISCertificate") && objc_getClass("ISLoadURLBagOperation")) {
        sb = YES;
        %init(StoreBag);
        AIFLog(@"hooked store bag (fix on %d)", aifBagFixOn());
    }
}

// IMDAppleServices and friends get loaded late, so hook when the class shows up
static void tryInit(void) {
    forceVerboseLog();
#ifdef DEBUG
    AIFDebugInit();
#endif
    static BOOL aa, ids, gk, st;
    if (!aa && objc_getClass("AARequest")) { aa = YES; %init(AA); AIFLog(@"hooked AppleAccount"); }
    if (!ids && objc_getClass("IMDAppleIDRegistrationCenter") && objc_getClass("FTProfileAuthenticationMessage")) { ids = YES; %init(IDS); AIFLog(@"hooked IDS"); }
    if (!gk && objc_getClass("GKClientProxy")) { gk = YES; %init(GK); AIFLog(@"hooked gamed"); }
    static BOOL ms;
    if (!ms && objc_getClass("CKSettingsMessagesController")) { ms = YES; %init(MsgSettings); AIFLog(@"hooked messages settings"); }
    static BOOL ft;
    if (!ft && objc_getClass("CNFRegSettingsController")) { ft = YES; %init(FTSettings); AIFLog(@"hooked facetime settings"); }
    initBag();
    initStoreBag();
    if (!st && objc_getClass("AuthenticateAttemptOperation")) {
        st = YES; aifStorePrepare60(); %init(Store); AIFLog(@"hooked itunesstored"); hookStoreDebugLog();
        CFNotificationCenterAddObserver(CFNotificationCenterGetDarwinNotifyCenter(), NULL, sapTestNotify,
            CFSTR("com.aronsz26.appleidfix/saptest"), NULL, CFNotificationSuspensionBehaviorDeliverImmediately);
    }
}

static void addImageBagOnly(const struct mach_header *mh, intptr_t slide) {
    initBag();
}

// AppStore / MobileStore: only the store bag fix + capability gate, no other hooks in the store apps
static void addImageStoreBagOnly(const struct mach_header *mh, intptr_t slide) {
    initStoreBag();
    static BOOL sc;
    if (!sc && objc_getClass("ISDevice") && class_getInstanceMethod(objc_getClass("ISDevice"), @selector(checkCapabilities:withMismatches:))) {
        sc = YES;
        %init(StoreCaps);
        AIFLog(@"hooked store capabilities");
        // the store apps load the bag themselves, their errors only show up here
        hookStoreDebugLog();
        installStoreFront();
    }
}

static void addImage(const struct mach_header *mh, intptr_t slide) {
    tryInit();
}

// --- SpringBoard: shows the 2fa code prompt for sandboxed daemons (see askViaSpringBoard) ---
// UIKit is looked up at runtime: the dylib is also loaded into daemons (apsd, imagent, gamed) and must
// not pull UIKit in there.

@interface AIFAsk : NSObject
@property (nonatomic, copy) NSString *rid;
@property (nonatomic) BOOL field;
@end
static AIFAsk *g_ask;
@implementation AIFAsk
- (void)alertView:(id<AIFAlertish>)a clickedButtonAtIndex:(NSInteger)i {
    NSString *v = self.field ? [[a textFieldAtIndex:0] text] : @"";
    NSDictionary *ans = @{@"ok": @(i != [a cancelButtonIndex]), @"value": v ?: @""};
    [ans writeToFile:[NSString stringWithFormat:@"/var/mobile/Library/Caches/GameKit/aif-answer-%@.plist", self.rid] atomically:YES];
    g_ask = nil;
}
@end

static void sbAsk(CFNotificationCenterRef c, void *o, CFStringRef n, const void *obj, CFDictionaryRef ui) {
    dispatch_async(dispatch_get_main_queue(), ^{
        NSString *req = @"/var/mobile/Library/Caches/GameKit/aif-ask.plist";
        NSDictionary *r = [NSDictionary dictionaryWithContentsOfFile:req];
        [[NSFileManager defaultManager] removeItemAtPath:req error:NULL];
        Class AV = NSClassFromString(@"UIAlertView");
        if (!AV || ![r[@"id"] length] || time(NULL) - [r[@"t"] longValue] > 60) return;
        AIFAsk *d = [AIFAsk new];
        d.rid = r[@"id"];
        d.field = [r[@"field"] boolValue];
        BOOL info = [r[@"info"] boolValue];
        id<AIFAlertish> a = [(id<AIFAlertish>)[AV alloc] initWithTitle:r[@"title"] message:r[@"message"] delegate:d
                                                      cancelButtonTitle:info ? @"OK" : @"Cancel" otherButtonTitles:info ? nil : @"OK", nil];
        if (d.field) {
            [a setAlertViewStyle:2];  // UIAlertViewStylePlainTextInput
            id<AIFAlertish> t = [a textFieldAtIndex:0];
            [t setKeyboardType:4];    // UIKeyboardTypeNumberPad
            [t setPlaceholder:@"Code"];
        }
        g_ask = d;
        [a show];
        AIFLog(@"ask: showing prompt");
    });
}

static void prefsChanged(CFNotificationCenterRef c, void *o, CFStringRef n, const void *obj, CFDictionaryRef ui) {
    AIFLoadPrefs();
}

%ctor {
    @autoreleasepool {
        AIFLoadPrefs();
        CFNotificationCenterAddObserver(CFNotificationCenterGetDarwinNotifyCenter(), NULL, prefsChanged,
                                        CFSTR("com.aronsz26.appleidfix/prefs"), NULL, CFNotificationSuspensionBehaviorCoalesce);
        NSString *proc = [NSProcessInfo processInfo].processName;
        if ([proc isEqualToString:@"SpringBoard"]) {
            // only the prompt for sandboxed daemons, no hooks in SpringBoard
            if (AIFEnabled())
                CFNotificationCenterAddObserver(CFNotificationCenterGetDarwinNotifyCenter(), NULL, sbAsk,
                                                CFSTR("com.aronsz26.appleidfix/ask"), NULL, CFNotificationSuspensionBehaviorDeliverImmediately);
            return;
        }
        if (!AIFEnabled()) {
            // the game center bag fix only adds a trust anchor and needs no settings, gamed may not
            // even be able to read them (sandbox)
            if ([proc isEqualToString:@"gamed"]) _dyld_register_func_for_add_image(addImageBagOnly);
            AIFLog(@"loaded in %@, disabled", proc);
            return;
        }
        if ([proc isEqualToString:@"AppStore"] || [proc isEqualToString:@"MobileStore"]) {
            _dyld_register_func_for_add_image(addImageStoreBagOnly);
            AIFLog(@"loaded in %@ (store bag only)", proc);
            return;
        }
        _dyld_register_func_for_add_image(addImage);
        AIFLog(@"loaded in %@", proc);
    }
}
