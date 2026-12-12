// Copyright (c) 2026 aronsz26 / Classic Project. All rights reserved.
// Source available, see LICENSE: read only, no copying or changing without permission.
// debug builds only: follows the iCloud token (asks for the password again after a few days, 401 on
// get_account_settings). logs yes/no, names and counters, never a token, password or id.
// no arc here: the init hook has to hand objects through untouched.
#import "AIFCore.h"
#ifdef DEBUG
#import <objc/runtime.h>
#import <objc/message.h>

extern void MSHookMessageEx(Class c, SEL s, IMP n, IMP *o);

static const char *has(id s) {
    if (!s) return "no";
    return [s respondsToSelector:@selector(length)] && [s length] == 0 ? "empty" : "yes";
}

static id get(id o, const char *sel) {
    SEL s = sel_registerName(sel);
    return [o respondsToSelector:s] ? ((id (*)(id, SEL))objc_msgSend)(o, s) : nil;
}

static const char *userKind(NSString *u) {
    if (![u isKindOfClass:[NSString class]] || !u.length) return "empty";
    if ([u rangeOfString:@"@"].location != NSNotFound) return "email";
    return [u rangeOfCharacterFromSet:[[NSCharacterSet decimalDigitCharacterSet] invertedSet]].location == NSNotFound ? "dsid" : "other";
}

static NSString *names(id keys) {
    NSMutableArray *a = [NSMutableArray array];
    if ([keys conformsToProtocol:@protocol(NSFastEnumeration)]) for (id k in keys) [a addObject:[k description]];
    return a.count ? [a componentsJoinedByString:@","] : @"(none)";
}

// new token or still the old one? only a hash in memory, neither goes into the log
static const char *seen(NSUInteger *last, id token) {
    NSUInteger h = token ? [token hash] : 0;
    const char *r = !token ? "-" : !*last ? "first" : h == *last ? "same" : "new";
    if (token) *last = h;
    return r;
}

void AIFDebugBody(NSDictionary *d) {
    for (NSString *k in @[@"ErrorID", @"DialogType", @"localizedError"])
        if (d[k]) AIFLog(@"dbg401 answer %@=%@", k, d[k]);
    NSDictionary *del = d[@"delegates"];
    if (![del isKindOfClass:[NSDictionary class]]) return;
    for (NSString *k in del) {
        NSDictionary *v = del[k];
        if (![v isKindOfClass:[NSDictionary class]]) { AIFLog(@"dbg401 delegate %@: %@", k, [v class]); continue; }
        NSDictionary *sd = v[@"service-data"];
        if (![sd isKindOfClass:[NSDictionary class]]) sd = nil;
        NSDictionary *t = sd[@"tokens"];
        if (![t isKindOfClass:[NSDictionary class]]) t = nil;
        AIFLog(@"dbg401 delegate %@: status=%@ message=%@ service-data %@", k, v[@"status"], v[@"status-message"], names([sd allKeys]));
        if ([k isEqualToString:@"com.apple.mobileme"])
            AIFLog(@"dbg401 mobileme tokens %@, mmeAuthToken %s", names([t allKeys]), has(t[@"mmeAuthToken"]));
    }
}

// --- AppleAccount ---
static id (*o_authToken)(id, SEL);
static id h_authToken(id self, SEL _cmd) {
    id t = o_authToken(self, _cmd);
    static NSUInteger last; static int was = -1; static CFAbsoluteTime at;
    CFAbsoluteTime now = CFAbsoluteTimeGetCurrent();
    @synchronized([NSProcessInfo processInfo]) {
        const char *s = seen(&last, t);
        // gets asked a lot: only on a change or every 10 s
        if (was != (t != nil) || !strcmp(s, "new") || now - at > 10) AIFLog(@"dbg401 authToken: %s (%s)", has(t), s);
        was = t != nil; at = now;
    }
    return t;
}

static void (*o_setToken)(id, SEL, id);
static void h_setToken(id self, SEL _cmd, id t) {
    static NSUInteger last;
    AIFLog(@"dbg401 _setToken: %s (%s)", has(t), seen(&last, t));
    o_setToken(self, _cmd, t);
}

#define PLAIN(n, text) \
    static void (*o_##n)(id, SEL); \
    static void h_##n(id self, SEL _cmd) { AIFLog(@"dbg401 %s", text); o_##n(self, _cmd); }
#define HANDLER(n, text) \
    static void (*o_##n)(id, SEL, id); \
    static void h_##n(id self, SEL _cmd, id h) { AIFLog(@"dbg401 %s", text); o_##n(self, _cmd, h); }
PLAIN(saveTokens, "saveTokensInKeychain")
PLAIN(removeTokens, "removeTokensFromKeychain")
PLAIN(flushTokens, "flushCachedTokens")
HANDLER(updateProps, "updateAccountProperties")
HANDLER(authenticate, "AAAccount authenticate")
HANDLER(renewAA, "AAAccount renewCredentials")

static id (*o_urlCredential)(id, SEL);
static id h_urlCredential(id self, SEL _cmd) {
    NSURLCredential *c = o_urlCredential(self, _cmd);
    AIFLog(@"dbg401 %@ credential: user %s, password %s", [self class], c ? userKind(c.user) : "none", c && c.hasPassword ? has(c.password) : "no");
    return c;
}

static void (*o_challenge)(id, SEL, id, NSURLAuthenticationChallenge *);
static void h_challenge(id self, SEL _cmd, id conn, NSURLAuthenticationChallenge *ch) {
    AIFLog(@"dbg401 challenge %@, failures %ld", ch.protectionSpace.authenticationMethod, (long)ch.previousFailureCount);
    o_challenge(self, _cmd, conn, ch);
}

// --- Accounts (Preferences, accountsd) ---
static id (*o_credInit)(id, SEL, id, id, id, id);
static id h_credInit(id self, SEL _cmd, id icloud, id facetime, id madrid, id gc) {
    static NSUInteger last;
    AIFLog(@"dbg401 new credential: icloud %s (%s), facetime %s, madrid %s, gamecenter %s", has(icloud), seen(&last, icloud), has(facetime), has(madrid), has(gc));
    return o_credInit(self, _cmd, icloud, facetime, madrid, gc);
}

static void (*o_renewStore)(id, SEL, id, id);
static void h_renewStore(id self, SEL _cmd, id account, id handler) {
    void (^h)(NSInteger, NSError *) = [[handler copy] autorelease];
    AIFLog(@"dbg401 store renew: start");
    if (!h) { o_renewStore(self, _cmd, account, handler); return; }
    void (^w)(NSInteger, NSError *) = ^(NSInteger r, NSError *e) {
        // 0 renewed, 1 rejected, 2 failed
        AIFLog(@"dbg401 store renew: result %ld, error %@ %ld", (long)r, e.domain, (long)e.code);
        h(r, e);
    };
    o_renewStore(self, _cmd, account, [[w copy] autorelease]);
}

// --- AccountsDaemon (accountsd) ---
static void (*o_renewPlugin)(id, SEL, id, id, id);
static void h_renewPlugin(id self, SEL _cmd, id account, id store, id handler) {
    AIFLog(@"dbg401 accountsd renew: start (%@)", get(get(account, "accountType"), "identifier"));
    o_renewPlugin(self, _cmd, account, store, handler);
}

static void (*o_setCred)(id, SEL, id, id, signed char);
static void h_setCred(id self, SEL _cmd, id account, id client, signed char removals) {
    id c = get(account, "credential");
    AIFLog(@"dbg401 keychain save (%@): items %@, icloud %s, removals %d", get(get(account, "accountType"), "identifier"),
        c ? names(get(c, "keysForCredentialItems")) : @"(no credential)", has(get(c, "appleidiCloudToken")), removals);
    o_setCred(self, _cmd, account, client, removals);
}

static void (*o_removeCred)(id, SEL, id, id);
static void h_removeCred(id self, SEL _cmd, id account, id key) {
    AIFLog(@"dbg401 keychain remove (%@): %@", get(get(account, "accountType"), "identifier"), key);
    o_removeCred(self, _cmd, account, key);
}

static void hook(Class c, const char *sel, void *n, void *o) {
    SEL s = sel_registerName(sel);
    if (class_getInstanceMethod(c, s)) MSHookMessageEx(c, s, (IMP)n, (IMP *)o);
    else AIFLog(@"dbg401 missing %s %s", class_getName(c), sel);
}

void AIFDebugInit(void) {
    static BOOL aa, ac, ad;
    Class c;
    if (!aa && (c = objc_getClass("AAAccount")) && objc_getClass("AAUpdateProvisioningRequest") && objc_getClass("AARequester")) {
        aa = YES;
        hook(c, "authToken", h_authToken, &o_authToken);
        hook(c, "_setToken:", h_setToken, &o_setToken);
        hook(c, "saveTokensInKeychain", h_saveTokens, &o_saveTokens);
        hook(c, "removeTokensFromKeychain", h_removeTokens, &o_removeTokens);
        hook(c, "flushCachedTokens", h_flushTokens, &o_flushTokens);
        hook(c, "updateAccountPropertiesWithHandler:", h_updateProps, &o_updateProps);
        hook(c, "authenticateWithHandler:", h_authenticate, &o_authenticate);
        hook(c, "renewCredentialsForAppleIDWithHandler:", h_renewAA, &o_renewAA);
        hook(objc_getClass("AAUpdateProvisioningRequest"), "urlCredential", h_urlCredential, &o_urlCredential);
        hook(objc_getClass("AARequester"), "connection:didReceiveAuthenticationChallenge:", h_challenge, &o_challenge);
        AIFLog(@"dbg401 hooked AAAccount");
    }
    if (!ac && (c = objc_getClass("ACAccountCredential")) && objc_getClass("ACAccountStore")) {
        ac = YES;
        hook(c, "initWithAppleIDiCloudToken:facetimeToken:madridToken:gamecenterToken:", h_credInit, &o_credInit);
        hook(objc_getClass("ACAccountStore"), "renewCredentialsForAccount:completion:", h_renewStore, &o_renewStore);
        AIFLog(@"dbg401 hooked Accounts");
    }
    if (!ad && (c = objc_getClass("ACDKeychainManager")) && objc_getClass("ACDAuthenticationPluginManager")) {
        ad = YES;
        hook(object_getClass(c), "_setCredentialForAccount:clientID:handleCredentialItemRemovals:", h_setCred, &o_setCred);
        hook(object_getClass(c), "removeCredentialForAccount:withKey:", h_removeCred, &o_removeCred);
        hook(objc_getClass("ACDAuthenticationPluginManager"), "renewCredentialsForAccount:accountStore:handler:", h_renewPlugin, &o_renewPlugin);
        AIFLog(@"dbg401 hooked accountsd");
    }
}
#endif
