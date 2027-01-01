// Copyright (c) 2026 aronsz26 / Classic Project. All rights reserved.
// Source available, see LICENSE: read only, no copying or changing without permission.
// iMessage + FaceTime registration the way iOS 7 does it (imagent).
// iOS 6 registers each of the two on its own (protocol 10). with one apple id for both, apple's server then finds nobody
// for iMessage any more. since iOS 7 (protocol 24) one request lists all services of the device and there is one
// certificate per apple id instead of one per service. so: iOS 6 keeps working as it is inside, only the messages to
// apple and the answers are translated here. formats read from iOS 7.0 (IDSCore, FTServices).
// logs only counts, service names and status numbers.
#import <objc/runtime.h>
#include <sys/stat.h>
#import "AIFCore.h"
#import "AIFIDS7.h"

extern void MSHookMessageEx(Class c, SEL s, IMP n, IMP *o);

@interface AIFReg : NSObject  // IMDAppleRegistration
- (int)serviceType;           // 1 iMessage, 0 FaceTime
- (NSString *)profileID;      // "D:<number>"
- (int)registrationStatus;
- (void)setRegistrationStatus:(int)s;
- (BOOL)needsProvisioning;
- (BOOL)registerInfo:(id)reg;
- (NSString *)authenticationToken;
- (NSData *)cert;
- (NSArray *)bindings;
- (NSArray *)_emailsToProvision;
- (void)setBindings:(NSArray *)b;
- (void)setCert:(NSData *)c;
- (NSDate *)registrationDate;
- (void)setRegistrationDate:(NSDate *)d;
- (void)setNextRegistrationDate:(NSDate *)d;
- (NSData *)pushToken;
- (void)setPushToken:(NSData *)t;
- (NSString *)environment;
- (void)setEnvironment:(NSString *)e;
- (void)saveToKeychain;
@end
@interface AIFMsg : NSObject  // FTRegistrationMessage, FTProvisionMessage, FTDeregistrationMessage
- (NSDictionary *)userInfo;
- (NSString *)realm;
- (NSData *)csr;
- (NSString *)userID;
- (NSDictionary *)authenticationInfo;
- (NSData *)pushToken;
- (NSArray *)URIs;
- (NSData *)provisionCertificate;
- (void)setProvisionCertificate:(NSData *)c;
- (void)handleResponseDictionary:(id)d;
@end
@interface NSObject (AIFIDS7)
+ (id)sharedInstance;
- (NSArray *)trackedRegistrations;
- (NSArray *)activeSessions;
- (id)registration;
- (NSString *)callerURI;  // the address facetime calls from
- (NSData *)IDCertificate;
- (NSString *)uri;  // FTiMessageIDQuery, really lower case
- (NSData *)publicMessageProtectionData;
- (NSArray *)_URIsFromIDs;
- (void)_notifyRegistrationFailure:(id)reg error:(int)e info:(id)i;
- (void)_notifyRegistrationSuccess:(id)reg;
- (void)updateHeartbeat;
- (double)registrationHBI;
- (NSString *)model;  // FTDeviceSupport, this one and the next four
- (NSString *)productName;
- (NSString *)productVersion;
- (NSString *)productBuildVersion;
- (NSString *)deviceName;
@end

NSString *AIFIDS7Service(int type) { return type == 1 ? @"com.apple.madrid" : type == 0 ? @"com.apple.ess" : nil; }

// certificates from the old way carry the service name, they are no good as the one for the whole apple id
BOOL AIFIDS7OldCert(NSData *c) {
    for (NSString *n in @[@"Messenger", @"FaceTime"])
        if ([c rangeOfData:[n dataUsingEncoding:NSUTF8StringEncoding] options:0 range:NSMakeRange(0, c.length)].location != NSNotFound) return YES;
    return NO;
}

// regs: {service, user, uris, clientData?}, the one being registered first
NSDictionary *AIFIDS7RegisterBody(NSDictionary *old, NSArray *regs, NSString *lang) {
    NSMutableDictionary *b = [NSMutableDictionary dictionary];
    for (NSString *k in @[@"hardware-version", @"os-version", @"software-version", @"validation-data", @"device-name"])
        if (old[k]) b[k] = old[k];
    b[@"language"] = lang.length ? lang : @"en";
    NSMutableDictionary *by = [NSMutableDictionary dictionary];
    NSMutableArray *services = [NSMutableArray array];
    for (NSDictionary *r in regs) {
        NSMutableDictionary *s = by[r[@"service"]];
        if (!s) {
            BOOL im = [r[@"service"] isEqual:@"com.apple.madrid"];
            s = [@{@"service": r[@"service"], @"users": [NSMutableArray array],
                   @"capabilities": @[@{@"name": im ? @"Messenger" : @"Invitation", @"version": im ? @1 : @21, @"flags": @1}]} mutableCopy];
            by[r[@"service"]] = s;
            [services addObject:s];
        }
        NSMutableArray *uris = [NSMutableArray array];
        for (NSString *u in r[@"uris"]) [uris addObject:@{@"uri": u}];
        NSMutableDictionary *user = [@{@"user-id": r[@"user"], @"uris": uris} mutableCopy];
        if (r[@"clientData"]) user[@"client-data"] = r[@"clientData"];
        [s[@"users"] addObject:user];
    }
    b[@"services"] = services;
    return b;
}

// nothing in an answer is taken for granted, imagent would go down with it
static int num(id x) { return [x isKindOfClass:[NSNumber class]] || [x isKindOfClass:[NSString class]] ? [x intValue] : 0; }
static NSArray *dicts(id a) {
    NSMutableArray *o = [NSMutableArray array];
    for (id x in [a isKindOfClass:[NSArray class]] ? a : nil) if ([x isKindOfClass:[NSDictionary class]]) [o addObject:x];
    return o;
}

// apple answers with the user id it wants to see from then on. iOS 7 cuts a "-1" off the end
NSString *AIFIDS7FixUser(NSString *u) {
    if (![u isKindOfClass:[NSString class]] || !u.length) return nil;
    return [u hasSuffix:@"-1"] && u.length > 2 ? [u substringToIndex:u.length - 2] : u;
}

// answer with services/users -> what iOS 6 expects for one service: {status, identities: [{uri, cert}]}. same rules as
// iOS 7.0 (_processRegistrationMessage:): the status of the service is only logged there, the one of the user counts, and
// an unknown one is fine as long as there is a certificate
NSDictionary *AIFIDS7Answer(NSDictionary *d, NSString *service, NSString *user) {
    if (![d isKindOfClass:[NSDictionary class]]) return d;
    NSMutableDictionary *o = [d mutableCopy];
    [o removeObjectForKey:@"services"];
    [o removeObjectForKey:@"identities"];  // only what we find below counts
    if (num(d[@"status"])) return o;
    for (NSDictionary *s in dicts(d[@"services"])) {
        if (![s[@"service"] isEqual:service]) continue;
        NSArray *users = dicts(s[@"users"]);
        for (NSDictionary *u in users) {
            NSString *id0 = AIFIDS7FixUser(u[@"user-id"]);
            if (!id0 || ![id0 isEqual:AIFIDS7FixUser(user)]) continue;
            if (u[@"alert"]) o[@"alert"] = u[@"alert"];
            NSData *cert = [u[@"cert"] isKindOfClass:[NSData class]] && [u[@"cert"] length] ? u[@"cert"] : nil;
            int st = num(u[@"status"]);
            // 5032 bad signature, 5033/5099 new signature, 5034 new certificate, 5092 not for this user
            if (st && (!cert || st == 5032 || st == 5033 || st == 5034 || st == 5092 || st == 5099)) { o[@"status"] = @(st); return o; }
            NSMutableArray *ids = [NSMutableArray array];
            for (NSDictionary *x in dicts(u[@"uris"]))
                if ([x[@"uri"] isKindOfClass:[NSString class]] && !num(x[@"status"]) && cert) [ids addObject:@{@"uri": x[@"uri"], @"cert": cert}];
            id hbi = d[@"next-hbi"] ?: u[@"next-hbi"];
            if (num(hbi) > 0) o[@"next-hbi"] = hbi; else [o removeObjectForKey:@"next-hbi"];
            if (!ids.count) { o[@"status"] = @-1; return o; }  // no address accepted: not a success
            o[@"identities"] = ids;
            return o;
        }
        if (!users.count && num(s[@"status"])) { o[@"status"] = s[@"status"]; return o; }
    }
    o[@"status"] = @-1;  // our service isn't in the answer
    return o;
}

// "x-pr-cert" (one certificate per service) -> "x-auth-cert-0" (one per apple id)
void AIFIDS7Headers(NSMutableDictionary *h, NSDictionary *from, NSString *user, int n) {
    for (NSString *k in @[@"cert", @"nonce", @"sig"]) {
        id v = from[[@"x-pr-" stringByAppendingString:k]];
        if (v) h[[NSString stringWithFormat:@"x-auth-%@-%d", k, n]] = v;
    }
    h[[NSString stringWithFormat:@"x-auth-user-id-%d", n]] = user;
}

// what to do with a message is decided once, when iOS starts to send it. body, signatures and answer then belong together,
// whatever happens to the registrations in the meantime
@interface AIFPeer : NSObject  // one service in the list
@property (nonatomic, strong) AIFReg *reg;
@property (nonatomic, copy) NSString *profile, *user;
@property (nonatomic, strong) NSData *cert;
@property (nonatomic, strong) NSArray *uris;
@property (nonatomic, strong) NSDate *was;  // registered when
@end
@implementation AIFPeer
@end
@interface AIFPlan : NSObject
@property (nonatomic, assign) char kind;  // 'p' certificate, 'r' register, 'd' sign-out, 0 iOS 6's own way
@property (nonatomic, strong) AIFPeer *me;
@property (nonatomic, strong) NSArray *rest;  // the services that stay in the list next to ours
@property (nonatomic, strong) NSData *token;  // push token of the request. ours can be an old one when we sign out
@end
@implementation AIFPlan
@end

#pragma mark what we keep

// {user: {profile: id}, no: {"profile service": [code, when]}}. account numbers and times, nothing secret
static NSString *g_file = @"/var/mobile/Library/Preferences/com.aronsz26.appleidfix.ids.plist";
static NSMutableDictionary *g_notes;
static struct timespec g_when;
static BOOL changed(void) {  // somebody else wrote or deleted the file
    struct stat st;
    struct timespec t = {0, 0};
    if (!stat(g_file.fileSystemRepresentation, &st)) t = st.st_mtimespec;
    BOOL c = t.tv_sec != g_when.tv_sec || t.tv_nsec != g_when.tv_nsec;
    g_when = t;
    return c;
}
static NSDictionary *notes(NSString *part) {
    @synchronized([AIFPlan class]) {
        if (changed() || !g_notes) g_notes = [NSMutableDictionary dictionaryWithContentsOfFile:g_file] ?: [NSMutableDictionary dictionary];
        return [g_notes[part] isKindOfClass:[NSDictionary class]] ? [g_notes[part] copy] : @{};
    }
}
static void note(NSString *part, NSString *key, id v) {
    if (!key) return;
    @synchronized([AIFPlan class]) {
        NSMutableDictionary *m = [notes(part) mutableCopy];
        if (v == m[key] || [v isEqual:m[key]]) return;
        if (v) m[key] = v; else [m removeObjectForKey:key];
        g_notes[part] = m;
        if ([g_notes writeToFile:g_file atomically:YES]) changed();
    }
}
// the id apple gave us with the certificate, else the profile id
static NSString *userOf(AIFReg *r) {
    id u = r.profileID ? notes(@"user")[r.profileID] : nil;
    return [u isKindOfClass:[NSString class]] ? u : r.profileID;
}

#pragma mark hooks

static BOOL g_on;      // new sign-ins go the new way
static BOOL g_hooked;  // the hooks are in. never for people who leave the switch alone
static Class c_reg, c_prov, c_dereg;

static AIFReg *regOf(id msg) {
    id i = [[msg userInfo] isKindOfClass:[NSDictionary class]] ? [msg userInfo][@"info"] : nil;
    return [i respondsToSelector:@selector(profileID)] ? i : nil;
}

#pragma mark a pause after a refusal

// 5092: not for this apple id. 5068: too many tries. 5090: apple couldn't check the device. trying on and on never helped
// anybody in the reports (one person 14 times in 35 minutes, no apple id ever came back after 5092, and 5090 turns into
// 5068 that way), so this apple id waits. kept over restarts. pref idsNoPause turns it off
static BOOL g_pause = YES;
double AIFIDSPause(int code) { return code == 5092 ? 6 * 3600 : code == 5068 ? 3600 : code == 5090 ? 900 : 0; }
static NSString *waitText(int code, int min) {
    NSString *when = min > 90 ? [NSString stringWithFormat:@"%d hours", (min + 30) / 60] : min == 1 ? @"1 minute" : [NSString stringWithFormat:@"%d minutes", min];
    if (code == 5092) return [NSString stringWithFormat:@"Apple doesn't accept this Apple ID right now. Trying again doesn't help. "
                                                        @"Wait %@, use another Apple ID or contact Apple Support.", when];
    if (code == 5090) return [NSString stringWithFormat:@"Apple couldn't check this device. Please restart it, wait %@ and sign in once.", when];
    return [NSString stringWithFormat:@"Apple is limiting sign-ins for this Apple ID. Please wait %@ and try again once.", when];
}
static NSString *nameOf(AIFReg *r) { return r.serviceType == 1 ? @"iMessage" : @"FaceTime"; }

static NSString *noKey(NSString *profile, int type) { return [NSString stringWithFormat:@"%@ %d", profile, type]; }
static void answered(AIFReg *r, int code) {
    if (![r.profileID hasPrefix:@"D:"]) return;
    if (!code) note(@"no", noKey(r.profileID, r.serviceType), nil);
    else if (AIFIDSPause(code) > 0) note(@"no", noKey(r.profileID, r.serviceType), @[@(code), @((double)time(NULL))]);
    if (code == 5092) note(@"good", r.profileID, nil);
}
// iOS repeats 5090 three times within seconds, and the sign-in page tries again by itself
static void tellWait(AIFReg *r, int code, int min) {
    static NSMutableDictionary *last;
    @synchronized([AIFPlan class]) {
        if (!last) last = [NSMutableDictionary new];
        NSString *k = [NSString stringWithFormat:@"%@ %d", r.profileID, code];
        double now = time(NULL), ago = last[k] ? now - [last[k] doubleValue] : -1;
        if (ago >= 0 && ago < 20) return;
        last[k] = @(now);
    }
    AIFTell(nameOf(r), waitText(code, min));
}
void AIFIDSAnswered(id msg, int code) {
    AIFReg *r = regOf(msg);
    answered(r, code);
    if (g_pause && AIFIDSPause(code) > 0 && [r.profileID hasPrefix:@"D:"]) tellWait(r, code, (int)(AIFIDSPause(code) / 60));
}

// registered and in use, a refresh. those are never stopped here, that would sign somebody out
// only with a real address: a new sign-in can have iOS' placeholder in there
static NSArray *boundURIs(AIFReg *r);
static BOOL inUse(AIFReg *me) { return me.registrationStatus >= 7 && boundURIs(me).count; }

static int waiting(AIFReg *me, int *minutes) {
    if (!g_pause || ![me respondsToSelector:@selector(profileID)] || ![me.profileID hasPrefix:@"D:"] || inUse(me)) return 0;
    double most = 0;
    int code = 0;
    for (int type = 0; type < 2; type++) {  // the apple id counts, not the service
        NSArray *n = notes(@"no")[noKey(me.profileID, type)];
        if (![n isKindOfClass:[NSArray class]] || n.count != 2 || ![n[1] isKindOfClass:[NSNumber class]]) continue;
        double ago = time(NULL) - [n[1] doubleValue], left = AIFIDSPause(num(n[0])) - ago;
        if (ago < 0 || left <= most) continue;  // the clock was changed, or it's over
        most = left;
        code = num(n[0]);
    }
    *minutes = (int)(most / 60) + 1;
    return code;
}

#pragma mark the requests

// the registrations in use. not the ones in the keychain: there, old ones of accounts that are long gone stay "registered"
// (3GS, 1.1.2027: the new way saw such a leftover as the other service)
static NSArray *registrations(void) {
    NSMutableArray *a = [NSMutableArray array];
    id ctl = [NSClassFromString(@"IMDAppleRegistrationController") sharedInstance], acc = [NSClassFromString(@"IMDAccountController") sharedInstance];
    if ([ctl respondsToSelector:@selector(trackedRegistrations)]) [a addObjectsFromArray:[ctl trackedRegistrations] ?: @[]];
    for (id s in [acc respondsToSelector:@selector(activeSessions)] ? [acc activeSessions] : nil) {
        id r = [s respondsToSelector:@selector(registration)] ? [s registration] : nil;
        if ([r isKindOfClass:NSClassFromString(@"IMDAppleRegistration")] && [a indexOfObjectIdenticalTo:r] == NSNotFound) [a addObject:r];
    }
    return a;
}

// the other service is registered with another apple id and a certificate from the old way: it can't be in our list, and
// what isn't in the list gets signed out by apple. two apple ids then both stay on the old way, that works
static BOOL mixed(AIFReg *me) {
    for (AIFReg *r in registrations())
        if (r != me && r.serviceType != me.serviceType && AIFIDS7Service(r.serviceType) && [r.profileID hasPrefix:@"D:"] && inUse(r)
            && ![r.profileID isEqual:me.profileID] && (!r.cert || AIFIDS7OldCert(r.cert))) return YES;
    return NO;
}

static NSArray *others(AIFReg *me);
static NSArray *boundURIs(AIFReg *r);
static AIFPeer *peer(AIFReg *r) {
    AIFPeer *p = [AIFPeer new];
    p.reg = r; p.profile = r.profileID; p.user = userOf(r); p.cert = r.cert; p.uris = boundURIs(r); p.was = r.registrationDate;
    return p;
}
static char g_asker, g_asked;  // on a lookup: which address asks, and the registration it asked with
static char g_along;  // on a registration: when the other service's request took it along

// switched off again with something signed in the new way: that one stays there until it's signed out. its certificate is no
// good for the old way, and a second apple id next to it has to be in the same list or apple drops one of them
static BOOL newWay(void) {
    if (g_on) return YES;
    if (!g_hooked) return NO;
    for (AIFReg *r in registrations())
        if ([r.profileID hasPrefix:@"D:"] && AIFIDS7Service(r.serviceType) && inUse(r) && r.cert && !AIFIDS7OldCert(r.cert)) return YES;
    return NO;
}
static AIFPlan *planOf(id msg) {
    static char key;
    if (!msg) return nil;
    AIFPlan *p = objc_getAssociatedObject(msg, &key);
    if (p) return p;
    p = [AIFPlan new];
    AIFReg *r = regOf(msg);
    if (newWay() && [r.profileID hasPrefix:@"D:"] && AIFIDS7Service(r.serviceType)) {  // only apple ids. phone numbers keep the old way
        BOOL reg = [msg isKindOfClass:c_reg], out = [msg isKindOfClass:c_dereg];
        NSData *c = reg || out ? [msg provisionCertificate] : nil;
        if (mixed(r)) AIFLog(@"ids7: the other service has another apple id from the old way, staying there too");
        else if ([msg isKindOfClass:c_prov] && [[msg realm] isEqual:@"ds-id"]) p.kind = 'p';
        else if (c && !AIFIDS7OldCert(c)) p.kind = reg ? 'r' : 'd';
        else if (reg && c) AIFLog(@"ids7: certificate names one service, registering the old way");
        p.me = peer(r);
        if (c) p.me.cert = c;
        if (reg || out) p.token = [msg pushToken];
        if (p.kind == 'r' || p.kind == 'd') {
            NSMutableArray *a = [NSMutableArray array];
            for (AIFReg *x in others(r)) [a addObject:peer(x)];
            p.rest = a;
        }
        if (out) objc_setAssociatedObject(r, &g_along, nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
    objc_setAssociatedObject(msg, &key, p, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    return p;
}
static char kindOf(id msg) { return planOf(msg).kind; }

static NSDictionary *entry(AIFPeer *p) {
    NSMutableDictionary *e = [@{@"service": AIFIDS7Service(p.reg.serviceType), @"user": p.user, @"uris": p.uris} mutableCopy];
    if (p.reg.serviceType == 1) {
        NSData *k = [[NSClassFromString(@"IMDAppleRegistrationKeyManager") sharedInstance] publicMessageProtectionData];
        if (k) e[@"clientData"] = @{@"public-message-identity-key": k, @"public-message-identity-version": @1, @"show-peer-errors": @YES};
    }
    return e;
}

// the other service of this device, if it is registered with an apple id too
static NSArray *others(AIFReg *me) {
    NSMutableArray *a = [NSMutableArray array];
    for (AIFReg *r in registrations()) {
        if (r == me || r.serviceType == me.serviceType || !AIFIDS7Service(r.serviceType) || ![r.profileID hasPrefix:@"D:"]) continue;
        // 7 with addresses: registered, and a refresh is waiting in the same queue (both are due at the same time)
        if ((r.registrationStatus != 8 && r.registrationStatus != 7) || !boundURIs(r).count) continue;
        if (![r.profileID isEqual:me.profileID] && (!r.cert || AIFIDS7OldCert(r.cert))) {
            AIFLog(@"ids7: %@ has another apple id and an old certificate, not listed", AIFIDS7Service(r.serviceType));
            continue;
        }
        [a addObject:r];
    }
    return a;
}
static NSArray *boundURIs(AIFReg *r) {
    NSMutableArray *a = [NSMutableArray array];
    // iOS keeps a placeholder in there too ("sentinel"), that one isn't an address
    for (NSDictionary *b in r.bindings)
        if ([b isKindOfClass:[NSDictionary class]] && [b[@"uri"] isKindOfClass:[NSString class]] && ([b[@"uri"] hasPrefix:@"mailto:"] || [b[@"uri"] hasPrefix:@"tel:"]))
            [a addObject:b[@"uri"]];
    return a;
}

static id (*o_regBody)(id, SEL);
static id h_regBody(id self, SEL _cmd) {
    NSDictionary *b = o_regBody(self, _cmd);
    AIFPlan *p = planOf(self);
    if (p.kind != 'r') return b;
    NSArray *uris = [[p.me.reg _emailsToProvision] _URIsFromIDs];
    if (uris.count) p.me.uris = uris;
    NSMutableArray *regs = [NSMutableArray arrayWithObject:entry(p.me)];
    for (AIFPeer *x in p.rest) [regs addObject:entry(x)];
    NSArray *langs = [NSClassFromString(@"NSLocale") preferredLanguages];
    AIFLog(@"ids7: register %@ (%lu addresses), %lu service(s) in one request", AIFIDS7Service(p.me.reg.serviceType), (unsigned long)p.me.uris.count, (unsigned long)regs.count);
    return AIFIDS7RegisterBody(b, regs, langs.count ? langs[0] : nil);
}

// sign-out. iOS 7 has no message of its own for it: it registers again without the service that goes, and apple drops what
// is no longer listed. also when nothing is left, then the list is empty. iOS 6 would send the old id-deregister, which
// knows nothing about the other service
static id (*o_deregBody)(id, SEL);
static id h_deregBody(id self, SEL _cmd) {
    NSDictionary *b = o_deregBody(self, _cmd);
    AIFPlan *p = planOf(self);
    if (p.kind != 'd') return b;
    id dev = [NSClassFromString(@"FTDeviceSupport") sharedInstance];
    NSMutableDictionary *old = [NSMutableDictionary dictionary];
    if (b[@"validation-data"]) old[@"validation-data"] = b[@"validation-data"];
    if ([dev model]) old[@"hardware-version"] = [dev model];
    old[@"os-version"] = [NSString stringWithFormat:@"%@,%@,%@", [dev productName], [dev productVersion], [dev productBuildVersion]];
    if ([dev productBuildVersion]) old[@"software-version"] = [dev productBuildVersion];
    if ([dev deviceName]) old[@"device-name"] = [dev deviceName];
    NSMutableArray *regs = [NSMutableArray array];
    for (AIFPeer *x in p.rest) [regs addObject:entry(x)];
    NSArray *langs = [NSClassFromString(@"NSLocale") preferredLanguages];
    AIFLog(@"ids7: sign out %@, %lu service(s) stay", AIFIDS7Service(p.me.reg.serviceType), (unsigned long)regs.count);
    return AIFIDS7RegisterBody(old, regs, langs.count ? langs[0] : nil);
}
static id (*o_deregBag)(id, SEL);
static id h_deregBag(id self, SEL _cmd) { return kindOf(self) == 'd' ? @"id-register" : o_deregBag(self, _cmd); }
static id (*o_deregVer)(id, SEL);
static id h_deregVer(id self, SEL _cmd) { return kindOf(self) == 'd' ? @"24" : o_deregVer(self, _cmd); }

static id (*o_regVer)(id, SEL);
static id h_regVer(id self, SEL _cmd) { return kindOf(self) == 'r' ? @"24" : o_regVer(self, _cmd); }
static id (*o_provVer)(id, SEL);
static id h_provVer(id self, SEL _cmd) { return kindOf(self) == 'p' ? @"24" : o_provVer(self, _cmd); }

static id (*o_provBody)(id, SEL);
static id h_provBody(id self, SEL _cmd) {
    if (kindOf(self) != 'p' || ![self csr] || ![self userID] || ![self authenticationInfo]) return o_provBody(self, _cmd);
    AIFLog(@"ids7: certificate for the apple id (auth keys %@)", [[[self authenticationInfo] allKeys] componentsJoinedByString:@","]);
    return @{@"csr": [self csr], @"realm-user-id": [self userID], @"authentication-data": [self authenticationInfo]};
}

// iOS 6 checks its own list of keys before sending and drops the message without a word if one is missing. the iOS 7
// certificate request has other keys (3GS, 1.1.2027: "provisioning failed, error 10", nothing had gone to apple). the
// registration only checks its certificates there
static id (*o_provKeys)(id, SEL);
static id h_provKeys(id self, SEL _cmd) {
    return kindOf(self) == 'p' ? @[@"csr", @"realm-user-id", @"authentication-data"] : o_provKeys(self, _cmd);
}

// how each request ended, also when there was no readable answer. only numbers
static void (*o_inform)(id, SEL, id, NSError *, id, int);
static void h_inform(id self, SEL _cmd, id msg, NSError *e, id result, int code) {
    char k = kindOf(msg);
    if (k)
        AIFLog(@"ids7: %@ request done, code %d, error %@ %ld, answer %d", k == 'p' ? @"certificate" : k == 'r' ? @"register" : @"sign-out", code,
               e ? [e domain] : @"-", (long)[e code], [result isKindOfClass:[NSDictionary class]]);
    o_inform(self, _cmd, msg, e, result, code);
}

static void (*o_sign)(id, SEL, id, BOOL, id, id, NSMutableDictionary *);
static void h_sign(id self, SEL _cmd, id msg, BOOL data, id body, id query, NSMutableDictionary *into) {
    AIFPlan *p = planOf(msg);
    o_sign(self, _cmd, msg, data, body, query, into);
    if (p.kind != 'r' && p.kind != 'd') return;
    // one certificate per apple id in the list. signing out, ours is only in it if the other service uses it too
    BOOL same = p.kind == 'r';
    for (AIFPeer *x in p.rest) if ([x.profile isEqual:p.me.profile]) same = YES;
    int n = 0;
    if (same) AIFIDS7Headers(into, [into copy], p.me.user, n++);
    [into removeObjectsForKeys:@[@"x-pr-cert", @"x-pr-nonce", @"x-pr-sig"]];
    for (AIFPeer *x in p.rest) {
        if ([x.profile isEqual:p.me.profile]) continue;
        NSMutableDictionary *t = [NSMutableDictionary dictionary];
        [msg setProvisionCertificate:x.cert];
        @try { o_sign(self, _cmd, msg, data, body, query, t); }
        @finally { [msg setProvisionCertificate:p.me.cert]; }
        AIFIDS7Headers(into, t, x.user, n++);
    }
}

// the other service was registered along with ours: what iOS 6 writes down after a registration of its own. with the old
// dates it would soon register again for nothing
static void refreshed(AIFPeer *x, AIFPlan *p, NSDictionary *a) {
    AIFReg *r = x.reg;
    // signed out or another apple id since we asked: leave it alone
    if (![r.profileID isEqual:x.profile] || (r.registrationStatus != 8 && r.registrationStatus != 7)) {
        AIFLog(@"ids7: %@ changed in the meantime, answer not used", AIFIDS7Service(r.serviceType));
        return;
    }
    [r setBindings:a[@"identities"]];
    // same apple id, same certificate (as iOS 7). with its old one the next refresh would go the old way again
    if ([x.profile isEqual:p.me.profile] && ![r.cert isEqual:p.me.cert]) [r setCert:p.me.cert];
    Class date = NSClassFromString(@"NSDate");
    id beat = [NSClassFromString(@"IMDAppleHeartbeatCenter") sharedInstance];
    double hbi = num(a[@"next-hbi"]);
    if (hbi < 60) hbi = [beat respondsToSelector:@selector(registrationHBI)] ? [beat registrationHBI] : 0;  // iOS 6's own fallback
    [r setRegistrationDate:[date date]];
    [r setNextRegistrationDate:hbi >= 60 ? [date dateWithTimeIntervalSinceNow:hbi] : nil];
    if (p.token) [r setPushToken:p.token];
    if (p.me.reg.environment) [r setEnvironment:p.me.reg.environment];
    [r saveToKeychain];
    objc_setAssociatedObject(r, &g_along, @[@((double)time(NULL)), [NSSet setWithArray:x.uris]], OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    answered(r, 0);
    [beat updateHeartbeat];
}
// apple refused the other service in the same answer. iOS 7 reports that for each of them
static void peerRefused(AIFPeer *x, int st) {
    AIFReg *r = x.reg;
    AIFLog(@"ids7: %@ got no new certificate (status %d)", AIFIDS7Service(r.serviceType), st);
    if (![r.profileID isEqual:x.profile] || (r.registrationStatus != 8 && r.registrationStatus != 7)) return;
    BOOL (^same)(NSDate *) = ^BOOL(NSDate *d) {  // nothing new happened to it until we get to it
        NSDate *n = r.registrationDate;
        return [r.profileID isEqual:x.profile] && (r.registrationStatus == 8 || r.registrationStatus == 7) && (n == d || [n isEqual:d]);
    };
    NSDate *was = x.was;  // from before the request: registered again since then, and this no is old
    if (!same(was)) return;
    if (st == 5034 && [r authenticationToken]) {  // new certificate, as iOS 7 does. without the token iOS 6 would ask for the password
        [r setCert:nil];
        [r saveToKeychain];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC), dispatch_get_main_queue(), ^{
            if (same(was) && !r.cert) [[NSClassFromString(@"IMDAppleRegistrationController") sharedInstance] registerInfo:r];
        });
    }
    if (st != 5092) return;
    answered(r, st);
    dispatch_async(dispatch_get_main_queue(), ^{
        if (same(was)) [[NSClassFromString(@"IMDAppleIDSRegistrationCenter") sharedInstance] _notifyRegistrationFailure:r error:31 info:nil];
    });
}

// both services due: the first request did both. the second one is still waiting then and would be the same again
static BOOL alreadyDone(AIFReg *r) {
    NSArray *along = objc_getAssociatedObject(r, &g_along);  // when, with which addresses
    double t = [along[0] doubleValue], now = time(NULL);
    if (!newWay() || !t || now < t || now - t > 60 || [r needsProvisioning] || !r.cert || AIFIDS7OldCert(r.cert)) return NO;
    NSArray *want = [[r _emailsToProvision] _URIsFromIDs];
    if (!want.count) want = boundURIs(r);
    return want.count && [along[1] isEqual:[NSSet setWithArray:want]];  // one more or one less: has to go out
}

static id (*o_result)(id, SEL, id, id, NSError **);
static id h_result(id self, SEL _cmd, id data, id msg, NSError **e) {
    AIFPlan *p = planOf(msg);
    if (!p.kind) return o_result(self, _cmd, data, msg, e);
    NSDictionary *d = o_result(self, _cmd, data, nil, e);  // without a message it only unpacks
    if (![d isKindOfClass:[NSDictionary class]]) {
        AIFLog(@"ids7: answer not readable (%lu bytes)", (unsigned long)([data isKindOfClass:[NSData class]] ? [data length] : 0));
        return d;
    }
    if (p.kind == 'p') {
        NSString *u = AIFIDS7FixUser(d[@"user-id"]);
        AIFLog(@"ids7: certificate answer status %@, certificate %d, user id %@", d[@"status"], [d[@"cert"] isKindOfClass:[NSData class]],
               !u ? @"none" : [u isEqual:p.me.profile] ? @"same" : @"another");
        NSMutableDictionary *o = [d mutableCopy];
        if (!num(d[@"status"])) {
            note(@"user", p.me.profile, [u isEqual:p.me.profile] ? nil : u);
            if (!o[@"identities"]) {
                NSMutableArray *a = [NSMutableArray array];
                for (id x in [msg URIs]) [a addObject:@{@"uri": x, @"status": @0}];
                o[@"identities"] = a;
            }
        }
        d = o;
    } else {
        for (NSDictionary *s in dicts(d[@"services"]))
            for (NSDictionary *u in dicts(s[@"users"])) AIFLog(@"ids7: answer %@ status %@, user status %@, %lu addresses, certificate %d, refresh in %@ s", s[@"service"], s[@"status"], u[@"status"],
                (unsigned long)dicts(u[@"uris"]).count, [u[@"cert"] isKindOfClass:[NSData class]], d[@"next-hbi"] ?: u[@"next-hbi"]);
        if (!num(d[@"status"])) for (AIFPeer *x in p.rest) {
            NSDictionary *a = AIFIDS7Answer(d, AIFIDS7Service(x.reg.serviceType), x.user);
            if ([a[@"identities"] count]) refreshed(x, p, a);
            else peerRefused(x, num(a[@"status"]));
        }
        if (p.kind == 'd') {  // we aren't in the answer, that's the point
            NSMutableDictionary *o = [d mutableCopy];
            [o removeObjectForKey:@"services"];
            d = o;
        } else {
            d = AIFIDS7Answer(d, AIFIDS7Service(p.me.reg.serviceType), p.me.user);
            if (num(d[@"status"]) == 5034) {  // iOS 7: throw the certificate away, sign in again. iOS 6 doesn't know 5034, 5000 is its word for it
                [p.me.reg setCert:nil];
                NSMutableDictionary *o = [d mutableCopy];
                o[@"status"] = @5000;
                d = o;
            }
        }
        AIFLog(@"ids7: %@%@ -> status %@", p.kind == 'd' ? @"sign out " : @"", AIFIDS7Service(p.me.reg.serviceType), d[@"status"]);
    }
    [msg handleResponseDictionary:d];
    return d;
}

#pragma mark one apple id for both on the old way

// imessage sign-ins on their way and since when. iOS only tracks a registration once it's done
static NSMapTable *g_coming;
static void coming(AIFReg *me) {
    if (![me respondsToSelector:@selector(profileID)] || me.serviceType != 1 || ![me.profileID hasPrefix:@"D:"]) return;
    @synchronized([AIFPlan class]) {
        if (!g_coming) g_coming = [NSMapTable mapTableWithKeyOptions:NSPointerFunctionsWeakMemory | NSPointerFunctionsObjectPointerPersonality valueOptions:0];
        [g_coming setObject:@((double)time(NULL)) forKey:me];
    }
    if (!inUse(me)) note(@"good", me.profileID, nil);  // a new sign-in has to show again that it works
}
static BOOL isComing(NSString *profile) {
    @synchronized([AIFPlan class]) {
        for (AIFReg *r in g_coming)
            if (r.registrationStatus > 0 && [r.profileID isEqual:profile] && fabs(time(NULL) - [[g_coming objectForKey:r] doubleValue]) < 120) return YES;
    }
    return NO;
}

// registering one apple id for both services the old way: iMessage then finds nobody and apple locks the id (5092), maybe
// for good. so a new sign-in like that stops here, before anything is registered. a service that is registered already
// may refresh, we don't sign anybody out. when both are on their way, imessage wins: facetime can come along by itself, from
// an account the setup assistant left behind
static BOOL clash(AIFReg *me) {
    if (![me respondsToSelector:@selector(profileID)] || ![me.profileID hasPrefix:@"D:"] || !AIFIDS7Service(me.serviceType) || inUse(me)) return NO;
    if (g_on && !(me.cert && AIFIDS7OldCert(me.cert))) return NO;  // goes the new way
    if (me.serviceType == 0 && isComing(me.profileID)) return YES;
    for (AIFReg *r in registrations())
        if (r != me && r.serviceType != me.serviceType && AIFIDS7Service(r.serviceType) && [r.profileID isEqual:me.profileID]
            && (inUse(r) || (r.serviceType == 1 && r.registrationStatus > 0))) return YES;
    return NO;
}
static void refuse(id who, AIFReg *me) {
    NSString *name = me.serviceType == 1 ? @"iMessage" : @"FaceTime", *other = me.serviceType == 1 ? @"FaceTime" : @"iMessage";
    AIFLog(@"ids: %@ not registered, %@ uses the same apple id", name, other);
    AIFTell(name, [NSString stringWithFormat:@"%@ already uses this Apple ID. Using it for both can lock it. "
                                             @"%@ another Apple ID for %@.", other, me.serviceType == 1 ? @"Turn FaceTime off first, or use" : @"Please use", name]);
    [who _notifyRegistrationFailure:me error:31 info:nil];  // 31: what iOS 6 does when apple says no: service off, no retry
}
static BOOL paused(id who, AIFReg *me) {
    int min = 0, code = waiting(me, &min);
    if (!code) return NO;
    NSString *name = nameOf(me);
    AIFLog(@"ids: %@ not registered, apple said %d, %d more minutes", name, code, min);
    tellWait(me, code, min);
    [who _notifyRegistrationFailure:me error:code == 5068 ? 30 : code == 5090 ? 29 : 31 info:nil];
    return YES;
}
// both services registered with one apple id, still the old way: a refresh like that is what gets the id locked, so get a new
// certificate first. only then: it needs the sign-in token, and if apple doesn't take that any more, the service is signed
// out. one service alone refreshes fine with its old certificate
static BOOL upgrade(AIFReg *me) {
    BOOL both = NO;
    if (![me respondsToSelector:@selector(profileID)]) return NO;
    for (AIFReg *r in registrations())
        if (r != me && r.serviceType != me.serviceType && AIFIDS7Service(r.serviceType) && inUse(r) && [r.profileID isEqual:me.profileID]) both = YES;
    if (!both || !g_on || ![me.profileID hasPrefix:@"D:"] || me.registrationStatus != 8 || !me.cert
        || !AIFIDS7OldCert(me.cert) || ![me authenticationToken] || mixed(me)) return NO;
    AIFLog(@"ids7: %@ still has an old certificate, getting a new one", AIFIDS7Service(me.serviceType));
    [me setCert:nil];
    return YES;
}
// signing in again with an apple id that was here before: iOS finds its old certificate in the keychain and registers with it
// right away, and a few seconds later again the new way (4S and 3GS, 1.1.2027). apple counts both, and for facetime next to
// imessage our own guard would say no. without it iOS gets a new one, like for an apple id it has never seen
static void dropStale(AIFReg *me) {
    if (!newWay() || ![me respondsToSelector:@selector(profileID)] || ![me.profileID hasPrefix:@"D:"] || !AIFIDS7Service(me.serviceType)
        || inUse(me) || !me.cert || !AIFIDS7OldCert(me.cert) || mixed(me)) return;
    AIFLog(@"ids7: %@ has an old certificate from before, not using it", AIFIDS7Service(me.serviceType));
    [me setCert:nil];
}
// apple looks at an apple id for a while before it blocks it: first imessage finds nobody any more, then the next registration
// gets a 5092 (reports 33T62X -> KKJKU6, two ids of our own). facetime next to imessage is such a registration, and a no takes
// imessage along (FLGGE2). so imessage has to have found somebody with this apple id first, else nothing goes out
static NSString *bare(NSString *u) {  // "mailto:a@b.c", "e:a@b.c" -> a@b.c
    NSRange c = [u rangeOfString:@":"];
    return [(c.location == NSNotFound ? u : [u substringFromIndex:c.location + 1]) lowercaseString];
}
static BOOL has(AIFReg *r, NSString *u) {
    for (NSString *x in boundURIs(r)) if ([bare(x) isEqual:bare(u)]) return YES;
    return NO;
}
// which registration a lookup comes from. nil: more than one in there and no idea which, or none
static AIFReg *asking(NSString *from) {
    AIFReg *im = nil;
    for (AIFReg *r in registrations()) {
        if (r.serviceType != 1 || !inUse(r) || (from && !has(r, from))) continue;
        if (im) return nil;
        im = r;
    }
    return [im.profileID hasPrefix:@"D:"] ? im : nil;
}
static void found(NSString *who, NSArray *asked, BOOL any) {  // asked: apple id, when it registered
    static NSMutableDictionary *none;  // nobody found, how often in a row
    AIFReg *im = nil;
    for (AIFReg *r in registrations()) {
        if (r.serviceType != 1 || !inUse(r)) continue;
        if (has(r, who)) return;  // ourselves, says nothing
        if ([r.profileID isEqual:asked[0]]) im = r;
    }
    if (!im || ![asked[1] isEqual:im.registrationDate ?: [NSNull null]]) return;  // signed out or registered again since then
    if (!none) none = [NSMutableDictionary new];
    none[im.profileID] = any ? @0 : @(num(none[im.profileID]) + 1);
    if (!any) {  // one person without imessage says nothing, three in a row look like the start of a block
        if (num(none[im.profileID]) >= 3) note(@"good", im.profileID, nil);
        return;
    }
    double was = num(notes(@"good")[im.profileID]), now = time(NULL);
    if (now - was > 600 || now < was) note(@"good", im.profileID, @(now));
}
void AIFIDSFound(id query, NSDictionary *d) {
    NSString *who = [query respondsToSelector:@selector(uri)] ? [query uri] : nil;
    NSArray *asked = objc_getAssociatedObject(query, &g_asked);  // only with our hooks in, i.e. facetime is switched on
    id st = [d isKindOfClass:[NSDictionary class]] ? d[@"status"] : nil, i = st ? d[@"identities"] : nil;
    if (!asked || !([st isKindOfClass:[NSNumber class]] || [st isEqual:@"0"]) || [st intValue] || ![who isKindOfClass:[NSString class]] || !who.length) return;
    BOOL any = [i isKindOfClass:[NSArray class]] && [i count];
    who = [who copy];
    if ([NSThread isMainThread]) found(who, asked, any); else dispatch_async(dispatch_get_main_queue(), ^{ found(who, asked, any); });
}
static BOOL unproven(AIFReg *me) {
    if (!g_on || ![me respondsToSelector:@selector(profileID)] || ![me.profileID hasPrefix:@"D:"] || me.serviceType != 0 || inUse(me)) return NO;
    BOOL im = isComing(me.profileID);  // imessage signs in right now, facetime has to wait for it
    for (AIFReg *r in registrations())
        if (r != me && r.serviceType == 1 && inUse(r) && [r.profileID isEqual:me.profileID]) im = YES;
    if (!im) return NO;
    id n = notes(@"good")[me.profileID];
    double good = [n isKindOfClass:[NSNumber class]] ? [n doubleValue] : 0, ago = time(NULL) - good;
    return !good || ago < 0 || ago > 86400;
}
static void askFirst(id who, AIFReg *me) {
    AIFLog(@"ids7: FaceTime not registered, imessage hasn't found anybody with this apple id yet");
    AIFTell(@"FaceTime", @"Send an iMessage to someone first and check that it arrives. Then sign in to FaceTime again.");
    [who _notifyRegistrationFailure:me error:31 info:nil];
}
static BOOL (*o_regInfo)(id, SEL, id);
static BOOL h_regInfo(id self, SEL _cmd, id reg) {
    if (paused(self, reg)) return NO;
    if (unproven(reg)) { askFirst(self, reg); return NO; }
    dropStale(reg);
    if (clash(reg)) { refuse(self, reg); return NO; }
    coming(reg);
    upgrade(reg);
    return o_regInfo(self, _cmd, reg);
}
// again after the certificate: with the new way on, apple could still have sent one of the old kind
static BOOL (*o_sendReg)(id, SEL, id);
static BOOL h_sendReg(id self, SEL _cmd, id reg) {
    // on NO the refresh timer tries registerInfo: right away. it's dealt with, so YES
    if (clash(reg)) { refuse(self, reg); return YES; }
    if (unproven(reg)) { askFirst(self, reg); return YES; }
    if (upgrade(reg)) return NO;  // here NO is right: registerInfo: gets the certificate first
    return o_sendReg(self, _cmd, reg);
}

static void (*o_sendNow)(id, SEL, id);
static void h_sendNow(id self, SEL _cmd, id reg) {
    // the last look, when it's this one's turn: both may have been waiting here when they signed in at the same time
    if (clash(reg)) { refuse(self, reg); return; }
    if (unproven(reg)) { askFirst(self, reg); return; }
    if (!alreadyDone(reg)) { o_sendNow(self, _cmd, reg); return; }
    AIFLog(@"ids7: %@ was registered along a moment ago, not sent again", AIFIDS7Service([reg serviceType]));
    objc_setAssociatedObject(reg, &g_along, nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    [reg setRegistrationStatus:8];
    [self _notifyRegistrationSuccess:reg];
}

void AIFInstallIDSGuard(BOOL pause) {
    g_pause = pause;
    static BOOL done;
    if (done) return;
    done = YES;
    Class ctl = NSClassFromString(@"IMDAppleRegistrationController"), cen = NSClassFromString(@"IMDAppleIDSRegistrationCenter");
    SEL info = @selector(registerInfo:), send = @selector(sendRegistration:), fail = @selector(_notifyRegistrationFailure:error:info:);
    if (![ctl instancesRespondToSelector:info] || ![ctl instancesRespondToSelector:fail] || ![cen instancesRespondToSelector:send] ||
        ![cen instancesRespondToSelector:@selector(_sendRegistration:)] ||
        ![cen instancesRespondToSelector:fail]) {
        AIFLog(@"ids: no guard for one apple id on both services");
        return;
    }
    MSHookMessageEx(ctl, info, (IMP)h_regInfo, (IMP *)&o_regInfo);
    MSHookMessageEx(cen, send, (IMP)h_sendReg, (IMP *)&o_sendReg);
    MSHookMessageEx(cen, @selector(_sendRegistration:), (IMP)h_sendNow, (IMP *)&o_sendNow);
}

#pragma mark looking people up

// "does this person have imessage" is signed with the certificate we got for an address. on the old way that's one per
// address, now one for the whole apple id, so apple also wants to know which address asks. iOS 7 has a header for that,
// without it: 5003, nobody is found and nothing gets sent or read (3GS, 1.1.2027)
static NSString *g_from;  // imagent asks on its main queue, and makes the messages right there
static void (*o_query)(id, SEL, id, id, id, BOOL, id);
static void h_query(id self, SEL _cmd, id uris, id identity, id from, BOOL sending, id done) {
    NSString *was = g_from;
    g_from = [from isKindOfClass:[NSString class]] ? from : nil;
    o_query(self, _cmd, uris, identity, from, sending, done);
    g_from = was;
}
static void (*o_setURI)(id, SEL, id);
static void hookManager(void);
static void h_setURI(id self, SEL _cmd, id uri) {
    hookManager();
    o_setURI(self, _cmd, uri);
    AIFReg *me = asking(g_from);
    if (me) objc_setAssociatedObject(self, &g_asked, @[me.profileID, me.registrationDate ?: (id)[NSNull null]], OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    if (g_from) objc_setAssociatedObject(self, &g_asker, g_from, OBJC_ASSOCIATION_COPY_NONATOMIC);
}
static void *(*o_queryCopy)(id, SEL, NSZone *);
static id h_queryCopy(id self, SEL _cmd, NSZone *z) __attribute__((ns_returns_retained));
static id h_queryCopy(id self, SEL _cmd, NSZone *z) {
    id c = (__bridge_transfer id)o_queryCopy(self, _cmd, z);
    objc_setAssociatedObject(c, &g_asker, objc_getAssociatedObject(self, &g_asker), OBJC_ASSOCIATION_COPY_NONATOMIC);
    objc_setAssociatedObject(c, &g_asked, objc_getAssociatedObject(self, &g_asked), OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    return c;
}
// the address as apple has it in the registration. nil: not registered the new way, nothing to add
NSString *AIFIDS7SelfURI(NSString *from) {
    for (AIFReg *r in registrations()) {
        if (r.serviceType != 1 || ![r.profileID hasPrefix:@"D:"] || !inUse(r) || !r.cert || AIFIDS7OldCert(r.cert)) continue;
        NSArray *all = boundURIs(r);
        for (NSString *u in all)
            if (from.length && ([u caseInsensitiveCompare:from] == NSOrderedSame || [[u substringFromIndex:[u rangeOfString:@":"].location + 1] caseInsensitiveCompare:from] == NSOrderedSame
                || [[@"e:" stringByAppendingString:[u substringFromIndex:[u rangeOfString:@":"].location + 1]] caseInsensitiveCompare:from] == NSOrderedSame)) return u;
        if (all.count) return all[0];
    }
    return nil;
}
static id (*o_queryHead)(id, SEL);
static id h_queryHead(id self, SEL _cmd) {
    id h = o_queryHead(self, _cmd);
    NSString *from = objc_getAssociatedObject(self, &g_asker), *u = AIFIDS7SelfURI(from);
    if (!u) return h;
    NSMutableDictionary *m = [h isKindOfClass:[NSDictionary class]] ? [h mutableCopy] : [NSMutableDictionary dictionary];
    m[@"x-id-self-uri"] = u;
    static BOOL said;
    if (!said) { said = YES; AIFLog(@"ids7: lookups say who asks (%@)", from ? @"address known" : @"first address"); }
    return m;
}
// facetime: every message of a call (invite, accept, reject, cancel, relay) is signed the same way and needs it too. without it
// apple answers 5003 to the accept, the 4S hung up by itself three seconds into the call (1.1.2027). iOS 7 takes callerURI
NSString *AIFIDS7CallerURI(NSData *cert) {
    if (![cert isKindOfClass:[NSData class]] || !cert.length) return nil;
    AIFReg *ft = nil;
    for (AIFReg *r in registrations()) {
        if (r.serviceType != 0 || ![r.profileID hasPrefix:@"D:"] || !inUse(r) || !r.cert || AIFIDS7OldCert(r.cert)) continue;
        for (NSDictionary *b in r.bindings) if ([b isKindOfClass:[NSDictionary class]] && [b[@"cert"] isEqual:cert]) ft = r;
    }
    if (!ft) return nil;
    NSArray *all = boundURIs(ft);
    id acc = [NSClassFromString(@"IMDAccountController") sharedInstance];
    for (id s in [acc respondsToSelector:@selector(activeSessions)] ? [acc activeSessions] : nil) {
        if (![s respondsToSelector:@selector(registration)] || [s registration] != (id)ft || ![s respondsToSelector:@selector(callerURI)]) continue;
        NSString *c = [s callerURI];
        for (NSString *u in all) if ([c isKindOfClass:[NSString class]] && [u caseInsensitiveCompare:c] == NSOrderedSame) return u;
    }
    return all.count ? all[0] : nil;
}
static id withCaller(id self, id h) {
    NSString *u = [self respondsToSelector:@selector(IDCertificate)] ? AIFIDS7CallerURI([self IDCertificate]) : nil;
    if (!u) return h;
    NSMutableDictionary *m = [h isKindOfClass:[NSDictionary class]] ? [h mutableCopy] : [NSMutableDictionary dictionary];
    m[@"x-id-self-uri"] = u;
    AIFLog(@"ids7: %@ says who it is from", [self class]);
    return m;
}
static id (*o_callPush)(id, SEL);
static id h_callPush(id self, SEL _cmd) { return withCaller(self, o_callPush(self, _cmd)); }
static id (*o_callHead)(id, SEL);
static id h_callHead(id self, SEL _cmd) { return withCaller(self, o_callHead(self, _cmd)); }
static void hookCalls(void) {
    Class m = NSClassFromString(@"FTIDSMessage");
    if (![m instancesRespondToSelector:@selector(additionalMessageHeadersForOutgoingPush)] || ![m instancesRespondToSelector:@selector(additionalMessageHeaders)]
        || ![m instancesRespondToSelector:@selector(IDCertificate)]) {
        AIFLog(@"ids7: call messages not known here");
        return;
    }
    MSHookMessageEx(m, @selector(additionalMessageHeadersForOutgoingPush), (IMP)h_callPush, (IMP *)&o_callPush);
    MSHookMessageEx(m, @selector(additionalMessageHeaders), (IMP)h_callHead, (IMP *)&o_callHead);
}

// the imessage plugin comes later than the rest and nothing tells us when its classes are there. so a little later, and at the
// latest with the first lookup (that one then names the first address)
static void hookManager(void) {
    static BOOL done;
    Class man = NSClassFromString(@"MessagePeerIDManager");
    SEL start = @selector(_startQueryForURIs:fromIdentity:fromURI:forSending:completionBlock:);
    if (done || ![man instancesRespondToSelector:start]) return;
    done = YES;
    MSHookMessageEx(man, start, (IMP)h_query, (IMP *)&o_query);
    AIFLog(@"ids7: lookups know who asks");
}
static void hookLookups(void) {
    Class q = NSClassFromString(@"FTiMessageIDQuery");
    if (![q instancesRespondToSelector:@selector(additionalMessageHeaders)] || ![q instancesRespondToSelector:@selector(setURI:)]) {
        AIFLog(@"ids7: lookups not known here");
        return;
    }
    MSHookMessageEx(q, @selector(additionalMessageHeaders), (IMP)h_queryHead, (IMP *)&o_queryHead);
    MSHookMessageEx(q, @selector(setURI:), (IMP)h_setURI, (IMP *)&o_setURI);
    MSHookMessageEx(q, @selector(copyWithZone:), (IMP)h_queryCopy, (IMP *)&o_queryCopy);
    for (int s = 3; s < 60; s *= 4) dispatch_after(dispatch_time(DISPATCH_TIME_NOW, s * NSEC_PER_SEC), dispatch_get_main_queue(), ^{ hookManager(); });
}

void AIFInstallIDS7(BOOL on) {
    if (g_hooked) {
        if (on) note(@"way", @"new", @YES);
        if (g_on != on) AIFLog(@"ids7: switched %@", on ? @"on" : @"off, what is signed in stays");
        g_on = on;
        return;
    }
    g_on = on;
    if (on) note(@"way", @"new", @YES);  // off and a restart later: what is signed in still needs the hooks
    if (!on && ![notes(@"way")[@"new"] boolValue]) return;
    c_reg = NSClassFromString(@"FTRegistrationMessage");
    c_prov = NSClassFromString(@"FTProvisionMessage");
    c_dereg = NSClassFromString(@"FTDeregistrationMessage");
    Class del = NSClassFromString(@"FTMessageDelivery"), http = NSClassFromString(@"FTMessageDelivery_HTTP");
    SEL sign = @selector(_signMessage:useDataSignatures:body:queryString:intoDictionary:), res = @selector(_processResultData:forMessage:error:),
        inform = @selector(_informDelegateAboutMessage:error:result:resultCode:);
    Class cen = NSClassFromString(@"IMDAppleIDSRegistrationCenter");
    if (![c_reg instancesRespondToSelector:@selector(messageBody)] || ![c_prov instancesRespondToSelector:@selector(messageBody)] ||
        ![c_prov instancesRespondToSelector:@selector(requiredKeys)] ||
        ![c_dereg instancesRespondToSelector:@selector(messageBody)] || ![c_dereg instancesRespondToSelector:@selector(bagKey)] ||
        ![NSClassFromString(@"FTDeviceSupport") instancesRespondToSelector:@selector(productBuildVersion)] ||
        ![cen instancesRespondToSelector:@selector(_notifyRegistrationSuccess:)] ||
        ![del instancesRespondToSelector:inform] || ![del instancesRespondToSelector:sign] || ![http instancesRespondToSelector:res]) {
        g_on = NO;
        AIFLog(@"ids7: something is missing, off");
        return;
    }
    MSHookMessageEx(c_reg, @selector(messageBody), (IMP)h_regBody, (IMP *)&o_regBody);
    MSHookMessageEx(c_reg, @selector(protocolVersion), (IMP)h_regVer, (IMP *)&o_regVer);
    MSHookMessageEx(c_prov, @selector(messageBody), (IMP)h_provBody, (IMP *)&o_provBody);
    MSHookMessageEx(c_prov, @selector(protocolVersion), (IMP)h_provVer, (IMP *)&o_provVer);
    MSHookMessageEx(c_prov, @selector(requiredKeys), (IMP)h_provKeys, (IMP *)&o_provKeys);
    MSHookMessageEx(c_dereg, @selector(messageBody), (IMP)h_deregBody, (IMP *)&o_deregBody);
    MSHookMessageEx(c_dereg, @selector(bagKey), (IMP)h_deregBag, (IMP *)&o_deregBag);
    MSHookMessageEx(c_dereg, @selector(protocolVersion), (IMP)h_deregVer, (IMP *)&o_deregVer);
    MSHookMessageEx(del, inform, (IMP)h_inform, (IMP *)&o_inform);
    MSHookMessageEx(del, sign, (IMP)h_sign, (IMP *)&o_sign);
    MSHookMessageEx(http, res, (IMP)h_result, (IMP *)&o_result);
    g_hooked = YES;
    hookCalls();
    hookLookups();
    AIFLog(@"ids7: %@", on ? @"on" : @"off for new sign-ins");
}
