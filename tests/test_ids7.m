// Copyright (c) 2026 aronsz26 / Classic Project. All rights reserved.
// Source available, see LICENSE: read only, no copying or changing without permission.
// iOS 7 style registration on the mac: fake iOS 6 classes, nothing goes to apple
#include "../tweak/AIFIDS7.m"
static int fails, checks;
#define OK(c, n) do { BOOL c_ = !!(c); checks++; if (!c_) fails++; printf("%s %s\n", c_ ? "ok  " : "FAIL", n); } while (0)
void AIFLog(NSString *f, ...) {}
static int g_told;
void AIFTell(NSString *t, NSString *m) { g_told++; }
void MSHookMessageEx(Class c, SEL s, IMP n, IMP *o) { Method m = class_getInstanceMethod(c, s); *o = method_getImplementation(m);
    if (!class_addMethod(c, s, n, method_getTypeEncoding(m))) method_setImplementation(m, n); }

#define D(s) [@s dataUsingEncoding:NSUTF8StringEncoding]
@interface IMDAppleRegistration : NSObject
@property int serviceType, registrationStatus; @property (copy) NSString *profileID; @property (copy) NSData *cert, *pushToken; @property (copy) NSString *environment; @property (strong) NSDate *registrationDate, *nextRegistrationDate; @property (copy) NSArray *bindings, *mails; @property int saved; @property BOOL needsProvisioning; @property (copy) NSString *authenticationToken;
@end
@implementation IMDAppleRegistration
- (NSArray *)_emailsToProvision { return self.mails; }
- (void)saveToKeychain { self.saved++; }
@end
static NSArray *g_regs, *g_sessions;
@interface FakeSession : NSObject @property (strong) id registration; @property (copy) NSString *callerURI; @end
@implementation FakeSession @end
@interface IMDAccountController : NSObject @end
@implementation IMDAccountController
+ (id)sharedInstance { static id s; return s ?: (s = [self new]); }
- (NSArray *)activeSessions { return g_sessions; }
@end
static int g_beat;
@interface IMDAppleHeartbeatCenter : NSObject @end
@implementation IMDAppleHeartbeatCenter
+ (id)sharedInstance { static id s; return s ?: (s = [self new]); }
- (void)updateHeartbeat { g_beat++; }
- (double)registrationHBI { return 777; }
@end
@interface IMDAppleRegistrationKeyManager : NSObject @end
@implementation IMDAppleRegistrationKeyManager
+ (id)sharedInstance { static id s; return s ?: (s = [self new]); }
- (NSData *)publicMessageProtectionData { return D("pub"); }
@end
@implementation NSArray (T)
- (NSArray *)_URIsFromIDs { NSMutableArray *a = [NSMutableArray array]; for (id x in self) [a addObject:[@"mailto:" stringByAppendingString:x]]; return a; }
@end
@interface FTIDSMessage : NSObject
@property (copy) NSDictionary *userInfo; @property (copy) NSData *provisionCertificate, *pushToken, *IDCertificate; @property (strong) NSDictionary *got; @property (copy) NSString *protocolVersion;
@end
@implementation FTIDSMessage
- (void)handleResponseDictionary:(id)d { self.got = d; }
- (NSDictionary *)additionalMessageHeadersForOutgoingPush { return nil; }
- (NSDictionary *)additionalMessageHeaders { return nil; }
- (NSArray *)requiredKeys { return nil; }
- (NSDictionary *)messageBody { return nil; }
// like iOS 6 (FTMessage): looks at every key before sending, no key -> not sent
- (BOOL)hasRequiredKeys:(NSArray **)m { for (id k in [self requiredKeys]) if (![self messageBody][k]) return NO; return YES; }
@end
@interface FTRegistrationMessage : FTIDSMessage @end
@implementation FTRegistrationMessage
- (BOOL)hasRequiredKeys:(NSArray **)m { return self.provisionCertificate != nil; }  // iOS 6 only looks at the certificates here
- (NSDictionary *)messageBody { return @{@"capabilities": @[], @"client-data": @{}, @"hardware-version": @"iPhone5,2", @"os-version": @"iPhone OS,6.1.4,10B350", @"software-version": @"10B350", @"validation-data": D("v"), @"device-name": @"x"}; }
@end
@interface FTProvisionMessage : FTIDSMessage
@property (copy) NSString *realm, *userID; @property (copy) NSData *csr; @property (copy) NSDictionary *authenticationInfo; @property (copy) NSArray *URIs;
@end
@implementation FTProvisionMessage
- (NSArray *)requiredKeys { return @[@"service", @"csr", @"user-id", @"identities", @"authentication-data"]; }
- (NSDictionary *)messageBody { return @{@"service": @"Messenger", @"csr": self.csr, @"user-id": self.userID, @"identities": @[], @"authentication-data": self.authenticationInfo}; }
@end
@interface FTDeregistrationMessage : FTIDSMessage @end
@implementation FTDeregistrationMessage
- (NSDictionary *)messageBody { return @{@"validation-data": D("v")}; }
- (NSString *)bagKey { return @"id-deregister"; }
- (NSString *)protocolVersion { return [super protocolVersion]; }
@end
@interface FTDeviceSupport : NSObject @end
@implementation FTDeviceSupport
+ (id)sharedInstance { static id s; return s ?: (s = [self new]); }
- (NSString *)model { return @"iPhone5,2"; }
- (NSString *)productName { return @"iPhone OS"; }
- (NSString *)productVersion { return @"6.1.4"; }
- (NSString *)productBuildVersion { return @"10B350"; }
- (NSString *)deviceName { return @"x"; }
@end
static int g_went, g_failed, g_sent, g_success;
@interface IMDAppleRegistrationController : NSObject @end
@implementation IMDAppleRegistrationController
+ (id)sharedInstance { static id s; return s ?: (s = [self new]); }
- (NSArray *)trackedRegistrations { return g_regs; }
- (BOOL)registerInfo:(id)r { g_went++; return YES; }
- (void)_notifyRegistrationFailure:(IMDAppleRegistration *)r error:(int)e info:(id)i { g_failed = e; r.registrationStatus = -1; }
@end
@interface IMDAppleIDSRegistrationCenter : NSObject @end
@implementation IMDAppleIDSRegistrationCenter
+ (id)sharedInstance { static id s; return s ?: (s = [self new]); }
- (BOOL)sendRegistration:(id)r { g_went++; return YES; }
- (void)_sendRegistration:(id)r { g_sent++; }
- (void)_notifyRegistrationSuccess:(id)r { g_success++; }
- (void)_notifyRegistrationFailure:(IMDAppleRegistration *)r error:(int)e info:(id)i { g_failed = e; r.registrationStatus = -1; }
@end
static int g_informed;
@interface FTMessageDelivery : NSObject @end
@implementation FTMessageDelivery
- (void)_informDelegateAboutMessage:(id)m error:(NSError *)e result:(id)r resultCode:(int)c { g_informed = c; }
- (void)_signMessage:(FTIDSMessage *)m useDataSignatures:(BOOL)x body:(id)b queryString:(id)q intoDictionary:(NSMutableDictionary *)d {
    d[@"x-push-sig"] = @"p"; d[@"x-pr-cert"] = m.provisionCertificate; d[@"x-pr-nonce"] = @"n"; d[@"x-pr-sig"] = @"s"; }
@end
@interface FTMessageDelivery_HTTP : FTMessageDelivery @end
@implementation FTMessageDelivery_HTTP
- (id)_processResultData:(id)d forMessage:(id)m error:(NSError **)e { if (m && d) [m handleResponseDictionary:d]; return d; }
@end

static IMDAppleRegistration *reg(int t, NSString *p, NSString *mail, NSData *cert, int st) {
    IMDAppleRegistration *r = [IMDAppleRegistration new]; r.serviceType = t; r.profileID = p; r.mails = @[mail]; r.cert = cert; r.registrationStatus = st;
    if (st == 8) r.bindings = @[@{@"uri": [@"mailto:" stringByAppendingString:mail], @"cert": D("oldbinding")}];
    return r;
}
static NSDictionary *svc(NSString *s, int ss, NSString *u, int us, NSString *uri, int xs, NSData *c) {
    return @{@"service": s, @"status": @(ss), @"users": @[@{@"user-id": u, @"status": @(us), @"cert": c, @"uris": @[@{@"uri": uri, @"status": @(xs)}]}]};
}

// a new request with the same content. what happens to a message is decided once
#define AGAIN(x) objc_removeAssociatedObjects(x)

// one apple id for both on the old way. went: reached iOS, i.e. would go on to apple
static BOOL stopped(id who, SEL s, IMDAppleRegistration *r) {
    int told = g_told;
    g_went = g_failed = 0;
    BOOL b = NO;
    if (s == @selector(registerInfo:)) b = [who registerInfo:r]; else b = ![who sendRegistration:r];  // YES to iOS: dealt with
    return !b && !g_went && g_failed == 31 && g_told == told + 1;
}
static BOOL passed(id who, SEL s, IMDAppleRegistration *r) {
    int told = g_told;
    g_went = g_failed = 0;
    BOOL b = YES;
    b = s == @selector(registerInfo:) ? [who registerInfo:r] : [who sendRegistration:r];
    return b && g_went == 1 && !g_failed && g_told == told;
}

static void testGuard(void) {
    IMDAppleRegistrationController *ctl = [IMDAppleRegistrationController new];
    IMDAppleIDSRegistrationCenter *cen = [IMDAppleIDSRegistrationCenter new];
    SEL info = @selector(registerInfo:), send = @selector(sendRegistration:);
    NSData *old = D("..Messenger.."), *oldft = D("..FaceTime..");
    IMDAppleRegistration *im = reg(1, @"D:1", @"a@b.c", old, 8), *ft = reg(0, @"D:1", @"a@b.c", nil, 6);
    g_regs = @[im, ft];
    OK(!g_on && stopped(ctl, info, ft), "new way off: facetime with imessage's apple id stops");
    ft = reg(0, @"D:1", @"a@b.c", oldft, 7); g_regs = @[im, ft];
    OK(stopped(cen, send, ft), "also right before registering");
    // both signed in at the same moment: imessage wins, whoever comes first
    im = reg(1, @"D:1", @"a@b.c", old, 7); im.bindings = nil; ft = reg(0, @"D:1", @"a@b.c", oldft, 7); g_regs = @[im, ft]; g_sent = 0;
    OK(passed(cen, send, im) && stopped(cen, send, ft) && stopped(ctl, info, ft), "at the same time: imessage goes, facetime stops");
    g_regs = @[ft]; OK(passed(cen, send, ft), "facetime is first in the queue, imessage not there yet");
    g_regs = @[im, ft]; g_failed = 0; [cen _sendRegistration:ft];
    OK(!g_sent && g_failed == 31, "imessage shows up before its turn: still stopped");
    [cen _sendRegistration:im]; OK(g_sent == 1, "imessage goes out");
    im.registrationStatus = -1; OK(passed(ctl, info, ft), "imessage failed: facetime may");
    im = reg(1, @"D:1", @"a@b.c", nil, 0); g_regs = @[im, ft]; OK(passed(ctl, info, ft), "imessage is off: facetime may");
    g_coming = nil; im = reg(1, @"D:1", @"a@b.c", nil, 6); ft = reg(0, @"D:1", @"a@b.c", oldft, 7); g_regs = @[]; g_sent = 0;
    OK(passed(ctl, info, im) && stopped(ctl, info, ft), "iOS doesn't list imessage yet: facetime stops");
    [g_coming setObject:@((double)time(NULL) - 121) forKey:im]; OK(passed(ctl, info, ft), "two minutes later imessage doesn't count any more");
    [g_coming setObject:@((double)time(NULL)) forKey:im]; im.registrationStatus = -1; OK(passed(ctl, info, ft), "or when it failed");
    im = nil; g_coming = nil;
    im = reg(1, @"D:1", @"a@b.c", old, 8);
    ft = reg(0, @"D:2", @"d@e.f", nil, 6); g_regs = @[im, ft];
    OK(passed(ctl, info, ft) && passed(cen, send, ft), "two apple ids go through");
    ft = reg(0, @"D:1", @"a@b.c", oldft, 8); im = reg(1, @"D:1", @"a@b.c", nil, 6); g_regs = @[im, ft];
    OK(stopped(ctl, info, im), "the other way round too");
    ft.registrationStatus = 7; OK(stopped(ctl, info, im), "also while facetime refreshes");
    im = reg(1, @"D:1", @"a@b.c", old, 8); g_regs = @[im, ft];
    OK(passed(ctl, info, im), "both registered already: a refresh isn't stopped");
    ft = reg(0, @"D:1", @"a@b.c", nil, -1); im = reg(1, @"D:1", @"a@b.c", nil, 6); g_regs = @[im, ft];
    OK(passed(ctl, info, im), "facetime not registered: imessage goes through");
    im = reg(1, @"P:+1", @"a@b.c", nil, 6); ft = reg(0, @"P:+1", @"a@b.c", oldft, 8); g_regs = @[im, ft];
    OK(passed(ctl, info, im), "phone number: not our business");
    im = reg(1, nil, @"a@b.c", nil, 4);
    OK(passed(ctl, info, im), "no apple id known yet");
}
// with the new way on
static void testGuardModern(void) {
    IMDAppleRegistrationController *ctl = [IMDAppleRegistrationController new];
    IMDAppleIDSRegistrationCenter *cen = [IMDAppleIDSRegistrationCenter new];
    IMDAppleRegistration *im = reg(1, @"D:1", @"a@b.c", D("new"), 8), *ft = reg(0, @"D:1", @"a@b.c", nil, 6);
    g_regs = @[im, ft];
    note(@"good", @"D:1", @((double)time(NULL)));  // imessage works, see testProven
    OK(passed(ctl, @selector(registerInfo:), ft), "new way: same apple id goes through");
    ft.cert = D("new");
    OK(passed(cen, @selector(sendRegistration:), ft), "new certificate: registers");
    ft.cert = D("..FaceTime..");
    OK(stopped(cen, @selector(sendRegistration:), ft), "apple sent an old certificate: stops before the old way");
    ft = reg(0, @"D:1", @"a@b.c", D("..FaceTime.."), 7); ft.bindings = nil; g_regs = @[im, ft];
    OK(passed(ctl, @selector(registerInfo:), ft) && !ft.cert, "old certificate from the keychain: dropped, facetime goes the new way");
    IMDAppleRegistration *again = reg(1, @"D:1", @"a@b.c", D("..Messenger.."), 0); g_regs = @[again];
    OK(passed(ctl, @selector(registerInfo:), again) && !again.cert, "signing in again alone: too");
    again = reg(1, @"D:1", @"a@b.c", D("..Messenger.."), 8); g_regs = @[again];
    OK(passed(ctl, @selector(registerInfo:), again) && again.cert, "in use: a refresh keeps it");
    again = reg(1, @"D:1", @"a@b.c", D("new"), 0); g_regs = @[again];
    OK(passed(ctl, @selector(registerInfo:), again) && again.cert, "a new one is kept");
    again = reg(1, @"D:1", @"a@b.c", D("..Messenger.."), 0); g_regs = @[again, reg(0, @"D:2", @"d@e.f", D("..FaceTime.."), 8)];
    OK(passed(ctl, @selector(registerInfo:), again) && again.cert, "another apple id on the old way next to it: stays old");
}

static FTDeregistrationMessage *leave(IMDAppleRegistration *r) {
    FTDeregistrationMessage *x = [FTDeregistrationMessage new];
    x.userInfo = @{@"info": r}; x.provisionCertificate = r.cert; x.protocolVersion = @"10";
    return x;
}
static NSDictionary *sign(FTMessageDelivery_HTTP *http, id x) {
    NSMutableDictionary *h = [NSMutableDictionary dictionary];
    [http _signMessage:x useDataSignatures:NO body:nil queryString:nil intoDictionary:h];
    return h;
}
static void testSignOut(void) {
    FTMessageDelivery_HTTP *http = [FTMessageDelivery_HTTP new];
    IMDAppleRegistration *im = reg(1, @"D:1", @"a@b.c", D("new"), 8), *ft = reg(0, @"D:1", @"a@b.c", D("new"), 0);
    g_regs = @[im];  // iOS 6 takes it out of the keychain before it sends
    FTDeregistrationMessage *x = leave(ft);
    NSDictionary *b = [x messageBody], *h = sign(http, x);
    OK([[x bagKey] isEqual:@"id-register"] && [[x protocolVersion] isEqual:@"24"], "sign-out goes to id-register, protocol 24");
    OK([b[@"services"] count] == 1 && [b[@"services"][0][@"service"] isEqual:@"com.apple.madrid"]
       && [b[@"services"][0][@"users"][0][@"uris"][0][@"uri"] isEqual:@"mailto:a@b.c"], "facetime out: imessage stays in the list");
    OK([b[@"hardware-version"] isEqual:@"iPhone5,2"] && [b[@"os-version"] isEqual:@"iPhone OS,6.1.4,10B350"] && [b[@"software-version"] isEqual:@"10B350"]
       && [b[@"device-name"] isEqual:@"x"] && [b[@"validation-data"] isEqual:D("v")] && b[@"language"], "device fields as in a registration");
    OK([h[@"x-auth-cert-0"] isEqual:D("new")] && [h[@"x-auth-user-id-0"] isEqual:@"D:1"] && !h[@"x-auth-cert-1"] && !h[@"x-pr-cert"] && h[@"x-push-sig"], "signed with the shared certificate");
    [http _processResultData:@{@"status": @0, @"services": @[svc(@"com.apple.madrid", 0, @"D:1", 0, @"mailto:a@b.c", 0, D("imc2"))]} forMessage:x error:NULL];
    OK([x.got[@"status"] intValue] == 0 && x.got[@"status"] && !x.got[@"services"] && [im.bindings[0][@"cert"] isEqual:D("imc2")] && im.saved == 1, "signed out, imessage refreshed");
    [http _processResultData:@{@"status": @6001} forMessage:x error:NULL];
    OK([x.got[@"status"] intValue] == 6001 && im.saved == 1, "refused sign-out is an error, imessage kept");

    g_regs = @[];
    x = leave(ft); h = sign(http, x);
    OK([[x messageBody][@"services"] isEqual:@[]] && !h[@"x-auth-cert-0"] && !h[@"x-pr-cert"] && h[@"x-push-sig"], "last service: empty list, no apple id signed");

    im = reg(1, @"D:2", @"d@e.f", D("new2"), 8); g_regs = @[im];
    x = leave(ft); h = sign(http, x);
    OK([h[@"x-auth-cert-0"] isEqual:D("new2")] && [h[@"x-auth-user-id-0"] isEqual:@"D:2"] && !h[@"x-auth-cert-1"] && [x.provisionCertificate isEqual:D("new")], "other apple id stays: signed with that one only");

    im.cert = D("..Messenger.."); x = leave(ft);
    OK([[x bagKey] isEqual:@"id-deregister"] && ![x messageBody][@"services"] && [[x protocolVersion] isEqual:@"10"] && sign(http, x)[@"x-pr-cert"], "other apple id on the old way: old sign-out, it stays signed in");
    g_regs = @[]; ft.cert = D("..FaceTime.."); x = leave(ft);
    OK([[x bagKey] isEqual:@"id-deregister"] && [[x protocolVersion] isEqual:@"10"], "registered the old way: old sign-out");
    ft.cert = D("new"); ft.profileID = @"P:+1"; x = leave(ft);
    OK([[x bagKey] isEqual:@"id-deregister"], "phone number: old sign-out");
}
// two apple ids, one still from the old way: both stay there, or apple drops the one that isn't listed
static void testPause(void) {
    IMDAppleRegistrationController *ctl = [IMDAppleRegistrationController new];
    SEL info = @selector(registerInfo:);
    IMDAppleRegistration *im = reg(1, @"D:9", @"a@b.c", nil, 6);
    g_regs = @[im];
    FTRegistrationMessage *m = [FTRegistrationMessage new];
    m.userInfo = @{@"info": im};
    int told0 = g_told;
    AIFIDSAnswered(m, 5090);
    AIFIDSAnswered(m, 5090); AIFIDSAnswered(m, 5090);
    OK(g_told == told0 + 1, "iOS repeats 5090 by itself: one notice");
    OK([ctl registerInfo:im] == NO && g_failed == 29, "5090: a short wait");
    told0 = g_told; AIFIDSAnswered(m, 5092);
    OK(g_told == told0 + 1, "another code: another notice");
    OK([ctl registerInfo:im] == NO && g_failed == 31 && g_told == told0 + 1, "5092: this apple id waits, no second notice at once");
    IMDAppleRegistration *o = reg(1, @"D:8", @"d@e.f", nil, 6);
    OK(passed(ctl, info, o), "another apple id doesn't");
    note(@"no", @"D:9 1", @[@5092, @((double)time(NULL) - 6 * 3600 - 1)]);
    OK(passed(ctl, info, im), "six hours later it goes again");
    note(@"no", @"D:9 1", @[@5092, @((double)time(NULL) + 9 * 86400)]);
    OK(passed(ctl, info, im), "clock was wrong: no endless wait");
    AIFIDSAnswered(m, 5092);
    [[NSFileManager defaultManager] removeItemAtPath:g_file error:NULL];
    OK(passed(ctl, info, im), "file deleted by hand: free at once");
    AIFIDSAnswered(m, 5068);
    OK([ctl registerInfo:im] == NO && g_failed == 30, "5068: waits too, iOS 6's own code for it");
    AIFIDSAnswered(m, 0);
    OK(passed(ctl, info, im), "registered: free again");
    AIFIDSAnswered(m, 5092);
    g_pause = NO;
    OK(passed(ctl, info, im), "pref idsNoPause");
    g_pause = YES;
    IMDAppleRegistration *on = reg(0, @"D:9", @"a@b.c", D("new"), 8), *fresh = reg(0, @"D:9", @"a@b.c", nil, 6);
    OK(passed(ctl, info, on), "refused for imessage: registered facetime may refresh");
    OK([ctl registerInfo:fresh] == NO, "a new facetime sign-in with it waits");
    note(@"no", @"D:9 0", @[@5090, @((double)time(NULL))]);
    int min = 0; OK(waiting((id)fresh, &min) == 5092 && min > 300, "two refusals: the longer wait counts");
    note(@"no", @"D:9 0", nil);
    g_pause = YES;
    AIFIDSAnswered(m, 0);
}
// the rules of iOS 7 for single answers
static void testCodes(void) {
    NSDictionary *(^one)(int, int, NSData *) = ^(int sst, int ust, NSData *c) {
        NSMutableDictionary *u = [@{@"user-id": @"D:1", @"status": @(ust), @"uris": @[@{@"uri": @"mailto:a@b.c", @"status": @0}], @"next-hbi": @100} mutableCopy];
        if (c) u[@"cert"] = c;
        return AIFIDS7Answer(@{@"status": @0, @"services": @[@{@"service": @"s", @"status": @(sst), @"users": @[u]}]}, @"s", @"D:1");
    };
    OK([one(7, 0, D("c"))[@"identities"] count] == 1 && [one(7, 0, D("c"))[@"next-hbi"] intValue] == 100, "service status alone doesn't refuse");
    OK([one(0, 1234, D("c"))[@"identities"] count] == 1, "unknown user status with a certificate is fine");
    OK([one(0, 1234, nil)[@"status"] intValue] == 1234, "without one it isn't");
    OK([one(0, 5092, D("c"))[@"status"] intValue] == 5092 && !one(0, 5092, D("c"))[@"identities"], "5092 is a no, certificate or not");
    OK([AIFIDS7Answer(@{@"status": @0, @"services": @[@{@"service": @"s", @"status": @6, @"users": @[]}]}, @"s", @"D:1")[@"status"] intValue] == 6, "no users: the service status");
    id junk = @[@5, @{@"service": @"s", @"status": D("x"), @"users": @[@"y", @{@"user-id": @7}, @{@"user-id": @"D:1", @"status": @{}, @"cert": @"no", @"uris": @"no"}]}];
    OK([AIFIDS7Answer(@{@"status": @0, @"services": junk}, @"s", @"D:1")[@"status"] intValue] == -1, "nonsense in the answer is no success and no crash");
    FTRegistrationMessage *m = [FTRegistrationMessage new];
    IMDAppleRegistration *im = reg(1, @"D:1", @"a@b.c", D("new"), 7); g_regs = @[im];
    m.userInfo = @{@"info": im}; m.provisionCertificate = D("new");
    [[FTMessageDelivery_HTTP new] _processResultData:@{@"status": @0, @"services": junk} forMessage:m error:NULL];
    OK([m.got[@"status"] intValue] == -1, "the whole way too");
    OK([AIFIDS7FixUser(@"D:1-1") isEqual:@"D:1"] && [AIFIDS7FixUser(@"D:1") isEqual:@"D:1"] && !AIFIDS7FixUser((id)@5) && !AIFIDS7FixUser(@""), "user id without -1");
}
// apple names another user id with the certificate: used from then on
static void testUser(void) {
    FTMessageDelivery_HTTP *http = [FTMessageDelivery_HTTP new];
    IMDAppleRegistration *im = reg(1, @"D:5", @"a@b.c", D("new"), 7);
    g_regs = @[im];
    FTProvisionMessage *p = [FTProvisionMessage new];
    p.userInfo = @{@"info": im}; p.realm = @"ds-id"; p.csr = D("csr"); p.userID = @"D:5"; p.authenticationInfo = @{}; p.URIs = @[@"mailto:a@b.c"];
    [http _processResultData:@{@"status": @0, @"cert": D("new"), @"user-id": @"D:55-1"} forMessage:p error:NULL];
    FTRegistrationMessage *m = [FTRegistrationMessage new];
    m.userInfo = @{@"info": im}; m.provisionCertificate = D("new");
    OK([[m messageBody][@"services"][0][@"users"][0][@"user-id"] isEqual:@"D:55"] && [sign(http, m)[@"x-auth-user-id-0"] isEqual:@"D:55"], "apple's user id is used");
    [http _processResultData:@{@"status": @0, @"services": @[svc(@"com.apple.madrid", 0, @"D:55", 0, @"mailto:a@b.c", 0, D("c"))]} forMessage:m error:NULL];
    OK([m.got[@"identities"] count] == 1, "and found in the answer");
    AGAIN(p);
    [http _processResultData:@{@"status": @0, @"cert": D("new"), @"user-id": @"D:5"} forMessage:p error:NULL];
    AGAIN(m);
    OK([[m messageBody][@"services"][0][@"users"][0][@"user-id"] isEqual:@"D:5"], "back to the normal one");
    AGAIN(m);
    [http _processResultData:@{@"status": @0, @"services": @[svc(@"com.apple.madrid", 0, @"D:5", 5034, @"mailto:a@b.c", 0, D("c"))]} forMessage:m error:NULL];
    OK([m.got[@"status"] intValue] == 5000 && !im.cert, "5034: certificate thrown away, sign in again");
}
// things change while a request is on its way
static void testFrozen(void) {
    FTMessageDelivery_HTTP *http = [FTMessageDelivery_HTTP new];
    IMDAppleRegistration *im = reg(1, @"D:1", @"a@b.c", D("new"), 7), *ft = reg(0, @"D:1", @"a@b.c", D("new"), 8);
    ft.bindings = [ft.bindings arrayByAddingObject:@{@"uri": @"____--sentinel--alias--v0--____", @"cert": D("x")}];
    g_regs = @[im, ft];
    FTRegistrationMessage *m = [FTRegistrationMessage new];
    m.userInfo = @{@"info": im}; m.provisionCertificate = D("new"); m.pushToken = D("tok");
    NSDictionary *b = [m messageBody];
    OK([b[@"services"] count] == 2 && [b[@"services"][1][@"users"][0][@"uris"] count] == 1, "placeholder address isn't sent");
    ft.registrationStatus = 7;  // its own refresh starts
    ft.bindings = @[];
    im.pushToken = D("old"); im.environment = @"env"; ft.nextRegistrationDate = nil; g_beat = 0;
    OK([[m messageBody][@"services"] count] == 2, "the list stays as it was");
    NSMutableDictionary *s = [svc(@"com.apple.ess", 0, @"D:1", 0, @"mailto:a@b.c", 0, D("ftc")) mutableCopy];
    NSMutableDictionary *u = [s[@"users"][0] mutableCopy]; u[@"next-hbi"] = @5000; s[@"users"] = @[u];
    [http _processResultData:@{@"status": @0, @"services": @[s, svc(@"com.apple.madrid", 0, @"D:1", 0, @"mailto:a@b.c", 0, D("imc"))]} forMessage:m error:NULL];
    OK([ft.bindings[0][@"cert"] isEqual:D("ftc")] && [ft.pushToken isEqual:D("tok")] && [ft.environment isEqual:@"env"] && g_beat == 1
       && fabs([ft.nextRegistrationDate timeIntervalSinceNow] - 5000) < 5 && fabs([ft.registrationDate timeIntervalSinceNow]) < 5, "the other service gets dates, token and timer too");
    // what the other service gets told
    ft.registrationStatus = 8; AGAIN(m); [m messageBody];
    NSDictionary *mine = svc(@"com.apple.madrid", 0, @"D:1", 0, @"mailto:a@b.c", 0, D("imc"));
    [http _processResultData:@{@"status": @0, @"services": @[svc(@"com.apple.ess", 0, @"D:1", 0, @"mailto:a@b.c", 0, D("x1")), mine]} forMessage:m error:NULL];
    OK(fabs([ft.nextRegistrationDate timeIntervalSinceNow] - 777) < 5, "no interval from apple: iOS 6's own");
    AGAIN(m); [m messageBody]; ft.registrationStatus = 0; ft.bindings = @[];
    [http _processResultData:@{@"status": @0, @"services": @[svc(@"com.apple.ess", 0, @"D:1", 0, @"mailto:a@b.c", 0, D("x2")), mine]} forMessage:m error:NULL];
    OK(!ft.bindings.count, "signed out meanwhile: a late answer doesn't bring it back");
    ft.registrationStatus = 8; ft.bindings = @[@{@"uri": @"mailto:a@b.c", @"cert": D("old")}]; AGAIN(m); [m messageBody]; g_failed = 0;
    [http _processResultData:@{@"status": @0, @"services": @[svc(@"com.apple.ess", 0, @"D:1", 5092, @"mailto:a@b.c", 0, D("x3")), mine]} forMessage:m error:NULL];
    [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:.05]];
    OK(g_failed == 31 && ft.registrationStatus == -1 && [notes(@"no")[@"D:1 0"][0] intValue] == 5092 && m.got[@"identities"], "facetime refused, imessage fine: each gets its own answer");
    note(@"no", @"D:1 0", nil);
    ft.registrationStatus = 8; AGAIN(m); [m messageBody];
    [http _processResultData:@{@"status": @0, @"services": @[svc(@"com.apple.ess", 0, @"D:1", 5034, @"mailto:a@b.c", 0, D("x3")), mine]} forMessage:m error:NULL];
    OK(ft.cert && ft.registrationStatus == 8, "5034 for facetime, no token: left alone");
    ft.authenticationToken = @"t"; AGAIN(m); [m messageBody]; g_went = 0;
    [http _processResultData:@{@"status": @0, @"services": @[svc(@"com.apple.ess", 0, @"D:1", 5034, @"mailto:a@b.c", 0, D("x3")), mine]} forMessage:m error:NULL];
    BOOL gone = !ft.cert;
    [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:2.2]];
    OK(gone && g_went == 1, "5034 for facetime: new certificate right after");
    ft.registrationStatus = 8; AGAIN(m); ft.cert = D("new"); [m messageBody]; g_failed = 0;
    [http _processResultData:@{@"status": @0, @"services": @[svc(@"com.apple.ess", 0, @"D:1", 5092, @"mailto:a@b.c", 0, D("x3")), mine]} forMessage:m error:NULL];
    ft.registrationDate = [NSDate dateWithTimeIntervalSinceNow:1];
    [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:.05]];
    OK(!g_failed && ft.registrationStatus == 8, "registered again before the refusal is dealt with: stays");
    AGAIN(m); ft.cert = D("new"); [m messageBody]; ft.registrationDate = [NSDate dateWithTimeIntervalSinceNow:2]; g_failed = 0;
    [http _processResultData:@{@"status": @0, @"services": @[svc(@"com.apple.ess", 0, @"D:1", 5092, @"mailto:a@b.c", 0, D("x3")), mine]} forMessage:m error:NULL];
    [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:.05]];
    OK(!g_failed && ft.registrationStatus == 8, "registered again before the refusal came: stays");
    answered((id)ft, 5092);
    OK(notes(@"no")[@"D:1 0"] != nil, "refusal written down");
    ft.cert = D("new"); AGAIN(m); [m messageBody];
    [http _processResultData:@{@"status": @0, @"services": @[svc(@"com.apple.ess", 0, @"D:1", 0, @"mailto:a@b.c", 0, D("x4")), mine]} forMessage:m error:NULL];
    OK(!notes(@"no")[@"D:1 0"], "and gone with the next success");
    // both were due: the second request is the same again
    IMDAppleIDSRegistrationCenter *cen = [IMDAppleIDSRegistrationCenter new];
    ft.mails = @[@"a@b.c"]; ft.registrationStatus = 7; g_sent = g_success = 0;
    ft.needsProvisioning = YES; [cen _sendRegistration:ft];
    OK(g_sent == 1 && !g_success, "needs a certificate: sent");
    ft.needsProvisioning = NO; ft.mails = @[@"a@b.c", @"new@b.c"]; [cen _sendRegistration:ft];
    OK(g_sent == 2 && !g_success, "new address: sent");
    ft.mails = @[@"other@b.c"]; [cen _sendRegistration:ft];
    OK(g_sent == 3 && !g_success, "an address taken away: sent");
    ft.mails = @[@"a@b.c"]; g_sent = 2; [cen _sendRegistration:ft];
    OK(g_sent == 2 && g_success == 1 && ft.registrationStatus == 8, "just registered along: not sent again");
    [cen _sendRegistration:ft];
    OK(g_sent == 3, "only once");
    [cen _sendRegistration:im];
    OK(g_sent == 4, "the one that sent isn't held back");
    ft.registrationStatus = 7; AGAIN(m);
    OK([[m messageBody][@"services"] count] == 2, "other service waiting for its refresh: stays in the list");
    ft.registrationStatus = -1; AGAIN(m);
    OK([[m messageBody][@"services"] count] == 1, "other service refused: not listed");
}

// registered before the new way was there
static void testUpgrade(void) {
    IMDAppleRegistrationController *ctl = [IMDAppleRegistrationController new]; IMDAppleIDSRegistrationCenter *cen = [IMDAppleIDSRegistrationCenter new];
    IMDAppleRegistration *im = reg(1, @"D:1", @"a@b.c", D("..Messenger.."), 8), *ft = reg(0, @"D:1", @"a@b.c", D("..FaceTime.."), 8);
    im.authenticationToken = @"t"; g_regs = @[im];
    OK([cen sendRegistration:im] && im.cert, "one service with an old certificate: refreshes as before");
    im.authenticationToken = nil; g_regs = @[im, ft];
    OK([cen sendRegistration:im] && im.cert, "old certificate, no token: refresh as before, nobody gets asked for a password");
    im.authenticationToken = @"t"; g_went = 0;
    OK(![cen sendRegistration:im] && !im.cert && !g_went, "with a token: new certificate first");
    im.cert = D("..Messenger..");
    OK([ctl registerInfo:im] && !im.cert, "the same from the other side");
    im.cert = D("..Messenger.."); im.registrationStatus = 7;
    OK([cen sendRegistration:im] && im.cert, "not in the middle of a sign-in");
}

static void testMixed(void) {
    IMDAppleRegistration *im = reg(1, @"D:2", @"d@e.f", D("..Messenger.."), 8), *ft = reg(0, @"D:1", @"a@b.c", nil, 7);
    g_regs = @[im, ft];
    FTProvisionMessage *p = [FTProvisionMessage new];
    p.userInfo = @{@"info": ft}; p.realm = @"ds-id"; p.csr = D("csr"); p.userID = @"D:1"; p.authenticationInfo = @{}; p.protocolVersion = @"10";
    OK([[p protocolVersion] isEqual:@"10"] && [p messageBody][@"service"] && [p hasRequiredKeys:NULL], "other apple id on the old way: no new certificate");
    im.cert = D("new2"); AGAIN(p);
    OK([[p protocolVersion] isEqual:@"24"], "both new: new certificate");
    im.cert = D("..Messenger.."); AGAIN(p); g_regs = @[ft];
    OK([[p protocolVersion] isEqual:@"24"], "no longer in use: doesn't count");
    FakeSession *s = [FakeSession new]; s.registration = im; g_sessions = @[s, [NSObject new]]; AGAIN(p);
    OK([[p protocolVersion] isEqual:@"10"], "account active but not tracked yet: counts");
    g_sessions = nil;
}

// answers made of nonsense: whatever comes, no crash, and success only with addresses and a certificate
static id junkValue(int depth) {
    static NSArray *words;
    if (!words) words = @[@"status", @"services", @"service", @"users", @"user-id", @"uris", @"uri", @"cert", @"next-hbi", @"alert", @"com.apple.madrid", @"com.apple.ess", @"D:1", @"D:1-1", @"-1", @"", @"mailto:a@b.c", @"5092", @"x"];
    switch (arc4random_uniform(depth > 0 ? 9 : 6)) {
        case 0: return @((int)arc4random_uniform(3) ? 0 : 5000 + (int)arc4random_uniform(100));
        case 1: return @(-1.5); case 2: return [NSDate date]; case 3: return D("c"); case 4: return [NSData data];
        case 5: return words[arc4random_uniform((unsigned)words.count)];
        case 6: { NSMutableArray *a = [NSMutableArray array]; for (int i = arc4random_uniform(4); i > 0; i--) [a addObject:junkValue(depth - 1)]; return a; }
        default: { NSMutableDictionary *d = [NSMutableDictionary dictionary]; for (int i = arc4random_uniform(7); i > 0; i--) d[words[arc4random_uniform((unsigned)words.count)]] = junkValue(depth - 1); return d; }
    }
}
// a good answer with a few things replaced, gets further than pure nonsense
static id spoil(id x, int odds) {
    if (!arc4random_uniform(odds)) return junkValue(2);
    if ([x isKindOfClass:[NSArray class]]) { NSMutableArray *a = [NSMutableArray array]; for (id y in x) [a addObject:spoil(y, odds)]; return a; }
    if ([x isKindOfClass:[NSDictionary class]]) { NSMutableDictionary *d = [NSMutableDictionary dictionary]; for (id k in x) if (arc4random_uniform(odds)) d[k] = spoil(x[k], odds); return d; }
    return x;
}
static void testNonsense(void) {
    FTMessageDelivery_HTTP *http = [FTMessageDelivery_HTTP new];
    NSDictionary *good = @{@"status": @0, @"services": @[svc(@"com.apple.ess", 0, @"D:1", 0, @"mailto:a@b.c", 0, D("f")), svc(@"com.apple.madrid", 0, @"D:1", 0, @"mailto:a@b.c", 0, D("i"))]};
    int bad = 0, fine = 0, n = getenv("IDS_FUZZ") ? atoi(getenv("IDS_FUZZ")) : 3000;
    for (int i = 0; i < n; i++) @autoreleasepool {
        IMDAppleRegistration *im = reg(1, @"D:1", @"a@b.c", D("new"), 7), *ft = reg(0, @"D:1", @"a@b.c", D("new"), 8);
        g_regs = @[im, ft];
        FTIDSMessage *m = i % 3 == 0 ? [FTProvisionMessage new] : i % 3 == 1 ? (id)[FTRegistrationMessage new] : [FTDeregistrationMessage new];
        m.userInfo = @{@"info": im}; m.provisionCertificate = D("new");
        if (i % 3 == 0) { FTProvisionMessage *p = (id)m; p.realm = @"ds-id"; p.URIs = @[@"mailto:a@b.c"]; }
        id a = i % 2 ? junkValue(4) : spoil(good, 12);
        [http _processResultData:a forMessage:m error:NULL];
        NSDictionary *got = m.got;
        if (i % 3 == 1 && got && ![got[@"status"] isKindOfClass:[NSNull class]] && !num(got[@"status"])) {
            fine++;
            if (![got[@"identities"] count] || ![got[@"identities"][0][@"cert"] length]) { if (!bad++) NSLog(@"%@ -> %@", a, got); }
        }
    }
    [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:.05]];
    note(@"no", @"D:1 0", nil); note(@"no", @"D:1 1", nil); note(@"user", @"D:1", nil);
    printf("     %d answers, %d of them taken as a registration\n", n, fine);
    OK(!bad && fine > 0, "nonsense answers: no crash, no false success");
}

@interface FTiMessageIDQuery : FTIDSMessage <NSCopying> @property (copy, getter=uri) NSString *URI; @end  // uri/setURI: like the real one
@implementation FTiMessageIDQuery
- (NSDictionary *)additionalMessageHeaders { return @{@"x-push-token": @"t"}; }
- (id)copyWithZone:(NSZone *)z { FTiMessageIDQuery *c = [[self class] new]; c->_URI = [_URI copy]; return c; }
@end
static FTiMessageIDQuery *g_query;
@interface MessagePeerIDManager : NSObject @end
@implementation MessagePeerIDManager
- (void)_startQueryForURIs:(NSArray *)u fromIdentity:(id)i fromURI:(id)f forSending:(BOOL)s completionBlock:(id)b { g_query = [FTiMessageIDQuery new]; g_query.URI = u[0]; }
@end
static void testSwitch(void) {
    IMDAppleRegistrationController *ctl = [IMDAppleRegistrationController new]; SEL info = @selector(registerInfo:);
    IMP was = (IMP)o_regBody;
    AIFInstallIDS7(NO); OK(!g_on && g_hooked && (IMP)o_regBody == was, "switched off: hooks stay, once");
    IMDAppleRegistration *im = reg(1, @"D:1", @"a@b.c", D("new"), 8); g_regs = @[im];
    FTRegistrationMessage *m = [FTRegistrationMessage new]; m.userInfo = @{@"info": im}; m.provisionCertificate = D("new"); m.protocolVersion = @"10";
    OK([[m messageBody][@"services"] count] == 1 && [[m protocolVersion] isEqual:@"24"], "off, signed in the new way: its refresh stays there");
    IMDAppleRegistration *ft = reg(0, @"D:1", @"a@b.c", nil, 6); g_regs = @[im, ft];
    OK(stopped(ctl, info, ft), "off: facetime with the same apple id stops");
    ft = reg(0, @"D:2", @"d@e.f", nil, 6); g_regs = @[im, ft]; FTProvisionMessage *p = [FTProvisionMessage new];
    p.userInfo = @{@"info": ft}; p.realm = @"ds-id"; p.csr = D("csr"); p.userID = @"D:2"; p.authenticationInfo = @{@"auth-token": @"t"}; p.protocolVersion = @"10";
    OK(passed(ctl, info, ft) && [[p protocolVersion] isEqual:@"24"], "off: another apple id next to it has to go the new way too");
    im = reg(1, @"D:1", @"a@b.c", D("..Messenger.."), 8); g_regs = @[im]; AGAIN(m); m.userInfo = @{@"info": im}; m.provisionCertificate = im.cert;
    OK([m messageBody][@"capabilities"] && [[m protocolVersion] isEqual:@"10"] && im.cert, "off, signed in the old way: old");
    ft = reg(0, @"D:3", @"g@h.i", nil, 6); g_regs = @[ft]; AGAIN(p); p.userInfo = @{@"info": ft}; p.userID = @"D:3";
    OK([[p protocolVersion] isEqual:@"10"], "off, nothing signed in: new sign-ins go the old way");
    AIFInstallIDS7(YES); OK(g_on, "on again");
    OK([notes(@"way")[@"new"] boolValue], "remembered as soon as it's on");
    // the next start with the switch off
    AIFInstallIDS7(NO); g_hooked = NO; g_notes = nil;
    OK([notes(@"way")[@"new"] boolValue], "still there after a restart with it off, so the hooks go in again");
    g_hooked = YES; AIFInstallIDS7(YES); g_regs = @[];
}
static void testCalls(void) {
    IMDAppleRegistration *im = reg(1, @"D:1", @"a@b.c", D("new"), 8), *ft = reg(0, @"D:1", @"a@b.c", D("new"), 8);
    im.bindings = @[@{@"uri": @"mailto:a@b.c", @"cert": D("imc")}]; ft.bindings = @[@{@"uri": @"mailto:a@b.c", @"cert": D("ftc")}, @{@"uri": @"mailto:z@b.c", @"cert": D("ftc")}];
    g_regs = @[im, ft]; FakeSession *s = [FakeSession new]; s.registration = ft; s.callerURI = @"mailto:Z@b.c"; g_sessions = @[s];
    FTIDSMessage *m = [FTIDSMessage new]; NSString *(^u)(void) = ^{ return [m additionalMessageHeadersForOutgoingPush][@"x-id-self-uri"]; };
    OK(!u(), "message without our certificate: nothing added");
    m.IDCertificate = D("ftc"); OK([u() isEqual:@"mailto:z@b.c"] && [[m additionalMessageHeaders][@"x-id-self-uri"] isEqual:@"mailto:z@b.c"], "call message says who it is from");
    m.IDCertificate = D("imc"); OK(!u(), "imessage's certificate: not a call");
    m.IDCertificate = D("ftc"); s.callerURI = @"mailto:old@b.c"; OK([u() isEqual:@"mailto:a@b.c"], "address that isn't registered: the first one");
    g_sessions = @[]; OK([u() isEqual:@"mailto:a@b.c"], "no session: the first one");
    ft.cert = D("..FaceTime.."); OK(!u(), "old way: nothing added");
    ft.cert = D("new"); ft.registrationStatus = -1; OK(!u(), "not registered: nothing added");
    g_regs = @[];
}
static void testLookups(void) {
    MessagePeerIDManager *man = [MessagePeerIDManager new];
    IMDAppleRegistration *im = reg(1, @"D:1", @"a@b.c", D("new"), 8);
    im.bindings = @[@{@"uri": @"mailto:a@b.c"}, @{@"uri": @"mailto:z@b.c"}]; g_regs = @[im];
    NSString *(^ask)(id) = ^NSString *(id from) { [man _startQueryForURIs:@[@"mailto:you@b.c"] fromIdentity:nil fromURI:from forSending:YES completionBlock:nil]; return [g_query additionalMessageHeaders][@"x-id-self-uri"]; };
    OK([ask(@"mailto:z@b.c") isEqual:@"mailto:a@b.c"], "very first lookup: first address");
    OK([ask(@"mailto:z@b.c") isEqual:@"mailto:z@b.c"] && [[g_query additionalMessageHeaders] count] == 2, "lookup says which address asks");
    OK([[[g_query copy] additionalMessageHeaders][@"x-id-self-uri"] isEqual:@"mailto:z@b.c"], "a copy too");
    OK([ask(@"Z@b.c") isEqual:@"mailto:z@b.c"] && [ask(@"e:z@b.c") isEqual:@"mailto:z@b.c"], "other ways to write it");
    OK([ask(nil) isEqual:@"mailto:a@b.c"] && [ask(@"mailto:who@b.c") isEqual:@"mailto:a@b.c"] && [ask(@5) isEqual:@"mailto:a@b.c"], "not known: the first one");
    im.cert = D("..Messenger.."); OK(!ask(@"mailto:z@b.c"), "old way: nothing added");
    im.cert = D("new"); im.registrationStatus = -1; OK(!ask(@"mailto:z@b.c"), "not registered: nothing added");
    g_regs = @[]; OK(!ask(@"mailto:z@b.c"), "no registration");
}

// facetime next to imessage: only when imessage has found somebody with this apple id
static FTiMessageIDQuery *ask(NSString *uri, NSString *from) { g_from = from; FTiMessageIDQuery *q = [FTiMessageIDQuery new]; q.URI = uri; g_from = nil; return q; }
static void look(NSString *uri, int n) { FTiMessageIDQuery *q = [FTiMessageIDQuery new]; q.URI = uri; NSMutableArray *a = [NSMutableArray array]; while (n-- > 0) [a addObject:@{}]; AIFIDSFound(q, @{@"status": @0, @"identities": a}); }
static void forget(NSString *p) { note(@"good", p, nil); }
static void testProven(void) {
    IMDAppleRegistrationController *ctl = [IMDAppleRegistrationController new]; IMDAppleIDSRegistrationCenter *cen = [IMDAppleIDSRegistrationCenter new];
    SEL info = @selector(registerInfo:), send = @selector(sendRegistration:); g_coming = nil;
    IMDAppleRegistration *im = reg(1, @"D:77", @"a@b.c", D("..Messenger.."), 8), *ft = reg(0, @"D:77", @"a@b.c", nil, 6); g_regs = @[im, ft];
    forget(@"D:77");
    OK(stopped(ctl, info, ft) && im.registrationStatus == 8 && im.bindings.count, "imessage never found anybody: facetime stops, imessage stays");
    ft = reg(0, @"D:77", @"a@b.c", D("new"), 7); ft.bindings = nil; g_regs = @[im, ft];
    OK(stopped(cen, send, ft), "also right before registering");
    ft.registrationStatus = 7; g_sent = g_failed = 0; [cen _sendRegistration:ft]; OK(!g_sent && g_failed == 31, "also when it waited in the queue");
    look(@"mailto:x@y.z", 0); ft = reg(0, @"D:77", @"a@b.c", nil, 6); g_regs = @[im, ft]; OK(stopped(ctl, info, ft), "nobody found: still stops");
    look(@"mailto:A@B.C", 3); OK(stopped(ctl, info, reg(0, @"D:77", @"a@b.c", nil, 6)), "only found ourselves: still stops");
    look(nil, 3); OK(stopped(ctl, info, reg(0, @"D:77", @"a@b.c", nil, 6)), "lookup without an address says nothing");
    look(@"mailto:x@y.z", 2); ft = reg(0, @"D:77", @"a@b.c", nil, 6); g_regs = @[im, ft]; OK(passed(ctl, info, ft), "found somebody: facetime may");
    note(@"good", @"D:77", @((double)time(NULL) - 86401)); OK(stopped(ctl, info, ft), "that was more than a day ago: stops");
    note(@"good", @"D:77", @((double)time(NULL) + 9999)); ft = reg(0, @"D:77", @"a@b.c", nil, 6); OK(stopped(ctl, info, ft), "clock was changed: stops");
    look(@"tel:+1555", 1); ft = reg(0, @"D:77", @"a@b.c", nil, 6); g_regs = @[im, ft]; OK(passed(ctl, info, ft), "and the next lookup puts that right");
    forget(@"D:77"); ft = reg(0, @"D:78", @"d@e.f", nil, 6); g_regs = @[im, ft]; OK(!unproven((id)ft), "another apple id: not our business");
    ft = reg(0, @"D:77", @"a@b.c", nil, 6); g_regs = @[ft]; OK(passed(ctl, info, ft), "no imessage that could get lost: facetime may");
    ft = reg(0, @"D:77", @"a@b.c", D("new"), 8); g_regs = @[im, ft]; OK(!unproven((id)ft), "facetime is in already: a refresh isn't stopped");
    OK(!unproven((id)im), "imessage is never stopped");
    // a phone number next to the apple id: only counts when we know that the apple id asked
    IMDAppleRegistration *ph = reg(1, @"P:+1", @"1", D("x"), 8); g_regs = @[ph, im]; look(@"mailto:x@y.z", 2); OK(!notes(@"good")[@"D:77"], "could have been the phone number: doesn't count");
    FTiMessageIDQuery *q = ask(@"mailto:x@y.z", @"p:+1555"); AIFIDSFound(q, @{@"status": @0, @"identities": @[@{}, @{}]}); OK(!notes(@"good")[@"D:77"], "it was the phone number: doesn't count");
    q = ask(@"mailto:x@y.z", @"e:a@b.c"); AIFIDSFound(q, @{@"status": @0, @"identities": @[@{}, @{}]}); OK(notes(@"good")[@"D:77"], "it was the apple id: counts");
    forget(@"D:77"); g_regs = @[im]; q = [FTiMessageIDQuery new]; q.URI = @"mailto:x@y.z";
    AIFIDSFound(q, @{@"status": @5003, @"identities": @[@{}]}); OK(!notes(@"good")[@"D:77"], "an error with a list: doesn't count");
    AIFIDSFound(q, (id)@"x"); AIFIDSFound(q, nil); AIFIDSFound(q, @{@"identities": @"x"}); OK(!notes(@"good")[@"D:77"], "nonsense: doesn't count, no crash");
    IMDAppleRegistration *two = reg(1, @"D:78", @"d@e.f", D("x"), 8); g_regs = @[im, two]; q = ask(@"mailto:x@y.z", nil); AIFIDSFound(q, @{@"status": @0, @"identities": @[@{}]});
    OK(!notes(@"good")[@"D:77"] && !notes(@"good")[@"D:78"], "two apple ids, asker unknown: nobody gets it");
    q = ask(@"mailto:x@y.z", @"e:d@e.f"); AIFIDSFound(q, @{@"status": @0, @"identities": @[@{}]});
    OK(!notes(@"good")[@"D:77"] && notes(@"good")[@"D:78"], "two apple ids: the one that asked");
    g_regs = @[im]; q = ask(@"mailto:x@y.z", @"e:gone@e.f"); AIFIDSFound(q, @{@"status": @0, @"identities": @[@{}]});
    OK(!notes(@"good")[@"D:77"], "late answer for an apple id that is gone: doesn't count");
    dispatch_semaphore_t s = dispatch_semaphore_create(0);
    dispatch_async(dispatch_get_global_queue(0, 0), ^{ look(@"mailto:x@y.z", 1); dispatch_semaphore_signal(s); }); dispatch_semaphore_wait(s, DISPATCH_TIME_FOREVER);
    BOOL early = notes(@"good")[@"D:77"] != nil; [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:.05]];
    OK(!early && notes(@"good")[@"D:77"], "answer on another thread: looked at on the main one");
    answered((id)im, 5092); OK(!notes(@"good")[@"D:77"], "a 5092 wipes it"); note(@"no", @"D:77 1", nil);
    look(@"mailto:x@y.z", 1); OK(passed(ctl, info, im) && notes(@"good")[@"D:77"], "imessage refreshes: still good"); g_coming = nil;
    IMDAppleRegistration *again = reg(1, @"D:77", @"a@b.c", nil, 6); g_regs = @[again];
    OK(passed(ctl, info, again) && !notes(@"good")[@"D:77"], "imessage signs in again: has to show it again");
    ft = reg(0, @"D:77", @"a@b.c", nil, 6); OK(stopped(ctl, info, ft), "both sign in at once: facetime waits for imessage"); g_coming = nil;
    IMDAppleRegistration *hull = reg(1, @"D:77", @"a@b.c", nil, 8); hull.bindings = @[@{@"uri": @"sentinel"}]; ft = reg(0, @"D:77", @"a@b.c", nil, 6); g_regs = @[hull, ft];
    OK(passed(ctl, info, ft), "imessage without a real address: nothing to lose");
    forget(@"D:77"); g_regs = @[im]; im.registrationDate = [NSDate date]; q = ask(@"mailto:x@y.z", nil); im.registrationDate = [NSDate dateWithTimeIntervalSinceNow:5];
    AIFIDSFound(q, @{@"status": @0, @"identities": @[@{}]}); OK(!notes(@"good")[@"D:77"], "registered again since it asked: a late answer doesn't count");
    forget(@"D:78"); g_regs = @[im, two]; q = ask(@"mailto:x@y.z", @"e:a@b.c"); g_regs = @[two]; AIFIDSFound(q, @{@"status": @0, @"identities": @[@{}]}); OK(!notes(@"good")[@"D:78"] && !notes(@"good")[@"D:77"], "late answer, only another apple id is left: nobody gets it"); g_regs = @[im];
    q = ask(@"mailto:x@y.z", nil); AIFIDSFound(q, @{@"status": @"x", @"identities": @[@{}]}); OK(!notes(@"good")[@"D:77"], "odd status: doesn't count");
    look(@"mailto:x@y.z", 1); OK(notes(@"good")[@"D:77"], "asked after that: counts");
    look(@"mailto:n@y.z", 0); look(@"mailto:n@y.z", 0); OK(notes(@"good")[@"D:77"], "two people without imessage: still good");
    look(@"mailto:x@y.z", 1); look(@"mailto:n@y.z", 0); look(@"mailto:n@y.z", 0); OK(notes(@"good")[@"D:77"], "somebody in between: counts from the start");
    look(@"mailto:n@y.z", 0); OK(!notes(@"good")[@"D:77"], "nobody three times in a row: not good any more");
    q = [FTiMessageIDQuery new]; q.URI = @"mailto:x@y.z"; q = [q copy]; AIFIDSFound(q, @{@"status": @0, @"identities": @[@{}]}); OK(notes(@"good")[@"D:77"], "iOS copies the lookup: still known");
    forget(@"D:77"); q.URI = @"mailto:x@y.z"; AIFIDSFound(q, @{@"identities": @[@{}]}); OK(!notes(@"good")[@"D:77"], "answer without a status: doesn't count");
    hull = reg(0, @"D:77", @"a@b.c", D("new"), 7); hull.bindings = @[@{@"uri": @"sentinel"}]; g_regs = @[im, hull];
    OK(stopped(cen, send, hull), "facetime with only the placeholder is a new sign-in: stops");
    hull = reg(1, @"D:77", @"a@b.c", D("new"), 8); hull.bindings = @[@{@"uri": @"sentinel"}]; ft = reg(0, @"D:77", @"a@b.c", D("new"), 8); g_regs = @[hull, ft]; OK(!others((id)ft).count, "imessage with only the placeholder isn't sent along");
    forget(@"D:77"); forget(@"D:78"); g_regs = @[];
}

int main(void) { @autoreleasepool {
    g_file = [NSTemporaryDirectory() stringByAppendingPathComponent:@"aif-ids-test.plist"];
    [[NSFileManager defaultManager] removeItemAtPath:g_file error:NULL];
    AIFInstallIDSGuard(YES);
    testGuard();
    AIFInstallIDS7(NO);
    OK(!g_hooked && !o_regBody, "switch never on: no hook goes in");
    AIFInstallIDS7(YES);
    OK(g_on && g_hooked, "hooks in");
    FTMessageDelivery_HTTP *http = [FTMessageDelivery_HTTP new];
    IMDAppleRegistration *im = reg(1, @"D:1", @"a@b.c", D("new"), 7), *ft = reg(0, @"D:1", @"a@b.c", D("..FaceTime.."), 8);
    g_regs = @[im, ft];

    FTProvisionMessage *p = [FTProvisionMessage new];
    p.userInfo = @{@"info": im}; p.realm = @"ds-id"; p.csr = D("csr"); p.userID = @"D:1"; p.authenticationInfo = @{@"auth-token": @"t"}; p.URIs = @[@"mailto:a@b.c"]; p.protocolVersion = @"10";
    OK([[p messageBody] isEqual:(@{@"csr": D("csr"), @"realm-user-id": @"D:1", @"authentication-data": @{@"auth-token": @"t"}})], "certificate request in iOS 7 form");
    OK([[p protocolVersion] isEqual:@"24"], "protocol 24");
    OK([p hasRequiredKeys:NULL], "iOS 6 lets the certificate request out");
    [http _informDelegateAboutMessage:p error:nil result:nil resultCode:404];
    OK(g_informed == 404, "result code passed on");
    [http _processResultData:@{@"status": @0, @"cert": D("new")} forMessage:p error:NULL];
    OK([p.got[@"identities"][0][@"uri"] isEqual:@"mailto:a@b.c"] && [p.got[@"cert"] isEqual:D("new")], "certificate answer has the addresses iOS 6 wants");
    [http _processResultData:@{@"status": @5012} forMessage:p error:NULL];
    OK([p.got[@"status"] intValue] == 5012 && !p.got[@"identities"], "refused certificate stays refused");
    p.realm = @"phone-number"; AGAIN(p);
    OK([[p messageBody][@"service"] isEqual:@"Messenger"] && [[p protocolVersion] isEqual:@"10"] && [p hasRequiredKeys:NULL], "phone number: old way");

    FTRegistrationMessage *m = [FTRegistrationMessage new];
    m.userInfo = @{@"info": im}; m.provisionCertificate = D("new"); m.protocolVersion = @"10";
    NSDictionary *b = [m messageBody];
    OK([b[@"services"] count] == 2 && !b[@"capabilities"] && !b[@"client-data"] && b[@"validation-data"] && b[@"language"], "both services in one request");
    OK([m hasRequiredKeys:NULL], "iOS 6 lets the registration out");
    NSDictionary *s0 = b[@"services"][0], *s1 = b[@"services"][1];
    OK([s0[@"service"] isEqual:@"com.apple.madrid"] && [s0[@"users"][0][@"client-data"][@"public-message-identity-key"] isEqual:D("pub")], "imessage with its key");
    OK([s1[@"service"] isEqual:@"com.apple.ess"] && [s1[@"capabilities"][0][@"version"] intValue] == 21 && !s1[@"users"][0][@"client-data"], "facetime version 21, no key");
    OK([NSPropertyListSerialization propertyList:b isValidForFormat:NSPropertyListBinaryFormat_v1_0], "valid plist");
    NSMutableDictionary *h = [NSMutableDictionary dictionary];
    [http _signMessage:m useDataSignatures:NO body:nil queryString:nil intoDictionary:h];
    OK([h[@"x-auth-cert-0"] isEqual:D("new")] && h[@"x-auth-sig-0"] && h[@"x-auth-nonce-0"] && [h[@"x-auth-user-id-0"] isEqual:@"D:1"] && h[@"x-push-sig"] && !h[@"x-pr-cert"] && !h[@"x-auth-cert-1"], "headers, one apple id");

    [http _processResultData:@{@"status": @0, @"services": @[svc(@"com.apple.ess", 0, @"D:1", 0, @"mailto:a@b.c", 0, D("ftc")), svc(@"com.apple.madrid", 0, @"D:1", 0, @"mailto:a@b.c", 0, D("imc"))]} forMessage:m error:NULL];
    OK([m.got[@"identities"][0][@"cert"] isEqual:D("imc")] && [m.got[@"status"] intValue] == 0, "imessage gets its certificate");
    OK([ft.bindings[0][@"cert"] isEqual:D("ftc")] && ft.saved == 1, "facetime gets its new one, saved");
    OK([ft.cert isEqual:D("new")], "and the shared certificate, so its next refresh goes the new way");
    [http _processResultData:@{@"status": @0, @"services": @[svc(@"com.apple.madrid", 0, @"D:1", 5092, @"mailto:a@b.c", 0, D("x"))]} forMessage:m error:NULL];
    OK([m.got[@"status"] intValue] == 5092 && !m.got[@"identities"] && ft.saved == 1, "refused user is an error, facetime kept");
    [http _processResultData:@{@"status": @5092} forMessage:m error:NULL];
    OK([m.got[@"status"] intValue] == 5092, "refused as a whole");
    [http _processResultData:@{@"status": @0, @"services": @[svc(@"com.apple.madrid", 0, @"D:1", 0, @"mailto:a@b.c", 6001, D("x"))]} forMessage:m error:NULL];
    OK([m.got[@"status"] intValue] != 0, "no address accepted is no success");
    OK([http _processResultData:nil forMessage:m error:NULL] == nil, "empty answer");

    ft.profileID = @"D:2"; ft.cert = D("..FaceTime.."); AGAIN(m);
    OK([m messageBody][@"capabilities"] && [[m protocolVersion] isEqual:@"10"], "other apple id with an old certificate: old way, or apple drops it");
    ft.cert = D("new2"); AGAIN(m);
    h = [NSMutableDictionary dictionary];
    [http _signMessage:m useDataSignatures:NO body:nil queryString:nil intoDictionary:h];
    OK([[m messageBody][@"services"] count] == 2 && [h[@"x-auth-cert-1"] isEqual:D("new2")] && [h[@"x-auth-user-id-1"] isEqual:@"D:2"] && [m.provisionCertificate isEqual:D("new")], "two apple ids, two certificates");
    m.provisionCertificate = D("..Messenger.."); AGAIN(m);
    OK([m messageBody][@"capabilities"] && [[m protocolVersion] isEqual:@"10"] && [m hasRequiredKeys:NULL], "old certificate: old way");
    testGuardModern();
    testSignOut();
    testMixed();
    testCodes();
    testUser();
    testFrozen();
    testUpgrade();
    testPause();
    testNonsense();
    testSwitch();
    testCalls();
    testLookups();
    testProven();
    [[NSFileManager defaultManager] removeItemAtPath:g_file error:NULL];
    printf("%d/%d ids7\n", checks - fails, checks);
    return fails != 0;
} }
