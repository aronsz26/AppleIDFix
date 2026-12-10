// Copyright (c) 2026 aronsz26 / Classic Project. All rights reserved.
// Source available, see LICENSE: read only, no copying or changing without permission.
#import <UIKit/UIKit.h>
#include <spawn.h>
#include <sys/wait.h>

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
@end

@interface AIFRootListController : PSListController <UIAlertViewDelegate>
@end

enum { kAskRepair = 1, kAskDeactivate };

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

@implementation AIFRootListController {
    NSString *_push;
    NSDictionary *_status;
    BOOL _statusLoading;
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
            else if ([i isEqualToString:@"pushRepair"] && ![_push isEqualToString:@"broken"])
                [m removeObject:sp];
            else if ([i isEqualToString:@"pushReconnect"] && ![_push isEqualToString:@"ok"])
                [m removeObject:sp];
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

- (void)reconnectPush:(id)spec {
    NSString *err = nil;
    int r = aifPush(@[@"reconnect"], NULL, &err);
    [self ask:(r == 0 ? @"Reconnected" : @"Didn't work")
        message:(r == 0 ? @"Apple Push and iMessage were restarted. Give it a minute, then send yourself a message to check."
                        : (err.length ? err : [NSString stringWithFormat:@"The helper failed (%d).", r]))
             ok:nil
            tag:0];
}

- (void)repairPush:(id)spec {
    [self ask:@"Repair Apple Push?"
        message:@"This activates your iPhone again, like after a restore.\n\n"
                @"1. AppleIDFix saves your activation files.\n"
                @"2. It deactivates the iPhone. This doesn't erase it.\n"
                @"3. iOS activates it again over the internet within a few seconds. The home screen restarts, "
                @"just unlock the iPhone again.\n\n"
                @"If Apple doesn't activate it (no internet, a carrier-locked iPhone without its SIM, or an iPhone "
                @"locked to an Apple ID), the activation screen stays until Apple activates it or the saved files are put back."
             ok:@"Continue"
            tag:kAskRepair];
}

- (void)alertView:(UIAlertView *)a clickedButtonAtIndex:(NSInteger)i {
    if (i == a.cancelButtonIndex) return;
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
