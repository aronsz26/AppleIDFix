// Copyright (c) 2026 aronsz26 / Classic Project. All rights reserved.
// Source available, see LICENSE: read only, no copying or changing without permission.
// anisette from a real mac (AOSKit), served like anisette-v3-server's GET /
// build: ./build.sh   run: ./mac-anisette [--listen 127.0.0.1] [--port 6970] [--once]
// --once prints one set (values shortened) and exits, nothing is served
#import <Foundation/Foundation.h>
#include <arpa/inet.h>
#include <dlfcn.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <unistd.h>
#import <CommonCrypto/CommonDigest.h>

@interface AOSUtilities : NSObject
+ (NSDictionary *)retrieveOTPHeadersForDSID:(NSString *)dsid;
+ (NSString *)machineUDID;
+ (NSString *)machineSerialNumber;
@end

static NSString *sysctlStr(const char *name) {
    char buf[256] = {0};
    size_t n = sizeof buf;
    if (sysctlbyname(name, buf, &n, NULL, 0)) return @"";
    return [NSString stringWithUTF8String:buf];
}

static NSString *localUser(NSString *udid) {
    // stable per mac + user, apple's exact derivation is unknown
    NSData *d = [[udid stringByAppendingString:NSUserName()] dataUsingEncoding:NSUTF8StringEncoding];
    unsigned char h[32];
    CC_SHA256(d.bytes, (CC_LONG)d.length, h);
    NSMutableString *s = [NSMutableString string];
    for (int i = 0; i < 32; i++) [s appendFormat:@"%02X", h[i]];
    return s;
}

static NSDictionary *anisette(BOOL withSerial) {
    Class aos = NSClassFromString(@"AOSUtilities");
    NSDictionary *otp = [aos retrieveOTPHeadersForDSID:(getenv("AN_DSID") ? @(getenv("AN_DSID")) : @"-2")];
    NSString *md = otp[@"X-Apple-MD"], *mdm = otp[@"X-Apple-MD-M"];
    if (!md || !mdm) return nil;
    NSString *udid = [[aos machineUDID] uppercaseString] ?: @"";
    NSOperatingSystemVersion v = [NSProcessInfo processInfo].operatingSystemVersion;
    NSString *ci = [NSString stringWithFormat:@"<%@> <macOS;%ld.%ld;%@> <com.apple.AuthKit/1 (com.apple.akd/1.0)>",
                    sysctlStr("hw.model"), (long)v.majorVersion, (long)v.minorVersion, sysctlStr("kern.osversion")];
    NSDateFormatter *f = [NSDateFormatter new];
    f.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
    f.timeZone = [NSTimeZone timeZoneWithAbbreviation:@"UTC"];
    f.dateFormat = @"yyyy-MM-dd'T'HH:mm:ss'Z'";
    return @{
        @"X-Apple-I-MD": md,
        @"X-Apple-I-MD-M": mdm,
        @"X-Apple-I-MD-RINFO": @"17106176",
        @"X-Apple-I-MD-LU": localUser(udid),
        @"X-Apple-I-SRL-NO": withSerial ? ([aos machineSerialNumber] ?: @"0") : @"0",
        @"X-Apple-I-Client-Time": [f stringFromDate:[NSDate date]],
        @"X-Apple-I-TimeZone": [NSTimeZone localTimeZone].abbreviation ?: @"UTC",
        @"X-Apple-Locale": [NSLocale currentLocale].localeIdentifier ?: @"en_US",
        @"X-Mme-Device-Id": udid,
        @"X-MMe-Client-Info": ci,
    };
}

int main(int argc, char **argv) {
    @autoreleasepool {
        const char *host = "127.0.0.1";
        int port = 6970, once = 0, serial = 0;
        for (int i = 1; i < argc; i++) {
            if (!strcmp(argv[i], "--listen") && i + 1 < argc) host = argv[++i];
            else if (!strcmp(argv[i], "--port") && i + 1 < argc) port = atoi(argv[++i]);
            else if (!strcmp(argv[i], "--once")) once = 1;
            else if (!strcmp(argv[i], "--serial")) serial = 1;
        }
        if (!dlopen("/System/Library/PrivateFrameworks/AOSKit.framework/AOSKit", RTLD_NOW)) {
            fprintf(stderr, "no AOSKit\n");
            return 1;
        }
        if (once) {
            NSDictionary *a = anisette(serial);
            if (!a) { fprintf(stderr, "no otp headers\n"); return 1; }
            for (NSString *k in [a.allKeys sortedArrayUsingSelector:@selector(compare:)]) {
                NSString *v = a[k];
                if ([k hasPrefix:@"X-Apple-I-MD"] || [k isEqual:@"X-Mme-Device-Id"])
                    v = [NSString stringWithFormat:@"%@… (%lu chars)", [v substringToIndex:MIN(6, v.length)], (unsigned long)v.length];
                printf("%s: %s\n", k.UTF8String, v.UTF8String);
            }
            return 0;
        }
        int s = socket(AF_INET, SOCK_STREAM, 0), one = 1;
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port)};
        inet_pton(AF_INET, host, &a.sin_addr);
        if (bind(s, (struct sockaddr *)&a, sizeof a)) { perror("bind"); return 1; }
        if (listen(s, 8)) { perror("listen"); return 1; }
        fprintf(stderr, "mac-anisette on %s:%d\n", host, port);
        for (;;) {
            int c = accept(s, NULL, NULL);
            if (c < 0) continue;
            char req[2048];
            ssize_t n = read(c, req, sizeof req - 1);
            if (n > 0) {
                @autoreleasepool {
                    NSDictionary *an = anisette(serial);
                    NSData *body = an ? [NSJSONSerialization dataWithJSONObject:an options:0 error:nil]
                                      : [@"{\"error\":\"no otp\"}" dataUsingEncoding:NSUTF8StringEncoding];
                    NSString *hdr = [NSString stringWithFormat:@"HTTP/1.1 %@\r\nContent-Type: application/json\r\n"
                                                               "Content-Length: %lu\r\nConnection: close\r\n\r\n",
                                                               an ? @"200 OK" : @"500 Internal Server Error", (unsigned long)body.length];
                    write(c, hdr.UTF8String, strlen(hdr.UTF8String));
                    write(c, body.bytes, body.length);
                }
            }
            close(c);
        }
    }
}
