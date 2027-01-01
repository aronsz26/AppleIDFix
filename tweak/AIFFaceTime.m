// Copyright (c) 2026 aronsz26 / Classic Project. All rights reserved.
// Source available, see LICENSE: read only, no copying or changing without permission.
// FaceTime calls (imavagent, mediaserverd): when a call connects, iOS 6 checks the other side's device certificate against
// "Apple iPhone Device CA" and the CA above it, both built into SimpleKeyExchange. they ran out in 2014 and 2022,
// so the check never says yes.
// only for that check: accept the other side if its certificate is really signed by that same apple CA and is not
// out of date itself. every other certificate check in there stays as it is.
#import <Security/Security.h>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <mach-o/getsect.h>
#include <mach/mach.h>
#include <libkern/OSCacheControl.h>
#include <objc/runtime.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <mbedtls/x509_crt.h>
#import "AIFCore.h"
#include "DeviceCA.h"
#include "AIFSipFit.h"

extern void MSHookFunction(void *symbol, void *replace, void **result);
extern void MSHookMessageEx(Class c, SEL s, IMP replace, IMP *result);

// only the CA's own end date is forgiven
static int ft_verify(void *ctx, mbedtls_x509_crt *crt, int depth, uint32_t *flags) {
    if (depth > 0) *flags &= ~(uint32_t)MBEDTLS_X509_BADCERT_EXPIRED;
    return 0;
}

BOOL AIFPeerCertOK(const uint8_t *der, size_t len, char *why, size_t n) {
    // apple's device certificates: rsa 1024 and up, sha-1 or sha-256
    static const mbedtls_x509_crt_profile prof = {
        MBEDTLS_X509_ID_FLAG(MBEDTLS_MD_SHA1) | MBEDTLS_X509_ID_FLAG(MBEDTLS_MD_SHA256), 0xFFFFFFF, 0xFFFFFFF, 1024};
    mbedtls_x509_crt leaf, ca;
    mbedtls_x509_crt_init(&leaf);
    mbedtls_x509_crt_init(&ca);
    uint32_t flags = 0;
    int r = mbedtls_x509_crt_parse_der(&leaf, der, len);
    if (r) snprintf(why, n, "unreadable (-0x%x)", (unsigned)-r);
    else if ((r = mbedtls_x509_crt_parse_der(&ca, aif_device_ca, sizeof aif_device_ca))) snprintf(why, n, "ca unreadable (-0x%x)", (unsigned)-r);
    else {
        r = mbedtls_x509_crt_verify_with_profile(&leaf, &ca, NULL, &prof, NULL, &flags, ft_verify, NULL);
        // the issuer is one of apple's CA names, nothing personal
        char is[160] = "";
        mbedtls_x509_dn_gets(is, sizeof is, &leaf.issuer);
        if (r) snprintf(why, n, "flags 0x%x, issuer %s", (unsigned)flags, is);
        else snprintf(why, n, "signed by apple's device ca");
    }
    mbedtls_x509_crt_free(&leaf);
    mbedtls_x509_crt_free(&ca);
    return r == 0;
}

static OSStatus (*o_eval)(SecTrustRef, SecTrustResultType *);
static OSStatus h_eval(SecTrustRef t, SecTrustResultType *res) {
    void *from = __builtin_return_address(0);
    OSStatus s = o_eval(t, res);
    Dl_info di;
    if (!dladdr(from, &di) || !di.dli_fname || !strstr(di.dli_fname, "/SimpleKeyExchange")) return s;
    if (s || !t || !res || *res == kSecTrustResultProceed || *res == kSecTrustResultUnspecified) {
        AIFLog(@"facetime: peer certificate, ios says %d (error %d), left alone", res ? (int)*res : -1, (int)s);
        return s;
    }
    @autoreleasepool {
        SecCertificateRef c = SecTrustGetCertificateCount(t) > 0 ? SecTrustGetCertificateAtIndex(t, 0) : NULL;
        CFDataRef d = c ? SecCertificateCopyData(c) : NULL;
        char why[240] = "no certificate";
        BOOL ok = d && AIFPeerCertOK(CFDataGetBytePtr(d), (size_t)CFDataGetLength(d), why, sizeof why);
        AIFLog(@"facetime: peer certificate, ios says %d -> %s (%s)", (int)*res, ok ? "ok" : "refused", why);
        if (d) CFRelease(d);
        if (ok) *res = kSecTrustResultUnspecified;
    }
    return s;
}

#define VC_DIR "/var/mobile/Library/Caches/com.apple.VideoConference"

// iOS 6 has its own call log (ViceroyTrace), switched off. testing only: on when the file aif-log-on is there (mediaserverd
// can't read our settings). it holds addresses and numbers of the people in the call, never send it anywhere as it is
static void ft_callLog(void) {
    if (access(VC_DIR "/aif-log-on", F_OK)) return;
    static char path[160];
    snprintf(path, sizeof path, VC_DIR "/aif-call-%s.log", [NSProcessInfo processInfo].processName.UTF8String);
    int fd = open(path, O_CREAT | O_WRONLY | O_APPEND, 0600);
    if (fd >= 0) close(fd);
    // every VRTraceReset (iOS does one when a call client connects) reads file and level from here again
    setenv("VRTraceLogToFile", path, 1);
    setenv("VRTraceErrorLogLevel", "DEBUG", 1);
    void *h = dlopen("/System/Library/PrivateFrameworks/GameKitServices.framework/Frameworks/ViceroyTrace.framework/ViceroyTrace", RTLD_LAZY);
    void (*reset)(void) = h ? (void (*)(void))dlsym(h, "VRTraceReset") : NULL;
    if (reset) reset();
    AIFLog(@"facetime: call log %s", fd >= 0 && reset ? "on" : "not available");
}

// calls with iOS 17 and later, see AIFSipFit.c: tell them that we can read compressed messages, and unpack those
static volatile int g_newPeer;  // the other side sent something compressed, iOS 6 never does

static void (*o_pass)(void *, char *, int, void *, void *);
static void h_pass(void *ctx, char *msg, int len, void *from, void *name) {
    size_t n = 0;
    char *m = len > 0 ? AIFInflateSip(msg, (size_t)len, &n) : NULL;
    if (!m) { o_pass(ctx, msg, len, from, name); return; }
    g_newPeer = 1;
    AIFLog(@"facetime: unpacked a message, %d -> %lu bytes", len, (unsigned long)n);
    o_pass(ctx, m, (int)n, from, name);
    free(m);
}

// only the copy that goes to the other side is changed, iOS 6 keeps its own as it was
static NSData *(*o_data)(id, SEL, id, int *, NSError *__autoreleasing *);
static NSData *h_data(id self, SEL s, id who, int *call, NSError *__autoreleasing *err) {
    g_newPeer = 0;  // a new call starts with this
    NSData *d = o_data(self, s, who, call, err);
    if (![d isKindOfClass:[NSData class]]) return d;
    NSMutableData *m = [d mutableCopy];
    int n = AIFMarkConnectionData(m.mutableBytes, m.length);
    AIFLog(@"facetime: connection data, %lu bytes, %d candidates marked", (unsigned long)m.length, n);
    return n > 0 ? m : d;
}

// iOS 27.0.1 (fixed in 27.2) measures what we send with strlen and throws our keys away at the first zero byte ("CONTENT-LENGTH
// incorrect"). so they go out compressed, in a way that has no zero byte
static ssize_t (*o_sendmsg)(int, const struct msghdr *, int);
static ssize_t h_sendmsg(int fd, const struct msghdr *h, int flags) {
    if (!g_newPeer || !h || h->msg_iovlen < 1 || h->msg_iovlen > 4) return o_sendmsg(fd, h, flags);
    size_t n = 0;
    for (int i = 0; i < h->msg_iovlen; i++) n += h->msg_iov[i].iov_len;
    uint8_t b[2048];
    if (n < 200 || n > sizeof b) return o_sendmsg(fd, h, flags);
    n = 0;
    for (int i = 0; i < h->msg_iovlen; i++) {
        memcpy(b + n, h->msg_iov[i].iov_base, h->msg_iov[i].iov_len);
        n += h->msg_iov[i].iov_len;
    }
    size_t on = 0;
    uint8_t *o = AIFPackKeys(b, n, &on);
    if (!o) return o_sendmsg(fd, h, flags);
    struct msghdr m = *h;
    struct iovec v = {o, on};
    m.msg_iov = &v;
    m.msg_iovlen = 1;
    ssize_t r = o_sendmsg(fd, &m, flags);
    int e = errno;
    AIFLog(@"facetime: keys sent without zero bytes, %lu -> %lu bytes%s", (unsigned long)n, (unsigned long)on, r < 0 ? ", failed" : "");
    free(o);
    errno = e;
    return r < 0 ? r : (ssize_t)n;
}

// pictures from the back camera arrive on newer devices, but they put them in a second layer that today's FaceTime never shows,
// so the last front picture stays. we say "front camera" for all of them. sideways they turn front and back pictures differently
// (by 180 degrees), so there the picture is turned before it goes out
typedef struct { int64_t v; int32_t s; uint32_t f; int64_t e; } FTTime;  // CMTime
static BOOL (*o_frame)(id, SEL, void *, FTTime, unsigned char);
static BOOL h_frame(id self, SEL s, void *pic, FTTime t, unsigned char bits) {
    // bits: 0-1 orientation (2 and 3 are sideways), 2 = just switching, 3 = back camera
    if (!g_newPeer || !(bits & 8)) return o_frame(self, s, pic, t, bits);
    static int (*lock)(void *, uint64_t), (*unlock)(void *, uint64_t);
    static size_t (*planes)(void *), (*pw)(void *, size_t), (*ph)(void *, size_t), (*pst)(void *, size_t), (*fw)(void *), (*fh)(void *), (*fst)(void *);
    static void *(*pb)(void *, size_t), *(*fb)(void *);
    static uint32_t (*fmt)(void *);
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        lock = dlsym(RTLD_DEFAULT, "CVPixelBufferLockBaseAddress");
        unlock = dlsym(RTLD_DEFAULT, "CVPixelBufferUnlockBaseAddress");
        planes = dlsym(RTLD_DEFAULT, "CVPixelBufferGetPlaneCount");
        pw = dlsym(RTLD_DEFAULT, "CVPixelBufferGetWidthOfPlane");
        ph = dlsym(RTLD_DEFAULT, "CVPixelBufferGetHeightOfPlane");
        pst = dlsym(RTLD_DEFAULT, "CVPixelBufferGetBytesPerRowOfPlane");
        pb = dlsym(RTLD_DEFAULT, "CVPixelBufferGetBaseAddressOfPlane");
        fw = dlsym(RTLD_DEFAULT, "CVPixelBufferGetWidth");
        fh = dlsym(RTLD_DEFAULT, "CVPixelBufferGetHeight");
        fst = dlsym(RTLD_DEFAULT, "CVPixelBufferGetBytesPerRow");
        fb = dlsym(RTLD_DEFAULT, "CVPixelBufferGetBaseAddress");
        fmt = dlsym(RTLD_DEFAULT, "CVPixelBufferGetPixelFormatType");
    });
    BOOL all = lock && unlock && planes && pw && ph && pst && pb && fw && fh && fst && fb && fmt;
    BOOL turned = NO;
    if ((bits & 2) && pic && all && !lock(pic, 0)) {
        if (planes(pic) == 2) {  // y, then u and v together
            AIFTurnPlane(pb(pic, 0), pw(pic, 0), ph(pic, 0), pst(pic, 0), 1);
            AIFTurnPlane(pb(pic, 1), pw(pic, 1), ph(pic, 1), pst(pic, 1), 2);
            turned = YES;
        } else if (!planes(pic) && fmt(pic) == 'BGRA') {
            AIFTurnPlane(fb(pic), fw(pic), fh(pic), fst(pic), 4);
            turned = YES;
        }
        unlock(pic, 0);
    }
    static int said = -1;
    int now = bits & 3;
    if (said != now) { said = now; AIFLog(@"facetime: back camera sent as front, orientation %d%s", now, turned ? ", turned" : (bits & 2) ? ", NOT turned" : ""); }
    return o_frame(self, s, pic, t, bits & (unsigned char)~8);
}

// the audio report iOS 6 sends every 5 seconds. since iOS 15 the other side calls a function for it that is not set in these
// calls, and its call service crashes. the call doesn't need the report, sound and picture go another way
static BOOL (*o_report)(id, SEL);
static BOOL h_report(id self, SEL s) {
    if (!g_newPeer) return o_report(self, s);
    if (g_newPeer == 1) { g_newPeer = 2; AIFLog(@"facetime: no audio reports in this call"); }
    return YES;
}

// keys in smaller pieces: packed without zero bytes they get about 1/6 longer, and have to stay well below one packet
// writes 4 bytes of code. only used while loading, nothing in there runs yet
static BOOL ft_poke(uintptr_t at, const uint8_t v[4]) {
    vm_address_t page = at & ~(vm_address_t)(vm_page_size - 1);
    vm_size_t len = ((at + 4 + vm_page_size - 1) & ~(vm_address_t)(vm_page_size - 1)) - page;
    if (vm_protect(mach_task_self(), page, len, FALSE, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY)) return NO;
    memcpy((void *)at, v, 4);
    BOOL ok = !vm_protect(mach_task_self(), page, len, FALSE, VM_PROT_READ | VM_PROT_EXECUTE);
    sys_icache_invalidate((void *)at, 4);
    return ok && !memcmp((const void *)at, v, 4);
}

static void ft_smallKeys(const uint8_t *text, size_t n) {
    AIFPatch p[8];
    if (!AIFSmallerPieces(text, n, p)) { AIFLog(@"facetime: key pieces stay at 900, code not known"); return; }
    int done = 0;
    while (done < 8 && ft_poke(p[done].at, p[done].now)) done++;
    AIFLog(@"facetime: key pieces of 600, %d of 8 set", done);
    // half of it would be worse than nothing
    if (done < 8) for (int i = 0; i <= done; i++) ft_poke(p[i].at, p[i].old);
}

static void ft_fitPackets(void) {
    dlopen("/System/Library/PrivateFrameworks/GameKitServices.framework/Frameworks/AVConference.framework/AVConference", RTLD_LAZY);
    Class c = objc_getClass("VCCallSession");
    SEL s = NSSelectorFromString(@"connectionDataForParticipantID:pCallID:error:");
    Method m = c ? class_getInstanceMethod(c, s) : NULL;
    Dl_info di;
    if (!m || !dladdr((void *)method_getImplementation(m), &di)) { AIFLog(@"facetime: packet fix, no VCCallSession"); return; }
    uintptr_t at = 0;
    const uint8_t *text = NULL;
    size_t size = 0;
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        if ((const void *)_dyld_get_image_header(i) != di.dli_fbase) continue;
        const struct section *t = getsectbynamefromheader((const struct mach_header *)di.dli_fbase, "__TEXT", "__text");
        if (t) {
            text = (const uint8_t *)(t->addr + (uintptr_t)_dyld_get_image_vmaddr_slide(i));
            size = t->size;
            at = AIFFindPassMessage(text, size);
        }
        break;
    }
    // never promise it when we could not unpack
    if (!at) { AIFLog(@"facetime: packet fix not for this iOS version"); return; }
    MSHookFunction((void *)(at | 1), (void *)h_pass, (void **)&o_pass);
    if (!o_pass) { AIFLog(@"facetime: packet fix, hook failed"); return; }
    // without this one the other side would only crash later, so then don't start at all
    SEL rs = NSSelectorFromString(@"updateRTCPReport");
    if (!class_getInstanceMethod(c, rs)) { AIFLog(@"facetime: packet fix, no audio report"); return; }
    MSHookMessageEx(c, rs, (IMP)h_report, (IMP *)&o_report);
    MSHookMessageEx(c, s, (IMP)h_data, (IMP *)&o_data);
    AIFLog(@"facetime: packet fix on");
    ft_smallKeys(text, size);
    Class vc = objc_getClass("VideoConference");
    SEL fs = NSSelectorFromString(@"onCaptureFrame:frameTime:cameraStatusBits:");
    if (class_getInstanceMethod(vc, fs)) MSHookMessageEx(vc, fs, (IMP)h_frame, (IMP *)&o_frame);
    else AIFLog(@"facetime: no camera fix");
    MSHookFunction((void *)sendmsg, (void *)h_sendmsg, (void **)&o_sendmsg);
}

// mediaserverd does all sound and the camera and can't read our settings, so switching the tweak off wouldn't help there.
// three starts that didn't last 30 seconds: stay out for a day. the file goes away with a start that lasts, or an update
static BOOL ft_crashing(void) {
    if (![[NSProcessInfo processInfo].processName isEqualToString:@"mediaserverd"]) return NO;  // imavagent is short, one per call
    static const char *file = VC_DIR "/aif-starts";
    struct stat st;
    int n = stat(file, &st) ? 0 : (int)st.st_size;  // one byte per start
    time_t age = n ? time(NULL) - st.st_mtime : 0;
    if (n >= 3 && age >= 0 && age < 86400) { AIFLog(@"facetime: mediaserverd didn't last three times, staying out"); return YES; }
    int fd = open(file, O_CREAT | O_WRONLY | (n >= 3 ? O_TRUNC : O_APPEND), 0600);
    if (fd < 0) return NO;
    write(fd, "x", 1);
    close(fd);
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 30 * NSEC_PER_SEC), dispatch_get_global_queue(0, 0), ^{ unlink(file); });
    return NO;
}

// mediaserverd can't read our settings, so this file says that facetime is on. it stays when the switch goes off again:
// who is still signed in gets calls
static const char *k_on = VC_DIR "/aif-facetime";
void AIFAllowFaceTime(void) {
    if (!access(k_on, F_OK)) return;
    mkdir(VC_DIR, 0755);
    int fd = open(k_on, O_CREAT | O_WRONLY, 0644);
    if (fd < 0) { AIFLog(@"facetime: couldn't write the switch file (%d)", errno); return; }
    close(fd);
    // mediaserverd may have heard about the switch before the file was there
    CFNotificationCenterPostNotification(CFNotificationCenterGetDarwinNotifyCenter(), CFSTR(AIF_FT_NOTE), NULL, NULL, true);
}

void AIFInstallFaceTime(void) {
    static BOOL done;
    if (done || access(k_on, F_OK)) return;
    done = YES;
    mkdir(VC_DIR, 0755);  // the only log folder mediaserverd may use
    if (ft_crashing()) return;
    MSHookFunction((void *)SecTrustEvaluate, (void *)h_eval, (void **)&o_eval);
    AIFLog(@"facetime: certificate fix on");
    ft_fitPackets();
    ft_callLog();
}
