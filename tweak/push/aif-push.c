// Copyright (c) 2026 aronsz26 / Classic Project. All rights reserved.
// Source available, see LICENSE: read only, no copying or changing without permission.
// aif-push: is the apple push identity there, and if not, deactivate so ios activates again.
//   aif-push status                 -> ok | broken | broken-9900 | unactivated:<state> | error
//   aif-push deactivate --confirm   -> backup path, then reactivated | not-activated
//   aif-push reconnect              -> restarts apsd + imagent (helped on the 3GS when messages didn't flow)
// ios reactivates by itself in the background a few seconds after Deactivate (seen on the 4S)
// installed setuid root (backup needs root), signed with com.apple.lockdownd.allow-deactivate
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <CommonCrypto/CommonDigest.h>
#include <dlfcn.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

// setuid root: children get a fixed env, not the caller's (TAR_OPTIONS & co)
static char *clean_env[] = {"PATH=/usr/bin:/bin:/usr/sbin:/sbin", NULL};

#define BACKUP_DIR "/var/root/Library/AppleIDFix"

// liblockdown isn't in the sdk, same calls apsd and setup use
static void *(*ld_connect)(void);
static void (*ld_disconnect)(void *);
static CFTypeRef (*ld_copy_value)(void *, CFStringRef, CFStringRef);
static SecIdentityRef (*ld_copy_identity)(void *);
static int (*ld_deactivate)(void *);

static int load(void) {
    void *h = dlopen("/usr/lib/liblockdown.dylib", RTLD_LAZY);
    if (!h) return 0;
    ld_connect = dlsym(h, "lockdown_connect");
    ld_disconnect = dlsym(h, "lockdown_disconnect");
    ld_copy_value = dlsym(h, "lockdown_copy_value");
    ld_copy_identity = dlsym(h, "lockdown_copy_identity");
    ld_deactivate = dlsym(h, "lockdown_deactivate");
    return ld_connect && ld_disconnect && ld_copy_value && ld_copy_identity && ld_deactivate;
}

static int copy_str(void *c, const char *key, char *buf, size_t len) {
    CFStringRef k = CFStringCreateWithCString(NULL, key, kCFStringEncodingUTF8);
    CFTypeRef v = ld_copy_value(c, NULL, k);
    CFRelease(k);
    buf[0] = 0;
    int ok = v && CFGetTypeID(v) == CFStringGetTypeID() &&
             CFStringGetCString(v, buf, len, kCFStringEncodingUTF8);
    if (v) CFRelease(v);
    return ok;
}

// apsd copies this identity from lockdown. no identity, or a key that doesn't fit the
// certificate (old activation record restored without its key) = no push
static int identity_ok(void *c) {
    SecIdentityRef id = ld_copy_identity(c);
    if (!id) return 0;
    SecCertificateRef cert = NULL;
    SecKeyRef priv = NULL, pub = NULL;
    SecPolicyRef pol = NULL;
    SecTrustRef trust = NULL;
    int ok = 0;
    if (SecIdentityCopyCertificate(id, &cert) || SecIdentityCopyPrivateKey(id, &priv)) goto out;
    pol = SecPolicyCreateBasicX509();
    if (!pol || SecTrustCreateWithCertificates(cert, pol, &trust)) goto out;
    SecTrustResultType r;
    SecTrustEvaluate(trust, &r);  // only to get at the leaf key, result doesn't matter
    pub = SecTrustCopyPublicKey(trust);
    if (!pub) goto out;
    static const char msg[] = "aif-push";
    uint8_t dg[CC_SHA1_DIGEST_LENGTH], sig[512];
    size_t sl = sizeof sig;
    CC_SHA1(msg, sizeof msg - 1, dg);
    if (SecKeyRawSign(priv, kSecPaddingPKCS1SHA1, dg, sizeof dg, sig, &sl)) goto out;
    ok = SecKeyRawVerify(pub, kSecPaddingPKCS1SHA1, dg, sizeof dg, sig, sl) == 0;
out:
    if (pub) CFRelease(pub);
    if (trust) CFRelease(trust);
    if (pol) CFRelease(pol);
    if (priv) CFRelease(priv);
    if (cert) CFRelease(cert);
    CFRelease(id);
    return ok;
}

static int activated(const char *s) {
    return !strcmp(s, "Activated") || !strcmp(s, "WildcardActivated");
}

// imei 9900… (some 4S/5) can't be activated on old ios at all
static int imei_9900(void *c) {
    char imei[64];
    return copy_str(c, "InternationalMobileEquipmentIdentity", imei, sizeof imei) &&
           !strncmp(imei, "9900", 4);
}

static int run(char *const argv[]) {
    pid_t pid;
    int st;
    if (posix_spawn(&pid, argv[0], NULL, NULL, argv, clean_env)) return -1;
    if (waitpid(pid, &st, 0) < 0) return -1;
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static int backup(char *path, size_t len) {
    mkdir("/var/root/Library", 0755);
    mkdir(BACKUP_DIR, 0700);
    char ts[32];
    time_t t = time(NULL);
    strftime(ts, sizeof ts, "%Y%m%d-%H%M%S", localtime(&t));
    snprintf(path, len, BACKUP_DIR "/activation-%s.tar", ts);

    const char *want[] = {"var/root/Library/Lockdown", "var/Keychains",
                          "var/wireless/Library/Preferences"};
    char *argv[10] = {"/bin/tar", "-cf", path, "-C", "/"};
    int n = 5;
    for (unsigned i = 0; i < sizeof want / sizeof *want; i++) {
        char full[128];
        snprintf(full, sizeof full, "/%s", want[i]);
        if (!access(full, F_OK)) argv[n++] = (char *)want[i];
    }
    argv[n] = NULL;
    umask(077);
    if (run(argv)) return 0;
    struct stat sb;
    return !stat(path, &sb) && sb.st_size > 0;
}

static int cmd_status(void *c) {
    char state[64];
    if (!copy_str(c, "ActivationState", state, sizeof state)) {
        puts("error");
        return 1;
    }
    if (!activated(state)) printf("unactivated:%s\n", state);
    else if (identity_ok(c)) puts("ok");
    else puts(imei_9900(c) ? "broken-9900" : "broken");
    return 0;
}

static int cmd_deactivate(void *c) {
    if (setuid(0)) {
        fprintf(stderr, "needs root\n");
        return 2;
    }
    char state[64], path[256];
    if (!copy_str(c, "ActivationState", state, sizeof state) || !activated(state)) {
        fprintf(stderr, "not activated (%s), nothing to do\n", state);
        return 3;
    }
    if (identity_ok(c)) {
        fprintf(stderr, "apple push identity is fine, not touching the activation\n");
        return 3;
    }
    if (imei_9900(c)) {
        fprintf(stderr, "imei 9900: this iphone can't be activated on ios 6\n");
        return 3;
    }
    if (!backup(path, sizeof path)) {
        fprintf(stderr, "backup failed, nothing changed\n");
        return 4;
    }
    int e = ld_deactivate(c);
    if (e) {
        fprintf(stderr, "deactivate failed (%d), nothing changed. backup: %s\n", e, path);
        return 5;
    }
    puts(path);
    fflush(stdout);
    // wait for ios to activate again (fresh connection each time, lockdownd may restart)
    for (int i = 0; i < 30; i++) {
        sleep(1);
        void *c2 = ld_connect();
        if (!c2) continue;
        int done = copy_str(c2, "ActivationState", state, sizeof state) && activated(state) &&
                   identity_ok(c2);
        ld_disconnect(c2);
        if (done) {
            puts("reactivated");
            return 0;
        }
    }
    puts("not-activated");
    return 0;
}

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "reconnect")) {
        if (setuid(0)) {
            fprintf(stderr, "needs root\n");
            return 2;
        }
        // both come back by themselves (launchd), launchctl doesn't work after a tethered boot
        char *a[] = {"/usr/bin/killall", "-9", "apsd", "imagent", NULL};
        run(a);
        puts("ok");
        return 0;
    }
    int deact = argc > 2 && !strcmp(argv[1], "deactivate") && !strcmp(argv[2], "--confirm");
    if (!deact && !(argc > 1 && !strcmp(argv[1], "status"))) {
        fprintf(stderr, "usage: aif-push status | deactivate --confirm | reconnect\n");
        return 1;
    }
    if (!load()) {
        puts("error");
        fprintf(stderr, "liblockdown missing\n");
        return 1;
    }
    void *c = ld_connect();
    if (!c) {
        puts("error");
        fprintf(stderr, "no lockdown connection\n");
        return 1;
    }
    int r = deact ? cmd_deactivate(c) : cmd_status(c);
    ld_disconnect(c);
    return r;
}
