// Copyright (c) 2026 aronsz26 / Classic Project. All rights reserved.
// Source available, see LICENSE: read only, no copying or changing without permission.
// FaceTime certificate check on the mac. forged certificates come from tests/facetime_certs.sh,
// real device certificates (public part, never in the repo) as extra arguments
#include "../tweak/AIFFaceTime.m"
void AIFLog(NSString *f, ...) {}
void MSHookMessageEx(Class c, SEL s, IMP r, IMP *o) { (void)c; (void)s; (void)r; (void)o; }
void MSHookFunction(void *s, void *r, void **o) {}
static int fails, checks;
static void want(const char *path, BOOL ok) {
    NSData *d = [NSData dataWithContentsOfFile:@(path)];
    char why[240] = "no file";
    BOOL r = d && AIFPeerCertOK(d.bytes, d.length, why, sizeof why);
    checks++;
    BOOL pass = d && r == ok;
    if (!pass) fails++;
    printf("%s %s: %s (%s)\n", pass ? "ok  " : "FAIL", strrchr(path, '/') ? strrchr(path, '/') + 1 : path, r ? "accepted" : "refused", why);
}
int main(int c, char **v) { @autoreleasepool {
    // args: "+file" must be accepted, "-file" must be refused
    for (int i = 1; i < c; i++) want(v[i] + 1, v[i][0] == '+');
    printf("%d/%d\n", checks - fails, checks);
    return fails || !checks;
} }
