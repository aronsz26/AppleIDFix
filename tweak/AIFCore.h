// Copyright (c) 2026 aronsz26 / Classic Project. All rights reserved.
// Source available, see LICENSE: read only, no copying or changing without permission.
#import <Foundation/Foundation.h>

#define AIF_DOMAIN "com.aronsz26.appleidfix"
// public per-device anisette service (the only one; debug builds can override it with the anisetteURL pref)
// sent to our service. it refuses versions below its AIF_MIN_CLIENT (426), raise this with every release
#define AIF_CLIENT 11
#define AIF_DEFAULT_ANISETTE @"https://anisette.classicproject.app/"

#ifdef __cplusplus
extern "C" {
#endif

void AIFLoadPrefs(void);
BOOL AIFEnabled(void);          // master switch, default on
BOOL AIFServiceOn(NSString *k); // icloud, ids, gamecenter, store
NSString *AIFMask(NSString *s);
#ifdef DEBUG
// AIFDebug.m: iCloud token tracing, debug builds only
void AIFDebugInit(void);
void AIFDebugBody(NSDictionary *d);
#endif
void AIFLog(NSString *fmt, ...) NS_FORMAT_FUNCTION(1, 2);

// fresh anisette headers from the configured server, nil if none
NSDictionary *AIFAnisette(void);
// adds anisette + matching client info to a request for apple hosts
void AIFDecorate(NSMutableURLRequest *r);

// returns the PET for this apple id (runs gsa + 2fa alert on a bg queue, bounded wait).
NSString *AIFPetFor(NSString *user, NSString *password);
NSString *AIFPetForTimeout(NSString *user, NSString *password, double timeout);
NSString *AIFAdsidFor(NSString *user);
BOOL AIFHasPet(NSString *user, NSString *password);  // a fresh one is there, no login needed

// alert with OK/Cancel (and a code field), blocks up to 180 s; nil on cancel. not on the main thread
NSString *AIFAskUser(NSString *title, NSString *msg, BOOL field);
// only an OK button, doesn't wait
void AIFTell(NSString *title, NSString *msg);

// report for the developer: https post of a gzipped json body to report.classicproject.app over our own tls
// (ios 6 can't talk to cloudflare). the prefs bundle finds it with dlsym. 0 = sent, body = server answer
int AIFPostReport(CFDataRef gz, CFDataRef *answer);

// AIFGameCenter.m, only in the Game Center app
void AIFInstallGameCenter(void);
void AIFHookGameCenterPage(void);

// AIFFaceTime.m, only where calls run (imavagent, mediaserverd)
void AIFInstallFaceTime(void);  // only when facetime was allowed once
void AIFAllowFaceTime(void);
#define AIF_FT_NOTE "com.aronsz26.appleidfix/facetime"  // posted when it was just allowed

// "Basic base64(user:pw)" helpers
BOOL AIFParseBasic(NSString *auth, NSString **user, NSString **pw);
NSString *AIFMakeBasic(NSString *user, NSString *pw);

#ifdef __cplusplus
}
#endif
