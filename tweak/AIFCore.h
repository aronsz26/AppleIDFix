// Copyright (c) 2026 aronsz26 / Classic Project. All rights reserved.
// Source available, see LICENSE: read only, no copying or changing without permission.
#import <Foundation/Foundation.h>

#define AIF_DOMAIN "com.aronsz26.appleidfix"
// public per-device anisette service, used when the field is empty
#define AIF_DEFAULT_ANISETTE @"https://anisette.classicproject.app/"

#ifdef __cplusplus
extern "C" {
#endif

void AIFLoadPrefs(void);
BOOL AIFEnabled(void);          // master switch, default off
BOOL AIFTraceOnly(void);        // only log what would happen, default on
BOOL AIFServiceOn(NSString *k); // icloud, ids, gamecenter, store
NSString *AIFMask(NSString *s);
void AIFLog(NSString *fmt, ...) NS_FORMAT_FUNCTION(1, 2);

// fresh anisette headers from the configured server, nil if none
NSDictionary *AIFAnisette(void);
// adds anisette + matching client info to a request for apple hosts
void AIFDecorate(NSMutableURLRequest *r);

// returns the PET for this apple id (runs gsa + 2fa alert on a bg queue, bounded wait).
NSString *AIFPetFor(NSString *user, NSString *password);
NSString *AIFPetForTimeout(NSString *user, NSString *password, double timeout);
NSString *AIFAdsidFor(NSString *user);

// alert with OK/Cancel (and a code field), blocks up to 180 s; nil on cancel. not on the main thread
NSString *AIFAskUser(NSString *title, NSString *msg, BOOL field);

// "Basic base64(user:pw)" helpers
BOOL AIFParseBasic(NSString *auth, NSString **user, NSString **pw);
NSString *AIFMakeBasic(NSString *user, NSString *pw);

#ifdef __cplusplus
}
#endif
