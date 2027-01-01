// Copyright (c) 2026 aronsz26 / Classic Project. All rights reserved.
// Source available, see LICENSE: read only, no copying or changing without permission.
#import <Foundation/Foundation.h>
void AIFInstallIDS7(BOOL on);  // at the start and again when the switch changes
// stops one apple id for both services on the old way, and (pause) an apple id that apple just refused
void AIFInstallIDSGuard(BOOL pause);
void AIFIDSAnswered(id msg, int code);  // every answer to a registration, both ways
void AIFIDSFound(id query, NSDictionary *d);  // every answer to "does this person have imessage"
double AIFIDSPause(int code);
NSString *AIFIDS7FixUser(NSString *u);
NSString *AIFIDS7Service(int type);
BOOL AIFIDS7OldCert(NSData *c);
NSDictionary *AIFIDS7RegisterBody(NSDictionary *old, NSArray *regs, NSString *lang);
NSDictionary *AIFIDS7Answer(NSDictionary *d, NSString *service, NSString *user);
void AIFIDS7Headers(NSMutableDictionary *h, NSDictionary *from, NSString *user, int n);
