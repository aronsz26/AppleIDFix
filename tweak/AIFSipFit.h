// Copyright (c) 2026 aronsz26 / Classic Project. All rights reserved.
// Source available, see LICENSE: read only, no copying or changing without permission.
#include <stddef.h>
#include <stdint.h>

// connection data of our side: say "version 1" for every candidate. returns how many were changed, -1 = not the format we know
int AIFMarkConnectionData(uint8_t *b, size_t n);

// sip message with a compressed body -> new malloc'ed, zero terminated message with the plain body, NULL = nothing to do
char *AIFInflateSip(const char *msg, size_t n, size_t *outLen);

// first thumb function in [text, text+n) that starts like _PassMessage in AVConference. 0 = none or more than one
uintptr_t AIFFindPassMessage(const uint8_t *text, size_t n);

typedef struct { uintptr_t at; uint8_t old[4], now[4]; } AIFPatch;
// the key exchange sends its data in pieces of 900 bytes, make that 600. fills p[8], returns 8 or 0 (code looks different)
int AIFSmallerPieces(const uint8_t *text, size_t n, AIFPatch p[8]);

// our own key message (application/ske) -> new malloc'ed packet with the body compressed so that it has no zero byte, NULL = send as it is.
// p may start with the 4 byte relay header (channel, length), that is kept and corrected
uint8_t *AIFPackKeys(const uint8_t *p, size_t n, size_t *outLen);

// turns one plane of a picture by 180 degrees, in place. w in pixels, px = bytes per pixel (1, 2 or 4)
void AIFTurnPlane(uint8_t *base, size_t w, size_t h, size_t stride, size_t px);
