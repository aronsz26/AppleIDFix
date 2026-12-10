// Copyright (c) 2026 aronsz26 / Classic Project. All rights reserved.
// Source available, see LICENSE: read only, no copying or changing without permission.
#ifndef GSA_JSON_H
#define GSA_JSON_H

#include <CoreFoundation/CoreFoundation.h>

#ifdef __cplusplus
extern "C" {
#endif

// tiny json <-> CF, enough for anisette + gsa 2fa endpoints (no NSJSONSerialization needed)
CFTypeRef gsa_json_parse(const char *s, size_t n); // +1, NULL on error
CFDataRef gsa_json_write(CFTypeRef obj);           // +1

#ifdef __cplusplus
}
#endif
#endif
