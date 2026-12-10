// Copyright (c) 2026 aronsz26 / Classic Project. All rights reserved.
// Source available, see LICENSE: read only, no copying or changing without permission.
// mbedtls tweaks for old targets (iOS 6 has no clock_gettime)
#if defined(GSA_IOS6)
#define MBEDTLS_PLATFORM_MS_TIME_ALT
#endif
