// mbedtls tweaks for old targets (iOS 6 has no clock_gettime)
#if defined(GSA_IOS6)
#define MBEDTLS_PLATFORM_MS_TIME_ALT
#endif
