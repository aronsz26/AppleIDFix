# armv7 / iOS 6, built over ssh on a linux box with theos (see build.sh). sdk 9.3-armv7 with 6.0 deployment target
TARGET := iphone:clang:9.3:6.0
ARCHS = armv7
SYSROOT = $(HOME)/builds/sdk/iPhoneOS9.3-armv7.sdk
INSTALL_TARGET_PROCESSES = Preferences
# gzip, not lzma: dpkg on ios runs an external lzma binary for .lzma, some devices lack it (xpb4me, 17.12.2026)
THEOS_PLATFORM_DEB_COMPRESSION_TYPE = gzip

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = AppleIDFix
GSA = ../lib/gsa
MBED = ../third_party/mbedtls

AppleIDFix_FILES = Tweak.x AIFCore.m AIFDebug.m AIFFindMy.m AIFGameCenter.m AIFIDS7.m $(wildcard $(GSA)/*.c) $(wildcard $(MBED)/library/*.c)
AppleIDFix_CFLAGS = -fobjc-arc -DGSA_IOS6=1 -DMBEDTLS_USER_CONFIG_FILE='"gsa_mbedtls_user.h"' -I$(GSA) -I$(MBED)/include -I$(MBED)/library -Wno-unused-command-line-argument
# NOFT=1 (build.sh public): without the call code
ifeq ($(NOFT),1)
AppleIDFix_CFLAGS += -DAIF_NOFT=1
else
AppleIDFix_FILES += AIFFaceTime.m AIFSipFit.c
endif
AIFDebug.m_CFLAGS = -fno-objc-arc
AppleIDFix_FRAMEWORKS = Foundation CoreFoundation Security
AppleIDFix_LIBRARIES = z
# the 9.3 sdk only lists _platform_mem*/str* (iOS 7+), iOS 6 has them in libsystem_c -> look up at runtime
AppleIDFix_LDFLAGS = $(foreach f,memset memcpy memmove memcmp memchr memccpy bzero strchr strcmp strncmp,-Wl,-U,_$(f))

include $(THEOS_MAKE_PATH)/tweak.mk

SUBPROJECTS += prefs roots push
include $(THEOS_MAKE_PATH)/aggregate.mk
