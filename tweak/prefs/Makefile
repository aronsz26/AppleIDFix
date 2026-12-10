TARGET := iphone:clang:9.3:6.0
ARCHS = armv7
SYSROOT = $(HOME)/builds/sdk/iPhoneOS9.3-armv7.sdk

include $(THEOS)/makefiles/common.mk

BUNDLE_NAME = AppleIDFixPrefs
AppleIDFixPrefs_FILES = AIFRootListController.m
AppleIDFixPrefs_INSTALL_PATH = /Library/PreferenceBundles
AppleIDFixPrefs_FRAMEWORKS = UIKit
AppleIDFixPrefs_LIBRARIES = z
AppleIDFixPrefs_PRIVATE_FRAMEWORKS = Preferences
AppleIDFixPrefs_CFLAGS = -fobjc-arc
AppleIDFixPrefs_LDFLAGS = $(foreach f,memset memcpy memmove,-Wl,-U,_$(f))

include $(THEOS_MAKE_PATH)/bundle.mk
