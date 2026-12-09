TARGET := iphone:clang:9.3:6.0
ARCHS = armv7
SYSROOT = $(HOME)/builds/sdk/iPhoneOS9.3-armv7.sdk

include $(THEOS)/makefiles/common.mk

TOOL_NAME = aif-push
aif-push_FILES = aif-push.c
aif-push_INSTALL_PATH = /usr/libexec
aif-push_FRAMEWORKS = CoreFoundation Security
aif-push_CODESIGN_FLAGS = -Sents.plist
aif-push_LDFLAGS = $(foreach f,memset memcpy memmove memcmp memchr strchr strcmp strncmp strlen,-Wl,-U,_$(f))

include $(THEOS_MAKE_PATH)/tool.mk
