TARGET := iphone:clang:9.3:6.0
ARCHS = armv7
SYSROOT = $(HOME)/builds/sdk/iPhoneOS9.3-armv7.sdk

include $(THEOS)/makefiles/common.mk

TOOL_NAME = aif-roots
aif-roots_FILES = aif-roots.c
aif-roots_INSTALL_PATH = /usr/libexec
aif-roots_LDFLAGS = -lsqlite3 $(foreach f,memset memcpy memmove memcmp memchr strchr strcmp strncmp strlen notify_post,-Wl,-U,_$(f))

include $(THEOS_MAKE_PATH)/tool.mk
