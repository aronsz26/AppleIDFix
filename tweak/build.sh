#!/bin/sh
# Copyright (c) 2026 aronsz26 / Classic Project. All rights reserved.
# Source available, see LICENSE: read only, no copying or changing without permission.
# builds the tweak over ssh on a linux box with theos + an armv7 toolchain (iOS 6 target).
# host: BUILD_HOST or the first line of tweak/.build-host. "./build.sh release" builds without +debug (FINALPACKAGE)
set -e
FINAL=""; [ "$1" = "release" ] && FINAL="FINALPACKAGE=1"
cd "$(dirname "$0")/.."
HOST=${BUILD_HOST:-$(head -1 tweak/.build-host 2>/dev/null)}
[ -n "$HOST" ] || { echo "set BUILD_HOST"; exit 1; }
[ -f third_party/mbedtls/include/mbedtls/build_info.h ] || third_party/fetch-mbedtls.sh
rsync -a --delete --exclude .git --exclude build --exclude 'tweak/.theos' --exclude 'tweak/packages' \
  ./ "$HOST":builds/AppleIDFix/
ssh "$HOST" 'FINAL="'"$FINAL"'"; cd ~/builds/AppleIDFix/tweak && export THEOS=$HOME/theos && rm -rf .theos packages &&
  W=$HOME/toolchains/bin && make package $FINAL TARGET_CC=$W/ios-clang TARGET_CXX=$W/ios-clang++ TARGET_OBJC=$W/ios-clang 2>&1 | grep -vE "warning: .*deprecated|note:" | tail -40'
mkdir -p tweak/packages
scp -q "$HOST":'builds/AppleIDFix/tweak/packages/*.deb' tweak/packages/
ls -la tweak/packages
