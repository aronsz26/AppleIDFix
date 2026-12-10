#!/bin/sh
# Copyright (c) 2026 aronsz26 / Classic Project. All rights reserved.
# Source available, see LICENSE: read only, no copying or changing without permission.
cd "$(dirname "$0")"
clang -O2 -fobjc-arc -framework Foundation mac_anisette.m -o mac-anisette
