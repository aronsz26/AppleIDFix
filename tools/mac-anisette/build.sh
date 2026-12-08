#!/bin/sh
cd "$(dirname "$0")"
clang -O2 -fobjc-arc -framework Foundation mac_anisette.m -o mac-anisette
