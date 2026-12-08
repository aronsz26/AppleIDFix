#!/bin/sh
# grabs mbedtls 3.6.8 (LTS) and checks the hash
set -e
cd "$(dirname "$0")"
V=3.6.8
SHA=bc54b818e87f49c0b3281dd85d24adaede0e63b4e822e3fbd49c005a38b9595b
[ -f mbedtls/include/mbedtls/version.h ] && grep -q "\"$V\"" mbedtls/include/mbedtls/build_info.h && exit 0
curl -fsSL -o mbedtls.tar.bz2 "https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-$V/mbedtls-$V.tar.bz2"
echo "$SHA  mbedtls.tar.bz2" | shasum -a 256 -c - >/dev/null 2>&1 || echo "$SHA  mbedtls.tar.bz2" | sha256sum -c -
rm -rf mbedtls mbedtls-$V
tar xjf mbedtls.tar.bz2
mkdir mbedtls
mv mbedtls-$V/include mbedtls-$V/library mbedtls-$V/LICENSE mbedtls/
rm -rf mbedtls-$V mbedtls.tar.bz2
