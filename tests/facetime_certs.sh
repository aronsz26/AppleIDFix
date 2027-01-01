#!/bin/sh
# certificates the FaceTime check must refuse: a CA with apple's name but another key, a leaf from it, a self-signed one
set -e
D=$1; mkdir -p "$D"; cd "$D"
S="/C=US/O=Apple Inc./OU=Apple iPhone/CN=Apple iPhone Device CA"
openssl req -x509 -newkey rsa:1024 -nodes -sha256 -days 3650 -subj "$S" -keyout ca.key -out ca.pem 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj "/CN=forged" -keyout leaf.key -out leaf.csr 2>/dev/null
openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -set_serial 1 -sha256 -days 365 -out leaf.pem 2>/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 365 -subj "/CN=self" -keyout self.key -out self.pem 2>/dev/null
for f in ca leaf self; do openssl x509 -in $f.pem -outform DER -out forged-$f.der; done
head -c 200 forged-leaf.der > broken.der
rm -f ./*.key ./*.csr ./*.pem
