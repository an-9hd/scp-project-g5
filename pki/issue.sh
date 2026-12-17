#!/bin/bash
# Usage: bash issue.sh <gateway|client> <name> "<SAN>"
set -euo pipefail
cd "$(dirname "$0")"

PROFILE=${1:?profile}
NAME=${2:?name}
export SAN=${3:?SAN}

case "$PROFILE" in
  gateway) EXT=v3_gateway; DAYS=398 ;;
  portal)  EXT=v3_portal; DAYS=398 ;;
  client)  EXT=v3_client; DAYS=365 ;;
  *) echo "unknown profile: $PROFILE"; exit 1 ;;
esac
DAYS=397
if [ "$PROFILE" = "client" ]; then DAYS=365; fi

mkdir -p "certs/$NAME"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "certs/$NAME/$NAME.key"
chmod 600 "certs/$NAME/$NAME.key"
openssl req -new -key "certs/$NAME/$NAME.key" -subj "/O=AABU SCP/CN=$NAME" -out "certs/$NAME/$NAME.csr"
openssl rand -hex 16 > issuing/serial
openssl ca -config openssl_issuing.cnf -extensions "$EXT" -days "$DAYS" -notext -batch \
  -in "certs/$NAME/$NAME.csr" -out "certs/$NAME/$NAME.crt"
openssl verify -CAfile root/root.crt -untrusted issuing/issuing.crt "certs/$NAME/$NAME.crt"
