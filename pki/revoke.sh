#!/bin/bash
# Usage: bash revoke.sh <name>
set -euo pipefail
export SAN="${SAN:-DNS:unused}"
cd "$(dirname "$0")"
NAME=${1:?name}

openssl ca -config openssl_issuing.cnf -revoke "certs/$NAME/$NAME.crt" -crl_reason keyCompromise
openssl ca -config openssl_issuing.cnf -gencrl -out crl/issuing.crl
echo "--- CRL content ---"
openssl crl -in crl/issuing.crl -noout -text | grep -E "Last Update|Next Update|Serial Number|Revocation Date"
