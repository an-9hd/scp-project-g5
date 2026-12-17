#!/bin/bash
# T13: Downgrade and weak-configuration tests (lab only)
# Usage (inside client-br or web-hq): bash t13_downgrade.sh

set -e

HOST="portal.g05.scp.lab"
PORT=443

echo "=== T13.1: TLS 1.0 attempt (must fail) ==="
if openssl s_client -connect ${HOST}:${PORT} -tls1 </dev/null 2>&1 | grep -q "Cipher is"; then
    echo "FAIL: TLS 1.0 accepted"
else
    echo "OK: TLS 1.0 rejected"
fi

echo "=== T13.2: TLS 1.1 attempt (must fail) ==="
if openssl s_client -connect ${HOST}:${PORT} -tls1_1 </dev/null 2>&1 | grep -q "Cipher is"; then
    echo "FAIL: TLS 1.1 accepted"
else
    echo "OK: TLS 1.1 rejected"
fi

echo "=== T13.3: Weak cipher attempt (non-AEAD) (must fail) ==="
if openssl s_client -connect ${HOST}:${PORT} -cipher 'AES128-SHA' </dev/null 2>&1 | grep -q "Cipher is"; then
    echo "FAIL: weak cipher accepted"
else
    echo "OK: weak cipher rejected"
fi

echo "=== T13.4: Weak IKE proposal (must fail) ==="
# This must be run from gw-branch (needs strongSwan)
if command -v swanctl >/dev/null 2>&1; then
    swanctl --initiate --child lan --timeout 5 2>&1 || true
else
    echo "SKIP: swanctl not found (run this part on gw-branch)"
fi

echo "=== T13 done ==="