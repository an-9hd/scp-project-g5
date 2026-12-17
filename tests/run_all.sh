#!/bin/bash
# Unified test runner for Group 05 - SCP Final Project
# Run inside client-br container (after lab and portal are up)
set -e

LOG="/work/evidence/test_results.log"
mkdir -p /work/evidence

echo "=== SCP Group 05: Full Test Run ===" | tee "$LOG"
date | tee -a "$LOG"

echo "" | tee -a "$LOG"
echo "--- 1. Crypto Tool Unit Tests ---" | tee -a "$LOG"
python3 -m unittest discover -s /work/crypto/tests -v 2>&1 | tee -a "$LOG"

echo "" | tee -a "$LOG"
echo "--- 2. Kerberos Protocol Tests ---" | tee -a "$LOG"
python3 /work/auth_protocols/test_kerberos.py 2>&1 | tee -a "$LOG"

echo "" | tee -a "$LOG"
echo "--- 3. TLS / Portal Tests ---" | tee -a "$LOG"
bash /work/tests/m2_portal.sh 2>&1 | tee -a "$LOG"

echo "" | tee -a "$LOG"
echo "--- 4. testssl.sh Scan (from web-hq) ---" | tee -a "$LOG"
echo "NOTE: run testssl.sh inside web-hq container separately if needed." | tee -a "$LOG"

echo "" | tee -a "$LOG"
echo "=== ALL TESTS COMPLETED ===" | tee -a "$LOG"