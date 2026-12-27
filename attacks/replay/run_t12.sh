#!/bin/bash
# T12a (weak service, replay succeeds) and T12b (fixed service, replay refused).
# Run inside client-br from the repo root: export KRB_PASSWORD=... ; bash attacks/replay/run_t12.sh
set -u
cd "$(dirname "$0")/../.."
SVC_HOST=${SVC_HOST:-10.5.1.10}
KDC=${KDC:-10.5.1.20:8800}
DELAY=${DELAY:-65}                       # longer than the 60 s freshness window
A="python3 attacks/replay/replay_attack.py"
LOG=evidence/sanitized_logs/M3_T12_replay.log
mkdir -p evidence/sanitized_logs
{
echo "=== T12 replay test: $(date -u +%FT%TZ) ==="
echo; echo "--- T12a: WEAK service (8802): capture, then replay after ${DELAY}s (expected: ACCEPTED) ---"
$A capture --kdc "$KDC" --target "$SVC_HOST:8802"
$A replay --target "$SVC_HOST:8802" --delay "$DELAY"
echo; echo "--- T12b: FIXED service (8801): capture, replay at once (expected: REFUSED, replay cache) ---"
$A capture --kdc "$KDC" --target "$SVC_HOST:8801"
$A replay --target "$SVC_HOST:8801"
echo; echo "--- T12b: FIXED service (8801): replay after ${DELAY}s (expected: REFUSED, freshness window) ---"
$A replay --target "$SVC_HOST:8801" --delay "$DELAY"
} 2>&1 | tee "$LOG"