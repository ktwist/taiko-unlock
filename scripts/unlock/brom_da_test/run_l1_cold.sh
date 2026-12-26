#!/bin/bash
# Cold-preloader variant of run_l1.sh: no adb needed.  Use it for the
# rollback when the tablet does not boot (Power + Vol-Up recovery not
# possible / no Android): power the tablet off, start this script, then
# hold Vol+ + Vol- and plug USB -> preloader (proven Dec 20).
#
#   L1_FIXRPMB=1 L1_DA1BOOT=1 L1_DA1BOOT_INFO=1 \
#   L1_DA2_FILE=brom_da_test/DA_BR_custom_rt.bin \
#   L1_CUSTOM=brom_da_test/custom_payload_test.bin \
#   L1_ROUND3_FILE="$(cat brom_da_test/da1boot/l2run3fj/files.txt)" \
#   L1_WRITE=misc L1_WRITE_FILE=brom_da_test/readouts/misc_pre_lktest.bin \
#   ./brom_da_test/run_l1_cold.sh 3fs
#
# Same env hooks as run_l1.sh (L1_READ, L1_WRITE, ...); the harness is the
# same 3fj/3fk da1boot route.
set -u

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ADB="${ADB:-/opt/homebrew/bin/adb}"
PY="${PYTHON:-$(dirname "$ROOT")/mtkclient/.venv/bin/python}"
LOG_DIR="$ROOT/brom_da_test/logs"
RUN="${1:?usage: run_l1_cold.sh <run id> [round3 list]}"
if [ $# -ge 2 ]; then
  R3="$2"
elif [ -n "${L1_ROUND3_FILE:-}" ]; then
  R3="$L1_ROUND3_FILE"
else
  R3="$(ls "$ROOT"/brom_da_test/r29/r29_*.bin 2>/dev/null | tr '\n' ',' | sed 's/,$//')"
fi
if [ -f "$R3" ] && [ "${R3%.bin}" = "$R3" ]; then
  R3="$(cat "$R3")"
fi
if [ -z "$R3" ]; then
  echo "no round-3 payloads found" >&2
  exit 1
fi
mkdir -p "$LOG_DIR"
TS="$(date +%H%M)"
LOG="$LOG_DIR/l1_round${RUN}_${TS}.log"
TRACE="$LOG_DIR/l1_round${RUN}_${TS}_trace.log"

echo "run $RUN: harness start $(date +%H:%M:%S), $(echo "$R3" | tr ',' '\n' | grep -c . ) rounds (cold preloader; no adb)"
echo "power the tablet off, hold Vol+ + Vol- and plug USB (preloader) now"
rm -f /tmp/l1.log
(
  cd "$ROOT" || exit 1
  L1_ROUND3_FILE="$R3" exec "$PY" -u brom_da_test/da_l1_lenwrap_test.py \
    --len 0xFFFFFFFC --chunk 0x40 --chunks 1 \
    --chunk-file brom_da_test/l1_stub6_hs_payload.bin \
    --hijack --ack-err --cont --skip-hw \
    --handler-patch --handler-file "${L1_HANDLER_FILE:-brom_da_test/l1_stub32_patchcpy11_payload.bin}"
) >"$LOG" 2>&1 &
PID=$!
sleep 3
if ! kill -0 "$PID" 2>/dev/null; then
  echo "harness exited immediately:" >&2
  tail -c 1200 "$LOG" >&2
  exit 1
fi

i=0
while kill -0 "$PID" 2>/dev/null && [ "$i" -lt 900 ]; do
  sleep 1
  i=$((i + 1))
done
if kill -0 "$PID" 2>/dev/null; then
  echo "harness still running after 900 s; stopping it" >&2
  kill "$PID" 2>/dev/null || true
  wait "$PID" 2>/dev/null || true
else
  wait "$PID" 2>/dev/null
fi
[ -f /tmp/l1.log ] && cp /tmp/l1.log "$TRACE"

echo "=== result ($(date +%H:%M:%S))"
echo "round3 ok lines: $(grep -c 'round3: done ok=True' "$TRACE" 2>/dev/null)"
echo "CMD:END results: $(grep -o '<result>[A-Z!]*</result>' "$TRACE" 2>/dev/null | tail -3 | tr '\n' ' ')"
echo "=== log: $LOG"
echo "=== trace: $TRACE"
if "$ADB" get-state 2>/dev/null | grep -q '^device$'; then
  echo "tablet is back in Android"
else
  echo "tablet not on adb -> power cycle (Power + Vol-Up 10-15 s) to boot"
fi
