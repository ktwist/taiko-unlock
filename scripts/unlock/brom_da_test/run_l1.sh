#!/bin/bash
# Run the L1 lenwrap harness the documented way (same pattern as
# run_readonly_test_skipwdt.sh): start the harness in the background, sleep 3,
# `adb reboot edl`, wait for it to finish, save the trace, report.
#
# Launch it from a shell with USB access (the FreeMilk bash tool: unconfined),
# with the tablet in Android (adb state "device"):
#
#   ./brom_da_test/run_l1.sh <run id> [round3 file list]
#   L1_HOP=1 L1_HOP_FILE=xdata_hop_68001000.bin L1_LOOP_FILE=xdata_loop_68001000.bin \
#     ./brom_da_test/run_l1.sh 3av
#
# Default rounds = brom_da_test/r29/r29_00..14.bin (handler_x, 60 B body).
# Other envs pass through: L1_LOADER1, L1_XCHUNK, L1_XZERO, L1_MEM_KEEP,
# L1_MEM_ADDR, L1_DA_LOG.  No L1_STICKY (breaks the r29 series, run 3ae).
set -u

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ADB="${ADB:-/opt/homebrew/bin/adb}"
PY="${PYTHON:-$(dirname "$ROOT")/mtkclient/.venv/bin/python}"
LOG_DIR="$ROOT/brom_da_test/logs"
RUN="${1:?usage: run_l1.sh <run id> [round3 list]}"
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

if ! "$ADB" get-state 2>/dev/null | grep -q '^device$'; then
  echo "No ADB device in normal mode; aborting before EDL." >&2
  exit 1
fi

echo "run $RUN: harness start $(date +%H:%M:%S), $(echo "$R3" | tr ',' '\n' | grep -c . ) rounds"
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
  echo "harness exited immediately; not rebooting:" >&2
  tail -c 1200 "$LOG" >&2
  exit 1
fi

echo "adb reboot edl $(date +%H:%M:%S)"
"$ADB" reboot edl >/dev/null 2>&1 || true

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
grep -n "round2: acked CMD:START\|CUSTOM command detected\|sent hop frame\|sent loop frame\|sent loader frame\|frame(\|xdata re-framed\|CMD:END\|USB gone" "$TRACE" 2>/dev/null | tail -12 | cut -c1-150
echo "=== log: $LOG"
echo "=== trace: $TRACE"
if "$ADB" get-state 2>/dev/null | grep -q '^device$'; then
  echo "tablet is back in Android"
else
  echo "tablet not on adb -> recover: unplug, Power + Vol-Up 10-15 s, wait Android, replug"
fi
