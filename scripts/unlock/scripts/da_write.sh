#!/bin/bash
# Write one partition through the pre-auth DA exploit (3fj/3fk da1boot route).
# Usage (from anywhere; relative FILE is resolved in this package folder):
#   scripts/da_write.sh <partition> <file> [run-id]
# The tablet must be in Android (adb state "device") when this starts.
# It starts the harness, then runs `adb reboot edl`; the harness finishes with
# CMD:END OK and leaves the tablet in preloader/DA USB state (power-cycle it).
set -u
HERE="$(cd "$(dirname "$0")/.." && pwd)"
PART="${1:?usage: da_write.sh <partition> <file> [run-id]}"
FILE="${2:?usage: da_write.sh <partition> <file> [run-id]}"
RUN="${3:-write}"
case "$FILE" in /*) ;; *) FILE="$HERE/$FILE" ;; esac
cd "$HERE" || exit 1
L1_FIXRPMB=1 L1_DA1BOOT=1 L1_DA1BOOT_INFO=1 \
L1_DA2_FILE=brom_da_test/DA_BR_custom_rt.bin \
L1_CUSTOM=brom_da_test/custom_payload_test.bin \
L1_ROUND3_FILE=brom_da_test/da1boot/l2run3fj/files.txt \
L1_WRITE="$PART" L1_WRITE_FILE="$FILE" \
./brom_da_test/run_l1.sh "$RUN"
