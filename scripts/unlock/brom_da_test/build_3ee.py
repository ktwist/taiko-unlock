#!/usr/bin/env python3
"""Build the 3ee round list (offline, no device) — DPC call, shellcode that
only returns r7 = 0 (no write_packet).

3ec (0x40075000) and 3ed (0x4000a884) both died right after the d1 round's
ERR ack: the DPC call (0x4000a6cc..0x4000a804) fired, then silence — no
MARK frame, no CMD:START.  Either the shellcode was not there (the original
error path at 0x4000a884 logs "halt." and runs the epilogue -> the
dispatcher returns), or it ran and write_packet hung.

3ee separates the two: the same list as 3ed, but 0x4000a884 is
  mov r7, #0 ; bx lr
If the DPC call reaches it: r7 = 0 -> [0x400674d0] stays 1 (0x4000a844..a860)
-> the dispatcher loops -> CMD:START -> the round is True.  If the shellcode
is not there (the original code), the dispatcher logs "REVIVING ... halt."
and returns to 0x40000f94 -> silence again.

Run (needs the tablet back on adb):
  L1_DA1BOOT=1 L1_DA1BOOT_INFO=1 L1_ROUND3_FILE="$(cat brom_da_test/da1boot/l2run3ee/files.txt)" \
    ./brom_da_test/run_l1.sh 3ee
"""
import os
import subprocess

ROOT = os.environ.get("TAIKO_ROOT", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PY = os.path.join(ROOT, "mtkclient/.venv/bin/python")
STUB = os.path.join(ROOT, "brom_da_test/build_l1_stub.py")
OUTDIR = os.path.join(ROOT, "brom_da_test/da1boot/d18stub")
LIST_OUT = os.path.join(ROOT, "brom_da_test/da1boot/l2run3ee/files.txt")

ROUNDS = [
    ("nop.bin", 0x4000A5D8, 0xE320F000),   # nop the bne (as in 3ec/3ed)
    ("t0.bin", 0x4000A884, 0xE3A07000),    # mov r7, #0   (no write_packet)
    ("t1.bin", 0x4000A888, 0xE12FFF1E),    # bx lr        -> 0x4000a808
    ("d0.bin", 0x400673E8, 0x00000000),    # dpc name = 0
    ("d1.bin", 0x400673EC, 0x4000A884),    # dpc cb = 0x4000a884 LAST
]


def main():
    os.makedirs(OUTDIR, exist_ok=True)
    for name, dst, word in ROUNDS:
        out = os.path.join(OUTDIR, name)
        r = subprocess.run([PY, STUB, "--mode", "patchcpy29", "--s", "0x1c000",
                            "--dst", hex(dst), "--word", hex(word), "--out", out],
                           cwd=ROOT, capture_output=True, text=True)
        assert r.returncode == 0 and "verify OK" in r.stdout, r.stdout + r.stderr
        print(f"{out}  {hex(dst)} <- {word:08x}")
    new = ["brom_da_test/da1boot/d18stub/" + n for n, _, _ in ROUNDS]
    os.makedirs(os.path.dirname(LIST_OUT), exist_ok=True)
    open(LIST_OUT, "w").write(",".join(new))
    print(f"wrote {LIST_OUT} ({len(new)} rounds: nop, t0, t1, d0, d1)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
