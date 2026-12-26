#!/usr/bin/env python3
"""Build the 3eh round list (offline, no device) — DPC with the log call
itself nop'd (plus L0), stock `bx lr` cb.

3eg (cb = 0x400007c8 stock bx lr + L0) still died in the DPC block, so the
only call left in it is the "DPC CALL" log (0x4000a6f0 bl 0x40008eec).
3eh nops that call too:
  nop  0x4000a5d8 = nop
  L0   0x4000a6e4 = b 0x4000a6f4          (skip the level check)
  N0   0x4000a6f0 = nop (0xE320F000)      (the log call itself)
  d0   0x400673E8 = 0                     (dpc name)
  d1   0x400673EC = 0x400007C8            (dpc cb = stock bx lr) LAST
CMD:START → the log call 0x4000a6f0 is the killer; silence → the blx r5 /
post-call path dies.

Run: L1_DA1BOOT=1 L1_DA1BOOT_INFO=1 L1_ROUND3_FILE="$(cat brom_da_test/da1boot/l2run3eh/files.txt)" \
     ./brom_da_test/run_l1.sh 3eh
"""
import os
import subprocess

ROOT = os.environ.get("TAIKO_ROOT", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PY = os.path.join(ROOT, "mtkclient/.venv/bin/python")
STUB = os.path.join(ROOT, "brom_da_test/build_l1_stub.py")
OUTDIR = os.path.join(ROOT, "brom_da_test/da1boot/d21stub")
LIST_OUT = os.path.join(ROOT, "brom_da_test/da1boot/l2run3eh/files.txt")

ROUNDS = [
    ("nop.bin", 0x4000A5D8, 0xE320F000),   # nop the bne (as in every run)
    ("L0.bin", 0x4000A6E4, 0xEA000002),    # b 0x4000a6f4  (skip the level check)
    ("N0.bin", 0x4000A6F0, 0xE320F000),    # nop the log call 0x40008eec
    ("d0.bin", 0x400673E8, 0x00000000),    # dpc name = 0
    ("d1.bin", 0x400673EC, 0x400007C8),    # dpc cb = stock bx lr LAST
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
    new = ["brom_da_test/da1boot/d21stub/" + n for n, _, _ in ROUNDS]
    os.makedirs(os.path.dirname(LIST_OUT), exist_ok=True)
    open(LIST_OUT, "w").write(",".join(new))
    print(f"wrote {LIST_OUT} ({len(new)} rounds: nop, L0, N0, d0, d1)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
