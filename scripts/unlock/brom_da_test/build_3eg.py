#!/usr/bin/env python3
"""Build the 3eg round list (offline, no device) — DPC call with a stock
`bx lr` cb (0x400007c8) and the DPC log call skipped.

3ef showed the words we write at 0x4000a884 do not run (p0 redirect → the
original "halt" path → epilogue → the dispatcher returns), while the write to
0x4000a6d8 in the same page does land and execute.  So every DPC run so far
(3ec at 0x40075000, 3ed/3ee at 0x4000a884) called a cb target that was not
our code — the DPC block itself is untested.

3eg: cb = 0x400007c8 (a stock `bx lr` in the DA2 code) → the call returns to
0x4000a808 with r7 still 0 (the CMD:END result) → [0x400674d0] stays 1 →
CMD:START.  L0 skips the DPC CALL log call (0x4000a6e4 `bhi 0x4000a6f4` →
`b 0x4000a6f4`), so a working DPC call cannot die in the log.
  CMD:START → the DPC call + blx work; the problem is only the cb target.
  silence  → the DPC block dies even with a stock cb and no log.

Rounds: nop, L0, d0 (name 0), d1 (cb = 0x400007c8).
Run: L1_DA1BOOT=1 L1_DA1BOOT_INFO=1 L1_ROUND3_FILE="$(cat brom_da_test/da1boot/l2run3eg/files.txt)" \
     ./brom_da_test/run_l1.sh 3eg
"""
import os
import subprocess

ROOT = os.environ.get("TAIKO_ROOT", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PY = os.path.join(ROOT, "mtkclient/.venv/bin/python")
STUB = os.path.join(ROOT, "brom_da_test/build_l1_stub.py")
OUTDIR = os.path.join(ROOT, "brom_da_test/da1boot/d20stub")
LIST_OUT = os.path.join(ROOT, "brom_da_test/da1boot/l2run3eg/files.txt")

ROUNDS = [
    ("nop.bin", 0x4000A5D8, 0xE320F000),   # nop the bne (as in 3ec..3ef)
    ("L0.bin", 0x4000A6E4, 0xEA000002),    # b 0x4000a6f4  (skip the DPC CALL log)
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
    new = ["brom_da_test/da1boot/d20stub/" + n for n, _, _ in ROUNDS]
    os.makedirs(os.path.dirname(LIST_OUT), exist_ok=True)
    open(LIST_OUT, "w").write(",".join(new))
    print(f"wrote {LIST_OUT} ({len(new)} rounds: nop, L0, d0, d1)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
