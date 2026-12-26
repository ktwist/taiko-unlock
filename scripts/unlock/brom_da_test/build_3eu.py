#!/usr/bin/env python3
"""Build the 3eu round list (offline) — DPC block with working writes + logs on.

3et proved the 64 B stubs (patchcpy29m / readback2) are right: the flags
write 0x4006CA98 = 2 and the level write 0x4006CA94 = 0 both landed, and the
DA's own logs now arrive as type-2 frames (`[l1] da: …` in the trace).

So the DPC block (0x4000a6cc..) can be re-tested for the first time with the
intended values: every 68 B patchcpy29 round before wrote 0x402FD184 (the
clobbered payload[0x40]) instead of its word, so the cb values were wrong.

Rounds (`d33stub`, all patchcpy29m 64 B):
  nop; g1 0x4006CA98 = 2; g0 0x4006CA94 = 0; d0 0x400673E8 = 0 (key);
  c0 0x400673EC = 0x400007C8 (cb = bx lr) LAST.

With level 0 the DPC CALL log (level <= 1) fires before cb(arg): the trace
should show it as `[l1] da: \n@Protocol: DPC CALL\n` and then CMD:START.

Run: L1_DA1BOOT=1 L1_DA1BOOT_INFO=1 L1_ROUND3_FILE="$(cat brom_da_test/da1boot/l2run3eu/files.txt)" \
     ./brom_da_test/run_l1.sh 3eu
"""
import os
import subprocess

ROOT = os.environ.get("TAIKO_ROOT", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PY = os.path.join(ROOT, "mtkclient/.venv/bin/python")
STUB = os.path.join(ROOT, "brom_da_test/build_l1_stub.py")
OUTDIR = os.path.join(ROOT, "brom_da_test/da1boot/d33stub")
LIST_OUT = os.path.join(ROOT, "brom_da_test/da1boot/l2run3eu/files.txt")

ROUNDS = [
    ("nop.bin", 0x4000A5D8, 0xE320F000),
    ("g1.bin", 0x4006CA98, 0x00000002),    # log channel = USB (bit1)
    ("g0.bin", 0x4006CA94, 0x00000000),    # log level = 0 (everything)
    ("d0.bin", 0x400673E8, 0x00000000),    # dpc key = 0
    ("c0.bin", 0x400673EC, 0x400007C8),    # dpc cb = bx lr LAST
]


def main():
    os.makedirs(OUTDIR, exist_ok=True)
    new = []
    for name, dst, word in ROUNDS:
        out = os.path.join(OUTDIR, name)
        r = subprocess.run([PY, STUB, "--mode", "patchcpy29m", "--s", "0x1c000",
                            "--dst", hex(dst), "--word", hex(word), "--out", out],
                           cwd=ROOT, capture_output=True, text=True)
        assert r.returncode == 0 and "verify OK" in r.stdout, r.stdout + r.stderr
        new.append("brom_da_test/da1boot/d33stub/" + name)
        print(f"{out}  {hex(dst)} <- {word:08x}  {os.path.getsize(out)} B")
    os.makedirs(os.path.dirname(LIST_OUT), exist_ok=True)
    open(LIST_OUT, "w").write(",".join(new))
    print(f"wrote {LIST_OUT} ({len(new)} rounds)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
