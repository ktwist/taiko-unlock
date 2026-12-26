#!/usr/bin/env python3
"""Build the 3di list (offline, no device).

3dg/3dh: with the stock call site and the handler body (0x400023c8) patched
to `mov r0,#0; pop ...`, the reply is still CMD:END ERR (r0 = 0xc0010001,
"Required XML node path not found") - with and without <info>.  So the code
that returns is not what we wrote at 0x400023c8.

3di writes the stub at the handler ENTRY 0x400023c0 instead (replacing the
stock prologue `push {r4,r5,r6,r7,fp,lr}; add fp,sp,#0x10`):
  0x400023c0 = mov r0,#0
  0x400023c4 = bx lr
Everything else = the 3dg list (L2 table, L1[0], mmufix3, tlbsync, da1ret0,
nop the bne; the SET-HOST-INFO handler at 0x400023c0 is never used by the
round-3 rounds, they go through the SET-FLASH-POLICY handler 0x40007c04).

  CMD:END OK -> the dispatcher really calls 0x400023c0 (the 0x400023c8
                write was the problem, not the handler address).
  ERR        -> the handler called is not 0x400023c0 at all.
"""
import os
import subprocess

ROOT = os.environ.get("TAIKO_ROOT", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PY = os.path.join(ROOT, "mtkclient/.venv/bin/python")
STUB = os.path.join(ROOT, "brom_da_test/build_l1_stub.py")
OUTDIR = os.path.join(ROOT, "brom_da_test/da1boot/d4stub")
LIST_IN = os.path.join(ROOT, "brom_da_test/da1boot/l2run3dg/files.txt")
LIST_OUT = os.path.join(ROOT, "brom_da_test/da1boot/l2run3di/files.txt")

ROUNDS = [
    ("e0.bin", 0x400023C0, 0xE3A00000),   # handler entry: mov r0,#0
    ("e1.bin", 0x400023C4, 0xE12FFF1E),   # bx lr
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
    files = open(LIST_IN).read().strip().split(",")
    assert files[-2].endswith("d3stub/h0.bin") and files[-1].endswith("d3stub/h1.bin"), files[-2:]
    new = files[:-2] + ["brom_da_test/da1boot/d4stub/" + n for n, _, _ in ROUNDS]
    os.makedirs(os.path.dirname(LIST_OUT), exist_ok=True)
    open(LIST_OUT, "w").write(",".join(new))
    print(f"wrote {LIST_OUT} ({len(new)} rounds; h0/h1 replaced at 0x400023c0/c4)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
