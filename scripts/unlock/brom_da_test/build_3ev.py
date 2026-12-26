#!/usr/bin/env python3
"""Build the 3ev round list (offline) — DPC call into DA1 code (fixed 64 B stubs).

3eu proved the DPC block works with the intended cb: `DPC CALL` log, cb(arg)
returns (cb = 0x400007c8 bx lr), then Tx START-CMD and CMD:START.

Next question: can DA1 code be executed from the DPC call at all (the DA2 maps
0-0x40000000 as Device-nGnRnE + XN)?  Patch the DA1's cmd_boot_to at
0x201244 to `mov r0,#0; bx lr` (2 x patchcpy29m) and set the DPC cb to
0x201244, arg 0:

  rounds: nop; g1 0x4006CA98 = 2; g0 0x4006CA94 = 0;
          w0 0x201244 = 0xE3A00000 (mov r0,#0);
          w1 0x201248 = 0xE12FFF1E (bx lr);
          d0 0x400673E8 = 0 (key); c0 0x400673EC = 0x00201244 (cb) LAST.

If the round completes (DPC CALL log then CMD:START) the DA1 code ran from
the DPC; if it goes silent the Device+XN mapping blocks it (need the L2 table
as in 3dc).

Run: L1_DA1BOOT=1 L1_DA1BOOT_INFO=1 L1_ROUND3_FILE="$(cat brom_da_test/da1boot/l2run3ev/files.txt)" \
     ./brom_da_test/run_l1.sh 3ev
"""
import os
import subprocess

ROOT = os.environ.get("TAIKO_ROOT", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PY = os.path.join(ROOT, "mtkclient/.venv/bin/python")
STUB = os.path.join(ROOT, "brom_da_test/build_l1_stub.py")
OUTDIR = os.path.join(ROOT, "brom_da_test/da1boot/d34stub")
LIST_OUT = os.path.join(ROOT, "brom_da_test/da1boot/l2run3ev/files.txt")

ROUNDS = [
    ("nop.bin", 0x4000A5D8, 0xE320F000),
    ("g1.bin", 0x4006CA98, 0x00000002),    # log channel = USB (bit1)
    ("g0.bin", 0x4006CA94, 0x00000000),    # log level = 0
    ("w0.bin", 0x00201244, 0xE3A00000),    # DA1 cmd_boot_to = mov r0, #0
    ("w1.bin", 0x00201248, 0xE12FFF1E),    # bx lr
    ("d0.bin", 0x400673E8, 0x00000000),    # dpc key = 0
    ("c0.bin", 0x400673EC, 0x00201244),    # dpc cb = DA1 0x201244 LAST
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
        new.append("brom_da_test/da1boot/d34stub/" + name)
        print(f"{out}  {hex(dst)} <- {word:08x}  {os.path.getsize(out)} B")
    os.makedirs(os.path.dirname(LIST_OUT), exist_ok=True)
    open(LIST_OUT, "w").write(",".join(new))
    print(f"wrote {LIST_OUT} ({len(new)} rounds)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
