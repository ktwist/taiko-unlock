#!/usr/bin/env python3
"""Build the 3ei round list (offline) — branch A: the stock-shaped DPC.

Web check (notes/research_web_2026-12-24.md, 4th check): the DA2's own
CMD:REBOOT handler (0x40006a3c..0x40006c10) fills the DPC struct as
  key = 0x4004c885 "reboot", arg = 0x4004c88c "IMMEDIATE",
  cb  = 0x40035dc0 (IMMEDIATE; WARM/COLD-RESET = 0x4002cfc4, DISCONNECT =
        0x40035d34)
and the dispatcher's DPC block then takes the 0x4000a7a4 path (loop flag
[0x400674d0] = r8 = 0, `bl 0x400336ac`, r7 = ret, then cb(arg)).  All our
DPC runs so far used key = 0 (a path no stock command takes).

3ei: the stock triple — key, arg first, cb LAST (cb != 0 triggers the DPC
after that round's CMD:END reply read):
  nop  0x4000a5d8 = nop
  k0   0x400673E8 = 0x4004C885   key = "reboot"
  a0   0x400673F0 = 0x4004C88C   arg = "IMMEDIATE"
  c0   0x400673EC = 0x40035DC0   cb = reboot IMMEDIATE  (LAST)
Expect (if the DPC block works): the DA reboots — USB drops, Android comes
back on adb.  If it stays dead like 3ec..3eh: the DPC block itself dies on
this DA.

Run: L1_DA1BOOT=1 L1_DA1BOOT_INFO=1 L1_ROUND3_FILE="$(cat brom_da_test/da1boot/l2run3ei/files.txt)" \
     ./brom_da_test/run_l1.sh 3ei
"""
import os
import subprocess

ROOT = os.environ.get("TAIKO_ROOT", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PY = os.path.join(ROOT, "mtkclient/.venv/bin/python")
STUB = os.path.join(ROOT, "brom_da_test/build_l1_stub.py")
OUTDIR = os.path.join(ROOT, "brom_da_test/da1boot/d22stub")
LIST_OUT = os.path.join(ROOT, "brom_da_test/da1boot/l2run3ei/files.txt")

ROUNDS = [
    ("nop.bin", 0x4000A5D8, 0xE320F000),   # nop the bne (as in every run)
    ("k0.bin", 0x400673E8, 0x4004C885),    # dpc key = "reboot"
    ("a0.bin", 0x400673F0, 0x4004C88C),    # dpc arg = "IMMEDIATE"
    ("c0.bin", 0x400673EC, 0x40035DC0),    # dpc cb = reboot IMMEDIATE LAST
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
    new = ["brom_da_test/da1boot/d22stub/" + n for n, _, _ in ROUNDS]
    os.makedirs(os.path.dirname(LIST_OUT), exist_ok=True)
    open(LIST_OUT, "w").write(",".join(new))
    print(f"wrote {LIST_OUT} ({len(new)} rounds: nop, k0, a0, c0)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
