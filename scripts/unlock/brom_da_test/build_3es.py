#!/usr/bin/env python3
"""Build the 3es round list (offline) — is a write to the CMD:START template visible?

3er's readback (load [0x4006CA98], strb low byte to 0x4004E5C0 = the '<' of
the CMD:START xml's "</host>") never showed, though the stub simulates OK.
This run separates the two possibilities:

  1. w0 (patchcpy29): 0x4004E5C0 = 0x44434241 ("ABCD") — a plain constant
     4-byte write to the template.  If the same round's CMD:START frame
     shows "...</command>ABCDst>" the template address is right and writes
     land; if not, the frame does not come from 0x4004E562.
  2. rb_a (readback): load [0x40062690] (= 0x4004E562 -> low byte 0x62 'b')
     and strb it to 0x4004E5C0 -> "bBCDst>" if the readback store works.
  3. g1: 0x4006CA98 = 2 (flags), then rb_b reads 0x4006CA98 -> low byte at
     0x4004E5C0 (expect 0x02 if the g1 write landed).
  4. nop3 to confirm the DA is still alive.

Rounds (`d31stub`): nop, w0, rb_a, g1, rb_b, nop3.

Run: L1_DA1BOOT=1 L1_DA1BOOT_INFO=1 L1_ROUND3_FILE="$(cat brom_da_test/da1boot/l2run3es/files.txt)" \
     ./brom_da_test/run_l1.sh 3es
"""
import os
import subprocess

ROOT = os.environ.get("TAIKO_ROOT", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PY = os.path.join(ROOT, "mtkclient/.venv/bin/python")
STUB = os.path.join(ROOT, "brom_da_test/build_l1_stub.py")
OUTDIR = os.path.join(ROOT, "brom_da_test/da1boot/d31stub")
LIST_OUT = os.path.join(ROOT, "brom_da_test/da1boot/l2run3es/files.txt")

TM = 0x4004E5C0           # '<' of the CMD:START xml's trailing "</host>"
PTR = 0x40062690          # holds 0x4004E562
FLAGS = 0x4006CA98

ROUNDS = [
    ("nop.bin", "patchcpy29", 0x4000A5D8, 0xE320F000),
    ("w0.bin", "patchcpy29", TM, 0x44434241),          # "ABCD"
    ("rba.bin", "readback", PTR, TM),                  # expect 0x62 'b'
    ("g1.bin", "patchcpy29", FLAGS, 0x00000002),
    ("rbb.bin", "readback", FLAGS, TM),                # expect 0x02
    ("nop3.bin", "patchcpy29", 0x4000A5D8, 0xE320F000),
]


def main():
    os.makedirs(OUTDIR, exist_ok=True)
    new = []
    for name, mode, a, b in ROUNDS:
        out = os.path.join(OUTDIR, name)
        cmd = [PY, STUB, "--mode", mode, "--s", "0x1c000",
               "--dst", hex(a), "--word", hex(b), "--out", out]
        r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
        assert r.returncode == 0 and "verify OK" in r.stdout, r.stdout + r.stderr
        new.append("brom_da_test/da1boot/d31stub/" + name)
        print(f"{out}  {mode} {hex(a)} {hex(b)} {os.path.getsize(out)} B")
    os.makedirs(os.path.dirname(LIST_OUT), exist_ok=True)
    open(LIST_OUT, "w").write(",".join(new))
    print(f"wrote {LIST_OUT} ({len(new)} rounds)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
