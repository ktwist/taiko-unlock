#!/usr/bin/env python3
"""Build the 'call DA1 cmd_boot_to' stub for the hash-slot route (offline).

Runs as the SET-HOST-INFO handler of the already-booted (stock) DA2, which the
DA2 dispatcher calls with r0 = DA2 ctx (0x40062638), r1 = the raw command XML
text.  The stub passes the same XML text to the DA1's cmd_boot_to
(0x201244, still resident) with the DA1's ctx 0x266f30:

    push {lr}
    movw r0, #0x6f30 ; movt r0, #0x26     ; r0 = 0x266f30 (DA1 ctx)
    movw r2, #0x1244 ; movt r2, #0x20     ; r2 = 0x201244 (DA1 cmd_boot_to)
    blx  r2                               ; (a direct `bl` cannot reach it:
                                          ;  0x400023cc -> 0x201244 is ~1 GB)
    pop  {pc}                             ; return its result

The host must send a CMD:BOOT-TO XML (at_address/jmp_address 0x40000000,
source_file MEM://<host>:0x65314) whose command name is rewritten to the
DA2's registered CMD:SET-HOST-INFO (the harness's existing rewrite hook), and
the slot 0x269628 must already hold sha256 of the DA2 it serves.

  python brom_da_test/build_da1boot.py [--outdir brom_da_test/da1boot]
"""
import argparse
import os
import struct
import subprocess
import sys

ROOT = os.environ.get("TAIKO_ROOT", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
HANDLER_VA = 0x400023C0      # SET-HOST-INFO handler entry in the stock DA2
DA1_CTX = 0x266F30
DA1_BOOT_TO = 0x201244


def movw(rd, imm16):
    return 0xE3000000 | ((imm16 >> 12) << 16) | (rd << 12) | (imm16 & 0xFFF)


def movt(rd, imm16):
    return 0xE3400000 | ((imm16 >> 12) << 16) | (rd << 12) | (imm16 & 0xFFF)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--outdir", default=os.path.join(ROOT, "brom_da_test/da1boot"))
    args = ap.parse_args()
    words = [
        0xE92D4000,                                 # push {lr}
        movw(0, DA1_CTX & 0xFFFF),                  # movw r0, #0x6f30
        movt(0, DA1_CTX >> 16),                     # movt r0, #0x26
        movw(2, DA1_BOOT_TO & 0xFFFF),              # movw r2, #0x1244
        movt(2, DA1_BOOT_TO >> 16),                 # movt r2, #0x20
        0xE12FFF32,                                 # blx r2
        0xE8BD8000,                                 # pop {pc}
    ]
    stub = b"".join(struct.pack("<I", w) for w in words)
    print("stub:", stub.hex(), f"({len(stub)} B)")

    os.makedirs(args.outdir, exist_ok=True)
    open(os.path.join(args.outdir, "da1boot_stub.bin"), "wb").write(stub)
    files = []
    for i, w in enumerate(words):
        dst = HANDLER_VA + 4 * i
        out = os.path.join(args.outdir, f"db_{i:02d}.bin")
        cmd = [os.path.join(ROOT, "mtkclient/.venv/bin/python"),
               os.path.join(ROOT, "brom_da_test/build_l1_stub.py"),
               "--mode", "patchcpy29", "--s", "0x1c000",
               "--dst", hex(dst), "--word", hex(w), "--out", out]
        r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
        assert r.returncode == 0 and "verify OK" in r.stdout, r.stdout + r.stderr
        files.append(out)
        print(f"{os.path.relpath(out, ROOT)}  {dst:#x} <- {w:08x}")
    print("L1_ROUND3_FILE=" + ",".join(files))
    return 0


if __name__ == "__main__":
    sys.exit(main())
