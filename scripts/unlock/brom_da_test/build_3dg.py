#!/usr/bin/env python3
"""Build the 3dg discriminator list (offline, no device).

3de (callr2 -> DA1 stub) and 3df (callr2 -> DA2 stub 0x400023c8) are both
silent after the BOOT-TO ack.  So the call-site hijack (literal at
0x4000a5d8 in place of the `bne` + `ldr r2,[pc,#-0x14]` at 0x4000a5e4)
gives no CMD:END even when the target is DA2 code.

3dg removes the call-site patch and tests the dispatcher path itself:
  - nop the skip (`bne 0x4000a5f0` at 0x4000a5d8) -> the handler is called
    through the STOCK `ldr r2,[r4,#0x10]`;
  - the SET-HOST-INFO handler body (0x400023c8) becomes a clean
    `mov r0,#0; pop {r4,r5,r6,sl,fp,pc}` (the handler prologue at
    0x400023c0 pushes {r4,r5,r6,sl,fp,lr}, so the pop restores sp and
    returns to the caller with r0 = 0).
  Everything else = the 3de list (L2 table, L1[0], mmufix3, tlbsync,
  da1ret0), minus callr2 w0/w1.

  CMD:END OK -> the dispatcher post-ack path works; the call-site patch
                (or the call itself) is the wall.
  silence    -> the ack is not followed by the handler we think (lookup
                found another entry, or the frame after the ack is lost).
"""
import os
import subprocess

ROOT = os.environ.get("TAIKO_ROOT", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PY = os.path.join(ROOT, "mtkclient/.venv/bin/python")
STUB = os.path.join(ROOT, "brom_da_test/build_l1_stub.py")
OUTDIR = os.path.join(ROOT, "brom_da_test/da1boot/d3stub")
LIST_IN = os.path.join(ROOT, "brom_da_test/da1boot/l2run3de/files.txt")
LIST_OUT = os.path.join(ROOT, "brom_da_test/da1boot/l2run3dg/files.txt")

ROUNDS = [
    ("nop.bin", 0x4000A5D8, 0xE320F000),   # nop the dispatcher's bne
    ("h0.bin", 0x400023C8, 0xE3A00000),    # 0x400023c8 = mov r0,#0
    ("h1.bin", 0x400023CC, 0xE8BD8C70),    # 0x400023cc = pop {r4,r5,r6,sl,fp,pc}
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
    while files[-1].endswith(("callr2/w0.bin", "callr2/w1.bin")):
        files.pop()
    new = files + ["brom_da_test/da1boot/d3stub/" + n for n, _, _ in ROUNDS]
    os.makedirs(os.path.dirname(LIST_OUT), exist_ok=True)
    open(LIST_OUT, "w").write(",".join(new))
    print(f"wrote {LIST_OUT} ({len(new)} rounds; callr2 w0/w1 dropped)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
