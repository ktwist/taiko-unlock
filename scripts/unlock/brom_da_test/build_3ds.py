#!/usr/bin/env python3
"""Build the 3ds discriminator list (offline, no device).

3dr (nop + body stub `mov r0,#0; mov r7,#0; pop {r4,r5,r6,sl,fp,pc}`) is
CMD:END ERR again: the handler's r0 / r7 never becomes the dispatcher's r7,
and 3do/3dg/3dp gave the same ERR with r0 = 0 / 0xc0010003.  The entry stubs
(3di/3dj/3dk at 0x400023c0) were silent and 3dk's MARK frame never came.
So: either the handler call at 0x4000a5e8 does not reach 0x400023c0 (the
registry entry's handler word is not what we think), or our words are not
what runs there.

3ds (16:53) applied the call-site patch FIRST and died at round 3 (the next
SET-FLASH-POLICY went through the forced r2 = 0x400023c0 -> the stock
SET-HOST-INFO handler -> CMD:END ERR, no DWN-FILE).  3dt = same rounds, the
forced call site LAST.

3dt makes both visible in one run:
  - the handler body (0x400023c8) writes a 5-byte "MARK\\0" frame through
    the ctx write callback ([r0+4], r0 = sb = 0x40062638 at entry), then
    returns r0 = 0 with the stock epilogue (written first, by unpatched
    rounds);
  - then the call site is forced: 0x4000a5d8 = the literal 0x400023c0
    (callr2 style, in place of the `bne`) and 0x4000a5e4 =
    `ldr r2,[pc,#-0x14]` -> r2 = 0x400023c0 whatever [r4,#0x10] holds;
      c8 ldr r2,[r0,#4]   cc add r0,pc,#0x10 (0x400023e4)   d0 mov r1,#5
      d4 blx r2           d8 mov r0,#0                      dc pop {r4,r5,r6,sl,fp,pc}
      e0 nop pad          e4 "MARK"                        e8 0

  MARK frame + CMD:END OK -> forced pointer + stub + return all work: the
                             registry entry's handler word was the wall.
  MARK frame + CMD:END ERR -> the stub ran (MARK seen) but the result is not
                             taken from the handler's r0.
  no MARK                  -> the dispatcher never reaches our handler code
                             even with r2 forced to 0x400023c0.

Run: mtkclient/.venv/bin/python brom_da_test/build_3ds.py
"""
import os
import subprocess

ROOT = os.environ.get("TAIKO_ROOT", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PY = os.path.join(ROOT, "mtkclient/.venv/bin/python")
STUB = os.path.join(ROOT, "brom_da_test/build_l1_stub.py")
OUTDIR = os.path.join(ROOT, "brom_da_test/da1boot/d9stub")
LIST_IN = os.path.join(ROOT, "brom_da_test/da1boot/l2run3dr/files.txt")
LIST_OUT = os.path.join(ROOT, "brom_da_test/da1boot/l2run3dt/files.txt")

ROUNDS = [
    ("m0.bin", 0x400023C8, 0xE5902004),    # ldr r2, [r0, #4]
    ("m1.bin", 0x400023CC, 0xE28F0010),    # add r0, pc, #0x10 -> 0x400023e4
    ("m2.bin", 0x400023D0, 0xE3A01005),    # mov r1, #5
    ("m3.bin", 0x400023D4, 0xE12FFF32),    # blx r2   -> write_packet("MARK\0", 5)
    ("m4.bin", 0x400023D8, 0xE3A00000),    # mov r0, #0
    ("m5.bin", 0x400023DC, 0xE8BD8C70),    # pop {r4,r5,r6,sl,fp,pc}
    ("m6.bin", 0x400023E0, 0xE1A00000),    # nop pad
    ("m7.bin", 0x400023E4, 0x4B52414D),    # "MARK"
    ("m8.bin", 0x400023E8, 0x00000000),    # "\0\0\0\0"
    ("lit.bin", 0x4000A5D8, 0x400023C0),   # callr2 literal r2 = 0x400023c0 (in place of bne) LAST
    ("ldr.bin", 0x4000A5E4, 0xE51F2014),   # ldr r2, [pc, #-0x14] LAST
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
    assert files[-4:] == [
        "brom_da_test/da1boot/d3stub/nop.bin",
        "brom_da_test/da1boot/d8stub/q0.bin",
        "brom_da_test/da1boot/d8stub/q1.bin",
        "brom_da_test/da1boot/d8stub/q2.bin",
    ], files[-4:]
    new = files[:-4] + ["brom_da_test/da1boot/d9stub/" + n for n, _, _ in ROUNDS]
    os.makedirs(os.path.dirname(LIST_OUT), exist_ok=True)
    open(LIST_OUT, "w").write(",".join(new))
    print(f"wrote {LIST_OUT} ({len(new)} rounds; 3dr tail dropped)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
