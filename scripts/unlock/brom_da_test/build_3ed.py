#!/usr/bin/env python3
"""Build the 3ed round list (offline, no device) — DPC call, shellcode in
the dispatcher's own page.

3ec (18:46) set dpc->cb = 0x40075000 (BSS) and the DA2 died right after
the d1 round's CMD:END ack: the DPC call fired (silence, no MARK, no
CMD:START).  3ea had shown that the DA2's own reads do not see that BSS
page either (fake registry entry at 0x40075000 never found), so the
shellcode was probably never there.

3ed puts the same shellcode where writes are known to land — the
dispatcher's code page (3co: 0x4000a5ec = nop and 0x4000a5e8 = mov r7,#0
-> CMD:END OK; 3ds: the 0x4000a5d8 / 0x4000a5e4 lit/ldr writes took
effect).  Target: the unused command-read error path at
0x4000a884..0x4000a8a0 (reached only from 0x4000a2e8 `bne 0x4000a884`):

  0x4000a884  push {r4, lr}
  0x4000a888  add r0, pc, #0xc       -> 0x4000a89c "MARK"
  0x4000a88c  mov r1, #5
  0x4000a890  bl 0x40009af0          write_packet("MARK\\0", 5)
  0x4000a894  pop {r4, pc}            -> 0x4000a808 (the dispatcher)
  0x4000a898  nop pad
  0x4000a89c  "MARK"
  0x4000a8a0  "\\0\\0\\0\\0"

Rounds: nop (0x4000a5d8 = nop, as in 3ec) + s0..s7 (the 8 words above)
+ d0 (dpc name 0x400673E8 = 0) + d1 LAST (dpc cb 0x400673EC = 0x4000a884).
The DPC call fires after the d1 round's CMD:END ack (cb != 0; 0x4000a6cc..
0x4000a804: r5 = [0x400673EC], r0 = [0x400673F0], blx r5) and returns to
0x4000a808.  0x4000a72c sets r4 = 0 on that path, so after our shellcode
returns the dispatcher clears the 3 DPC words (0x40001e04), reloads
r4 = 0x40062690 (0x4000a83c) and loops (CMD:START).
Expect: MARK frame (shellcode ran, write_packet works from the DPC
context) then CMD:START; no MARK -> the DPC call itself fails before
0x4000a884.

Run: mtkclient/.venv/bin/python brom_da_test/build_3ed.py
"""
import os
import subprocess

ROOT = os.environ.get("TAIKO_ROOT", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PY = os.path.join(ROOT, "mtkclient/.venv/bin/python")
STUB = os.path.join(ROOT, "brom_da_test/build_l1_stub.py")
OUTDIR = os.path.join(ROOT, "brom_da_test/da1boot/d17stub")
LIST_OUT = os.path.join(ROOT, "brom_da_test/da1boot/l2run3ed/files.txt")

ROUNDS = [
    ("nop.bin", 0x4000A5D8, 0xE320F000),   # nop the bne (as in 3ec)
    ("s0.bin", 0x4000A884, 0xE92D4010),    # push {r4, lr}
    ("s1.bin", 0x4000A888, 0xE28F000C),    # add r0, pc, #0xc -> 0x4000a89c
    ("s2.bin", 0x4000A88C, 0xE3A01005),    # mov r1, #5
    ("s3.bin", 0x4000A890, 0xEBFFFC96),    # bl 0x40009af0  write_packet
    ("s4.bin", 0x4000A894, 0xE8BD8010),    # pop {r4, pc} -> 0x4000a808
    ("s5.bin", 0x4000A898, 0xE1A00000),    # nop pad
    ("s6.bin", 0x4000A89C, 0x4B52414D),    # "MARK"
    ("s7.bin", 0x4000A8A0, 0x00000000),    # "\0\0\0\0"
    ("d0.bin", 0x400673E8, 0x00000000),    # dpc name = 0
    ("d1.bin", 0x400673EC, 0x4000A884),    # dpc cb = shellcode LAST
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
    new = ["brom_da_test/da1boot/d17stub/" + n for n, _, _ in ROUNDS]
    os.makedirs(os.path.dirname(LIST_OUT), exist_ok=True)
    open(LIST_OUT, "w").write(",".join(new))
    print(f"wrote {LIST_OUT} ({len(new)} rounds: nop, s0..s7, d0, d1)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
