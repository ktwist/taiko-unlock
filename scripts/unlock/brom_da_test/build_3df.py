#!/usr/bin/env python3
"""Build the 3df discriminator list (offline, no device).

3de (3dd list + tlbsync: TLBIALL + DSB/ISB) is still silent: after the BOOT-TO
ack the DA2 sends nothing (the call `blx r2` with r2 = 0x201244 never returns,
or the dispatcher does not get there the way we think).

3df separates "the call site works" from "the DA1-region fetch is the wall":
the call target becomes DA2 code — the SET-HOST-INFO handler body at
0x400023c8 is overwritten with `mov r0,#0; bx lr` (2 patchcpy29 rounds) and
callr2's literal 0x4000a5d8 is set to 0x400023c8 instead of 0x201244
(1 round).  Everything else is the 3de list.

  CMD:END OK -> call site + return + CMD:END write work; the DA1 fetch is
                the wall.
  silence    -> the call-site patch itself (literal / ldr r2 / blx r2) or a
                call into DA2 code is the wall.

Run: mtkclient/.venv/bin/python brom_da_test/build_3df.py
"""
import os
import subprocess

ROOT = os.environ.get("TAIKO_ROOT", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PY = os.path.join(ROOT, "mtkclient/.venv/bin/python")
STUB = os.path.join(ROOT, "brom_da_test/build_l1_stub.py")
OUTDIR = os.path.join(ROOT, "brom_da_test/da1boot/d2stub")
LIST_IN = os.path.join(ROOT, "brom_da_test/da1boot/l2run3de/files.txt")
LIST_OUT = os.path.join(ROOT, "brom_da_test/da1boot/l2run3df/files.txt")

ROUNDS = [
    ("h0.bin", 0x400023C8, 0xE3A00000),    # 0x400023c8 = mov r0,#0
    ("h1.bin", 0x400023CC, 0xE12FFF1E),    # 0x400023cc = bx lr
    ("lit.bin", 0x4000A5D8, 0x400023C8),   # callr2 literal = 0x400023c8
]


def main():
    os.makedirs(OUTDIR, exist_ok=True)
    made = []
    for name, dst, word in ROUNDS:
        out = os.path.join(OUTDIR, name)
        r = subprocess.run([PY, STUB, "--mode", "patchcpy29", "--s", "0x1c000",
                            "--dst", hex(dst), "--word", hex(word), "--out", out],
                           cwd=ROOT, capture_output=True, text=True)
        assert r.returncode == 0 and "verify OK" in r.stdout, r.stdout + r.stderr
        made.append(out)
        print(f"{out}  {hex(dst)} <- {word:08x}")
    files = open(LIST_IN).read().strip().split(",")
    i = files.index("brom_da_test/da1boot/callr2/w0.bin")
    new = files[:i] + ["brom_da_test/da1boot/d2stub/" + n for n, _, _ in ROUNDS] + files[i + 1:]
    os.makedirs(os.path.dirname(LIST_OUT), exist_ok=True)
    open(LIST_OUT, "w").write(",".join(new))
    print(f"wrote {LIST_OUT} ({len(new)} rounds; replaced {i}: callr2/w0.bin)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
