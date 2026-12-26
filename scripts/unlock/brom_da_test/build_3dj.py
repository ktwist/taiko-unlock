#!/usr/bin/env python3
"""Build the 3dj list (offline, no device).

3di (stub at the handler ENTRY 0x400023c0 = mov r0,#0; bx lr) is silent,
while 3dg/3dh (body 0x400023c8 = mov r0,#0; pop ...) gave CMD:END ERR.
So patching 0x400023c0 changes the outcome -> that code does run, but the
`bx lr` return does not come back to the dispatcher, while the push/pop
return did.

3dj classifies the LR without relying on it: the stub writes at 0x400023c0
(replacing the handler entry), compares lr with 0x4000a5ec (the dispatcher's
return address after `blx r2`), returns r0 = 0 (equal) or 1 (not), and always
jumps to 0x4000a5ec itself:

  0x400023c0 movw r3, #0xa5ec
  0x400023c4 movt r3, #0x4000        ; r3 = 0x4000a5ec
  0x400023c8 cmp  lr, r3
  0x400023cc moveq r0, #0
  0x400023d0 movne r0, #1
  0x400023d4 movw r12, #0xa5ec
  0x400023d8 movt r12, #0x4000
  0x400023dc bx   r12

  CMD:END OK  -> lr == 0x4000a5ec (the call site is the `blx r2`; then the
                 3dg/3dh ERR is not about the return path).
  CMD:END ERR -> lr != 0x4000a5ec (the handler is called from somewhere else).
"""
import os
import subprocess

ROOT = os.environ.get("TAIKO_ROOT", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PY = os.path.join(ROOT, "mtkclient/.venv/bin/python")
STUB = os.path.join(ROOT, "brom_da_test/build_l1_stub.py")
OUTDIR = os.path.join(ROOT, "brom_da_test/da1boot/d5stub")
LIST_IN = os.path.join(ROOT, "brom_da_test/da1boot/l2run3di/files.txt")
LIST_OUT = os.path.join(ROOT, "brom_da_test/da1boot/l2run3dj/files.txt")

WORDS = [
    0xE30A35EC,   # movw r3, #0xa5ec
    0xE3443000,   # movt r3, #0x4000
    0xE15E0003,   # cmp  lr, r3
    0x03A00000,   # moveq r0, #0
    0x13A00001,   # movne r0, #1
    0xE30AC5EC,   # movw r12, #0xa5ec
    0xE344C000,   # movt r12, #0x4000
    0xE12FFF1C,   # bx   r12
]


def main():
    os.makedirs(OUTDIR, exist_ok=True)
    names = []
    for i, w in enumerate(WORDS):
        name = f"w{i}.bin"
        out = os.path.join(OUTDIR, name)
        r = subprocess.run([PY, STUB, "--mode", "patchcpy29", "--s", "0x1c000",
                            "--dst", hex(0x400023C0 + 4 * i), "--word", hex(w),
                            "--out", out], cwd=ROOT, capture_output=True, text=True)
        assert r.returncode == 0 and "verify OK" in r.stdout, r.stdout + r.stderr
        print(f"{out}  {hex(0x400023C0 + 4 * i)} <- {w:08x}")
        names.append("brom_da_test/da1boot/d5stub/" + name)
    files = open(LIST_IN).read().strip().split(",")
    assert files[-2].endswith("d4stub/e0.bin") and files[-1].endswith("d4stub/e1.bin"), files[-2:]
    new = files[:-2] + names
    os.makedirs(os.path.dirname(LIST_OUT), exist_ok=True)
    open(LIST_OUT, "w").write(",".join(new))
    print(f"wrote {LIST_OUT} ({len(new)} rounds; handler stub at 0x400023c0, 8 words)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
