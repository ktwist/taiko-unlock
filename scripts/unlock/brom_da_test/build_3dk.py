#!/usr/bin/env python3
"""Build the 3dk list (offline, no device).

3di/3dj (stub at the handler ENTRY 0x400023c0) are silent after the ack, while
3dg/3dh (body at 0x400023c8) gave CMD:END ERR.  The stub in 3dj returned to
0x4000a5ec itself and still got no CMD:END - so either the entry code does not
run, or the dispatcher does not continue after it.

3dk makes the handler stub itself visible: the stub writes a 4-byte text frame
"MARK" through the write callback ([sb+4] = write_packet), so the host sees it
immediately after the ack, before any CMD:END:

  0x400023c0 ldr r2, [sb, #4]     ; write_packet
  0x400023c4 add r0, pc, #0x10    ; -> 0x400023dc ("MARK\0")
  0x400023c8 mov r1, #5
  0x400023cc blx r2
  0x400023d0 mov r0, #0
  0x400023d4 bx  lr
  0x400023d8 mov r0, r0           (pad)
  0x400023dc "MARK"  +  0x400023e0 0

  a "MARK" frame right after the ack -> 0x400023c0 is the code that runs.
  nothing                            -> the entry code never runs.
"""
import os
import subprocess

ROOT = os.environ.get("TAIKO_ROOT", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PY = os.path.join(ROOT, "mtkclient/.venv/bin/python")
STUB = os.path.join(ROOT, "brom_da_test/build_l1_stub.py")
OUTDIR = os.path.join(ROOT, "brom_da_test/da1boot/d6stub")
LIST_IN = os.path.join(ROOT, "brom_da_test/da1boot/l2run3dj/files.txt")
LIST_OUT = os.path.join(ROOT, "brom_da_test/da1boot/l2run3dk/files.txt")

WORDS = [
    0xE5992004,   # ldr r2, [sb, #4]   (sb = r9)
    0xE28F0010,   # add r0, pc, #0x10  -> 0x400023dc
    0xE3A01005,   # mov r1, #5
    0xE12FFF32,   # blx r2
    0xE3A00000,   # mov r0, #0
    0xE12FFF1E,   # bx lr
    0xE1A00000,   # mov r0, r0
    0x4B52414D,   # "MARK"
    0x00000000,   # "\0\0\0\0"
]


def main():
    os.makedirs(OUTDIR, exist_ok=True)
    names = []
    for i, w in enumerate(WORDS):
        name = f"k{i}.bin"
        out = os.path.join(OUTDIR, name)
        r = subprocess.run([PY, STUB, "--mode", "patchcpy29", "--s", "0x1c000",
                            "--dst", hex(0x400023C0 + 4 * i), "--word", hex(w),
                            "--out", out], cwd=ROOT, capture_output=True, text=True)
        assert r.returncode == 0 and "verify OK" in r.stdout, r.stdout + r.stderr
        print(f"{out}  {hex(0x400023C0 + 4 * i)} <- {w:08x}")
        names.append("brom_da_test/da1boot/d6stub/" + name)
    files = open(LIST_IN).read().strip().split(",")
    assert all("d5stub/" in f for f in files[-8:]), files[-8:]
    new = files[:-8] + names
    os.makedirs(os.path.dirname(LIST_OUT), exist_ok=True)
    open(LIST_OUT, "w").write(",".join(new))
    print(f"wrote {LIST_OUT} ({len(new)} rounds; MARK stub at 0x400023c0, 9 words)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
