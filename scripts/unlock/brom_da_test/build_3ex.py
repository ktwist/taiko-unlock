#!/usr/bin/env python3
"""Build the 3ex round list (offline) — 3ew + readback probes after the L2 switch.

3ew built the L2 table, switched L1[0] (0x400673C0 = 0x42000003), ran mmufix3
(high=0 + TLBIALL) and g1/g0/d0 fine, but c0 (DPC cb = 0x201244) still hung
after "DPC CALL".  This run repeats the setup and adds readback2 probes
(the 3et method: load a word, strb its low byte into the CMD:START xml tail
at 0x4004E5C0, visible in the same round's CMD:START frame) to see which
piece is off before the call:

  rb1: [0x400673C0] -> expect 0x03  (L1[0] low = 0x42000003)
  rb2: [0x42000008] -> expect 0x05  (table entry 1 low = 0x200405)
  rb3: [0x201244]   -> expect 0x41  (w0 = 0xE3A00041 = mov r0, #0x41)
  rb4: [0x4200000C] -> expect 0x00  (table entry 1 high = 0; truncates the frame)

Rounds (`d36stub`, patchcpy29m 64 B unless noted): nop; w0 0x201244 =
0xE3A00041; w1 0x201248 = 0xE12FFF1E; 1024 table words @0x42000000; l1low
0x400673C0 = 0x42000003; mmufix3; g1 2; g0 0; rb1; rb2; rb3; rb4; d0 0;
c0 0x400673EC = 0x00201244 LAST.

Run: L1_DA1BOOT=1 L1_DA1BOOT_INFO=1 L1_ROUND3_FILE="$(cat brom_da_test/da1boot/l2run3ex/files.txt)" \
     ./brom_da_test/run_l1.sh 3ex
"""
import os
import struct
import subprocess

ROOT = os.environ.get("TAIKO_ROOT", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PY = os.path.join(ROOT, "mtkclient/.venv/bin/python")
STUB = os.path.join(ROOT, "brom_da_test/build_l1_stub.py")
OUTDIR = os.path.join(ROOT, "brom_da_test/da1boot/d36stub")
LIST_OUT = os.path.join(ROOT, "brom_da_test/da1boot/l2run3ex/files.txt")
TM = 0x4004E5C0


def patch_word(payload, dst, word):
    p = bytearray(payload)
    struct.pack_into("<I", p, 0x3C, dst & 0xFFFFFFFF)
    lo = word & 0xFFFF
    hi = (word >> 16) & 0xFFFF
    struct.pack_into("<I", p, 0x28, 0xE3000000 | (((lo >> 12) & 0xF) << 16) | (2 << 12) | (lo & 0xFFF))
    struct.pack_into("<I", p, 0x2C, 0xE3400000 | (((hi >> 12) & 0xF) << 16) | (2 << 12) | (hi & 0xFFF))
    return bytes(p)


def build_one(name, mode, dst=0, word=0):
    out = os.path.join(OUTDIR, name)
    cmd = [PY, STUB, "--mode", mode, "--s", "0x1c000",
           "--dst", hex(dst), "--word", hex(word), "--out", out]
    r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    assert r.returncode == 0 and "verify OK" in r.stdout, r.stdout + r.stderr
    return out


def main():
    os.makedirs(OUTDIR, exist_ok=True)
    tmpl = open(build_one("tbl_template.bin", "patchcpy29m", 0x42000000, 0x401), "rb").read()
    names = []
    for name, dst, word in (
        ("nop.bin", 0x4000A5D8, 0xE320F000),
        ("w0.bin", 0x00201244, 0xE3A00041),   # mov r0, #0x41 (low byte 'A')
        ("w1.bin", 0x00201248, 0xE12FFF1E),   # bx lr
    ):
        build_one(name, "patchcpy29m", dst, word)
        names.append(name)
    table = []
    for j in range(512):
        if j == 0:
            low, high = 0x405, 0
        elif j == 1:
            low, high = 0x200405, 0
        else:
            low, high = 0x401 | (j << 21), 0x400000
        table += [low, high]
    for i, w in enumerate(table):
        name = f"tbl_{i:04d}.bin"
        open(os.path.join(OUTDIR, name), "wb").write(patch_word(tmpl, 0x42000000 + 4 * i, w))
        names.append(name)
    build_one("l1low.bin", "patchcpy29m", 0x400673C0, 0x42000003)
    names.append("l1low.bin")
    build_one("mmufix3.bin", "mmufix3")
    names.append("mmufix3.bin")
    for name, dst, word in (
        ("g1.bin", 0x4006CA98, 0x00000002),
        ("g0.bin", 0x4006CA94, 0x00000000),
    ):
        build_one(name, "patchcpy29m", dst, word)
        names.append(name)
    for name, src in (
        ("rb1.bin", 0x400673C0),
        ("rb2.bin", 0x42000008),
        ("rb3.bin", 0x201244),
        ("rb4.bin", 0x4200000C),
    ):
        build_one(name, "readback2", src, TM)
        names.append(name)
    for name, dst, word in (
        ("d0.bin", 0x400673E8, 0x00000000),
        ("c0.bin", 0x400673EC, 0x00201244),
    ):
        build_one(name, "patchcpy29m", dst, word)
        names.append(name)
    os.remove(os.path.join(OUTDIR, "tbl_template.bin"))
    paths = ["brom_da_test/da1boot/d36stub/" + n for n in names]
    os.makedirs(os.path.dirname(LIST_OUT), exist_ok=True)
    open(LIST_OUT, "w").write(",".join(paths))
    print(f"wrote {LIST_OUT} ({len(paths)} rounds)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
