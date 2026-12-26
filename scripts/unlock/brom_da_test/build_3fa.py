#!/usr/bin/env python3
"""Build the 3fa round list (offline) — 3ex + w1/L1-high probes + ICIALLU.

3ex verified L1[0] (0x03), table entry 1 (0x05 / high 0) and [0x201244]
(0x41) all landed, yet the DPC call to 0x201244 still hung.

This run adds what was not verified:
  rb1: [0x201248]   -> expect 0x1E  (w1 = 0xE12FFF1E bx lr landed?)
  rb2: [0x201244]   -> expect 0x41  (sanity)
  rb3: [0x400673C4] -> expect 0x00  (L1[0] high after mmufix3; truncates)
and an extra round after mmufix3: `iciflash` (DSB + ICIALLU + ISB) in case
stale I-cache state keeps the DA1 fetch faulting.

Rounds (`d39stub`): nop; w0 0x201244 = 0xE3A00041; w1 0x201248 = 0xE12FFF1E;
1024 table words @0x42000000; l1low 0x400673C0 = 0x42000003; mmufix3;
iciflash; g1 2; g0 0; rm1 entry1->0x40000405; rbA 0x201244 (expect 0x00); rm2 restore 0x200405; rbB 0x201244 (expect 0x41); d0 0;
c0 0x400673EC = 0x00201244 LAST.

Run: L1_DA1BOOT=1 L1_DA1BOOT_INFO=1 L1_ROUND3_FILE="$(cat brom_da_test/da1boot/l2run3fa/files.txt)" \
     ./brom_da_test/run_l1.sh 3fa
"""
import os
import struct
import subprocess

ROOT = os.environ.get("TAIKO_ROOT", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PY = os.path.join(ROOT, "mtkclient/.venv/bin/python")
STUB = os.path.join(ROOT, "brom_da_test/build_l1_stub.py")
OUTDIR = os.path.join(ROOT, "brom_da_test/da1boot/d39stub")
LIST_OUT = os.path.join(ROOT, "brom_da_test/da1boot/l2run3fa/files.txt")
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
        ("w0.bin", 0x00201244, 0xE3A00041),
        ("w1.bin", 0x00201248, 0xE12FFF1E),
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
    build_one("ici.bin", "iciflash")
    names.append("ici.bin")
    for name, dst, word in (
        ("g1.bin", 0x4006CA98, 0x00000002),
        ("g0.bin", 0x4006CA94, 0x00000000),
    ):
        build_one(name, "patchcpy29m", dst, word)
        names.append(name)
    # mapping liveness + TLB flush + mode probe
    build_one("rm1.bin", "patchcpy29m", 0x42000008, 0x40000405)
    names.append("rm1.bin")
    build_one("rbM.bin", "readback2", 0x4200000A, TM)   # rm1 landed? -> 0x00 (old 0x20)
    names.append("rbM.bin")
    build_one("rbA.bin", "readback2", 0x201244, TM)     # live mapping? -> 0x00 (old 0x41)
    names.append("rbA.bin")
    build_one("tis.bin", "tlbiis")                      # DSB+TLBIALLIS+ISB
    names.append("tis.bin")
    build_one("rbA2.bin", "readback2", 0x201244, TM)    # after flush -> 0x00?
    names.append("rbA2.bin")
    build_one("cpsr.bin", "cpsr", 0, TM)                # CPSR mode byte
    names.append("cpsr.bin")
    build_one("rm2.bin", "patchcpy29m", 0x42000008, 0x200405)
    names.append("rm2.bin")
    for name, dst, word in (
        ("d0.bin", 0x400673E8, 0x00000000),
        ("c0.bin", 0x400673EC, 0x00201244),
    ):
        build_one(name, "patchcpy29m", dst, word)
        names.append(name)
    os.remove(os.path.join(OUTDIR, "tbl_template.bin"))
    paths = ["brom_da_test/da1boot/d39stub/" + n for n in names]
    os.makedirs(os.path.dirname(LIST_OUT), exist_ok=True)
    open(LIST_OUT, "w").write(",".join(paths))
    print(f"wrote {LIST_OUT} ({len(paths)} rounds)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
