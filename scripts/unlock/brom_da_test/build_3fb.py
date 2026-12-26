#!/usr/bin/env python3
"""Build the 3fb round list (offline) — D-cache clean of the page-table lines.

3fa result: rm1 landed in the L2 table (rbM [0x4200000A] = 0x00) but rbA
[0x201244] was still 0x41 both before and after TLBIALLIS, and cpsr = 0x53
(SVC).  Root cause found in the DA2 boot code: 0x400009a4 enables the MMU
(0x40000ddc) and then tail-calls 0x4000023c cache_enable(3) — SCTLR I/C are
ON.  Page-table walks use TTBCR IRGN0/ORGN0 = WBWA (cacheable, 0xB5003500),
while our table writes are Normal NC stores: the walker keeps reading the
stale cached L1[0] line (the old 1 GB block), so the new L2 table is never
consulted and TLBIALL/TLBIALLIS only re-walk into the same cached line.

Rounds (`d40stub`):
  nop; w0 0x201244 = mov r0,#0x41; w1 0x201248 = bx lr;
  1024 table words @0x42000000 (0 = 0x405/0, 1 = 0x200405/0,
  j>=2 = 0x401|(j<<21) / 0x400000); l1low 0x400673C0 = 0x42000003;
  mmufix3 (0x400673C4 = 0 + TLBIALL); dci1 DCCIMVAC 0x400673C0; iciflash;
  g1 2; g0 0;
  probes: mrcbyte SCTLR (c1,c0,0), mrcbyte TTBR0 (c2,c0,0),
          mrcbyte3 TTBCR (c2,c0,2 -> byte 3, EAE bit);
  rm1 entry1->0x40000405; rbM [0x4200000A] (expect 0x00); rbA [0x201244]
  (expect 0x41, stale); dci2 DCCIMVAC 0x42000000; tlbiis; rbA2 [0x201244]
  (expect 0x00 -> mapping live); rm2 restore 0x200405; dci2; tlbiis;
  rbB [0x201244] (expect 0x41); iciflash; d0 0; c0 cb = 0x00201244 LAST.

Run: L1_DA1BOOT=1 L1_DA1BOOT_INFO=1 L1_ROUND3_FILE="$(cat brom_da_test/da1boot/l2run3fb/files.txt)" \
     ./brom_da_test/run_l1.sh 3fb
"""
import os
import struct
import subprocess

ROOT = os.environ.get("TAIKO_ROOT", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PY = os.path.join(ROOT, "mtkclient/.venv/bin/python")
STUB = os.path.join(ROOT, "brom_da_test/build_l1_stub.py")
OUTDIR = os.path.join(ROOT, "brom_da_test/da1boot/d40stub")
LIST_OUT = os.path.join(ROOT, "brom_da_test/da1boot/l2run3fb/files.txt")
TM = 0x4004E5C0
MRC_SCTLR = 0xEE112F10   # mrc p15,0,r2,c1,c0,0
MRC_TTBR0 = 0xEE122F10   # mrc p15,0,r2,c2,c0,0
MRC_TTBCR = 0xEE122F50   # mrc p15,0,r2,c2,c0,2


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
    build_one("dci1.bin", "dcimvac", 0x400673C0)
    names.append("dci1.bin")
    build_one("ici.bin", "iciflash")
    names.append("ici.bin")
    for name, dst, word in (
        ("g1.bin", 0x4006CA98, 0x00000002),
        ("g0.bin", 0x4006CA94, 0x00000000),
    ):
        build_one(name, "patchcpy29m", dst, word)
        names.append(name)
    # CP15 probes (SCTLR low byte, TTBR0 low byte, TTBCR >> 24)
    for name, mrc in (
        ("pS.bin", MRC_SCTLR),
        ("pT.bin", MRC_TTBR0),
    ):
        build_one(name, "mrcbyte", TM, mrc)
        names.append(name)
    build_one("pC.bin", "mrcbyte3", TM, MRC_TTBCR)
    names.append("pC.bin")
    # mapping liveness + D-cache clean + TLB flush
    build_one("rm1.bin", "patchcpy29m", 0x42000008, 0x40000405)
    names.append("rm1.bin")
    build_one("rbM.bin", "readback2", 0x4200000A, TM)   # rm1 landed? -> 0x00
    names.append("rbM.bin")
    build_one("rbA.bin", "readback2", 0x201244, TM)     # stale map -> 0x41
    names.append("rbA.bin")
    build_one("dci2.bin", "dcimvac", 0x42000000)        # clean the L2 line
    names.append("dci2.bin")
    build_one("tis.bin", "tlbiis")                      # DSB+TLBIALLIS+ISB
    names.append("tis.bin")
    build_one("rbA2.bin", "readback2", 0x201244, TM)    # live map -> 0x00
    names.append("rbA2.bin")
    build_one("rm2.bin", "patchcpy29m", 0x42000008, 0x200405)
    names.append("rm2.bin")
    names.append("dci2.bin")
    names.append("tis.bin")
    build_one("rbB.bin", "readback2", 0x201244, TM)     # restored -> 0x41
    names.append("rbB.bin")
    names.append("ici.bin")
    for name, dst, word in (
        ("d0.bin", 0x400673E8, 0x00000000),
        ("c0.bin", 0x400673EC, 0x00201244),
    ):
        build_one(name, "patchcpy29m", dst, word)
        names.append(name)
    os.remove(os.path.join(OUTDIR, "tbl_template.bin"))
    paths = ["brom_da_test/da1boot/d40stub/" + n for n in names]
    os.makedirs(os.path.dirname(LIST_OUT), exist_ok=True)
    open(LIST_OUT, "w").write(",".join(paths))
    print(f"wrote {LIST_OUT} ({len(paths)} rounds)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
