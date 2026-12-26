#!/usr/bin/env python3
"""Build the `tlbsync` round payload + the 3de round list (offline, no device).

Run 3dd (3dc list + da1ret0 w0/w1: 0x201244 = mov r0,#0, 0x201248 = bx lr)
is silent: the `blx r2` to 0x201244 does not even return from a 2-word stub.

The DA2's own mmu_map (0x40000d10) always ends with
    bl 0x400007fc   ; mcr p15,0,r0,c8,c7,0   TLBIALL (0xEE080F17)
    dsb sy          ; 0xF57FF04F
    isb sy          ; 0xF57FF06F
(0x40000c48..0x40000c50).  The mmufix3 round does the mcr and then `bx lr`
with NO dsb/isb: the TLB invalidation is not ordered before the fetch at
0x201244 (kmain read the boot args at 0x2dd768, so a Device+XN TLB entry for
0x200000-0x3FFFFF can still be cached; a fault ends in the DA2's own spin at
0x40000a94 = silence).

This round repeats TLBIALL and then DSB/ISB (same sequence as the DA2):
  repair (4) + restore [sb+4] = REAL_WRITE (2) + mcr TLBIALL, dsb sy, isb sy,
  bx lr  = 10 executed words; 3 header + 10 code + 1 lit = 56 B.

3de list = brom_da_test/da1boot/l2run3dd/files.txt with this round inserted
right after da1boot/mmufix3/w.bin (nothing else changed).

Run: mtkclient/.venv/bin/python brom_da_test/build_tlbsync.py
  L1_DA1BOOT=1 L1_ROUND3_FILE=brom_da_test/da1boot/l2run3de/files.txt \
    ./brom_da_test/run_l1.sh 3de
"""
import os
import struct

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM

ROOT = os.environ.get("TAIKO_ROOT", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
X = 0x40062638            # sb (callback struct)
Y = 0x400674E0            # H (free-list sentinel)
S = 0x1C000               # same as the other round-3 payloads
REAL_WRITE = 0x40009AF0
BASE = 0x40075400         # only for the PC-relative literal math
ENTRY = BASE + 0x18
OUT = os.path.join(ROOT, "brom_da_test/da1boot/tlbsync/w.bin")
LIST_3DD = os.path.join(ROOT, "brom_da_test/da1boot/l2run3dd/files.txt")
LIST_3DE = os.path.join(ROOT, "brom_da_test/da1boot/l2run3de/files.txt")


def ldr_lit(rd, insn_addr, lit_addr):
    imm = lit_addr - (insn_addr + 8)
    assert 0 <= imm < 4096 and imm % 4 == 0, (hex(insn_addr), hex(lit_addr), imm)
    return 0xE59F0000 | (rd << 12) | imm


def main():
    code = [
        0xE286300C,                      # add r3, r6, #0xc   H = r6 + 0xc
        0xE593C000,                      # ldr ip, [r3]       ip = C = H[0]
        0xE583C004,                      # str ip, [r3, #4]   H[1] = C
        0xE58C3000,                      # str r3, [ip]       C[0] = H
        ldr_lit(12, ENTRY + 16, ENTRY + 40),  # ldr ip, [pc, #0x10] REAL_WRITE
        0xE589C004,                      # str ip, [sb, #4]   restore write cb
        0xEE080F17,                      # mcr p15,0,r0,c8,c7,0  TLBIALL
        0xF57FF04F,                      # dsb sy
        0xF57FF06F,                      # isb sy
        0xE12FFF1E,                      # bx lr
    ]
    lits = [REAL_WRITE]
    assert len(code) == 10 and len(lits) == 1
    payload = (struct.pack("<III", X, Y, S)
               + struct.pack("<%dI" % len(code), *code)
               + struct.pack("<%dI" % len(lits), *lits))
    assert len(payload) == 56, len(payload)

    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    for i, w in enumerate(code):
        addr = ENTRY + 4 * i
        d = list(md.disasm(struct.pack("<I", w), addr))
        assert d, hex(w)
        print(f"  {addr:08x} {w:08x}  {d[0].mnemonic} {d[0].op_str}")
    assert payload[-4:] == struct.pack("<I", REAL_WRITE)

    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    open(OUT, "wb").write(payload)
    print(f"wrote {OUT} ({len(payload)} B)")

    files = open(LIST_3DD).read().strip().split(",")
    i = files.index("brom_da_test/da1boot/mmufix3/w.bin")
    new = files[:i + 1] + ["brom_da_test/da1boot/tlbsync/w.bin"] + files[i + 1:]
    os.makedirs(os.path.dirname(LIST_3DE), exist_ok=True)
    open(LIST_3DE, "w").write(",".join(new))
    print(f"wrote {LIST_3DE} ({len(new)} rounds; tlbsync after round {i + 1})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
