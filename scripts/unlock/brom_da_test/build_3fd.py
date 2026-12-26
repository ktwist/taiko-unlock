#!/usr/bin/env python3
"""Build the 3fd round list (offline) — 3fc + trampoline markers + probes.

3fc (1051 rounds, all OK) went silent after the BOOT-TO xml: the patched call
site ran (no stock handler log), but no CMD:DOWNLOAD-FILE came.  3fd adds:
  - trampoline markers: log "TR0" (0x40008fc8) before blx 0x201244 and "TR1"
    after it returns, then the jump to 0x40000000 (r0 = 0x2dd768);
  - readback2 probes before the call-site patch: [0x269628] low byte (slot
    digest = 0x01) and [0x40075080] low byte (0x54 = 'T' of "TR0").

3fb fixed the DA1 call path: L2 table @0x42000000 + L1[0] table descriptor +
DCCIMVAC of the table lines + TLBIALLIS makes VA 0x200000-0x3FFFFF map to
PA 0x200000 Normal NC XN=0, and the DPC cb call to 0x201244 returned.

3fd now calls the REAL DA1 cmd_boot_to (0x201244, untouched) the way the DA2
dispatcher calls any command handler:
  - round 1 nop at 0x4000a5d8 removes the [0x4006cab4] skip (as 3fa/3fb);
  - hs_00..07 rewrite the DA1 expected-DA2 hash slot 0x269628 with
    sha256(DA_BR_custom.bin DA2 part) = 0185d632…4eb194;
  - the L2 table maps VA 0x200000-0x3FFFFF -> PA 0x200000 (Normal NC, XN=0)
    and l1low + mmufix3 + dci1 + ici make it live;
  - a trampoline at 0x40075000 (DA2 BSS, proven scratch in 3ea/3ec):
        movw/movt ip, #0x201244 ; blx ip            -> cmd_boot_to(r0=sb, r1=xml)
        movw/movt r0, #0x2dd768 ; movw/movt ip, #0x40000000 ; bx ip
    (after cmd_boot_to returns 0 the 2nd-DA state 0x2dd768 exists; jump to the
    freshly downloaded custom DA2 at 0x40000000 with r0 = state, as the DA1's
    own 0x204044 jump does);
  - the last two rounds patch the dispatcher call site (callr2 style):
    0x4000a5d8 = 0x40075000 (literal; decodes `andmi r5, r7, r0`, r5 is dead
    after the call) and 0x4000a5e4 = 0xE51F2014 (`ldr r2, [pc, #-0x14]`).
    No rounds after these: the next dispatched command is the harness's
    BOOT-TO xml (sent as CMD:SET-HOST-INFO), whose handler call now goes
    0x4000a5e8 `blx r2` -> 0x40075000 -> 0x201244.

Run: L1_DA1BOOT=1 L1_DA1BOOT_INFO=1 L1_ROUND3_FILE="$(cat brom_da_test/da1boot/l2run3fd/files.txt)" \
     ./brom_da_test/run_l1.sh 3fd
"""
import hashlib
import os
import struct
import subprocess

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM

ROOT = os.environ.get("TAIKO_ROOT", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PY = os.path.join(ROOT, "mtkclient/.venv/bin/python")
STUB = os.path.join(ROOT, "brom_da_test/build_l1_stub.py")
OUTDIR = os.path.join(ROOT, "brom_da_test/da1boot/d42stub")
LIST_OUT = os.path.join(ROOT, "brom_da_test/da1boot/l2run3fd/files.txt")
DA2_FILE = os.path.join(ROOT, "brom_da_test/DA_BR_custom.bin")
DA2_OFF, DA2_LEN = 0x69814, 0x65314
TRAMP = 0x40075000
TM = 0x4004E5C0
SLOT = 0x269628
MD = Cs(CS_ARCH_ARM, CS_MODE_ARM)

TRAMP_WORDS = [
    0xE92D4003,  # push {r0, r1, lr}
    0xE3050080,  # movw r0, #0x5080        marker "TR0\n" @0x40075080
    0xE3440007,  # movt r0, #0x4007
    0xE308CFC8,  # movw ip, #0x8fc8        0x40008fc8 log(text)
    0xE344C000,  # movt ip, #0x4000
    0xE12FFF3C,  # blx ip
    0xE8BD4003,  # pop {r0, r1, lr}
    0xE301C244,  # movw ip, #0x1244
    0xE340C020,  # movt ip, #0x0020       ip = 0x00201244
    0xE12FFF3C,  # blx ip                  -> cmd_boot_to(sb, xml)
    0xE3050090,  # movw r0, #0x5090        marker "TR1\n" @0x40075090 (returned)
    0xE3440007,  # movt r0, #0x4007
    0xE308CFC8,  # movw ip, #0x8fc8
    0xE344C000,  # movt ip, #0x4000
    0xE12FFF3C,  # blx ip
    0xE30D0768,  # movw r0, #0xd768
    0xE340002D,  # movt r0, #0x002d       r0 = 0x2dd768 (2nd-DA state)
    0xE300C000,  # movw ip, #0x0000
    0xE344C000,  # movt ip, #0x4000       ip = 0x40000000
    0xE12FFF1C,  # bx ip                  -> fresh custom DA2
]
STRINGS = [
    (TRAMP + 0x80, 0x0A305254),  # "TR0\n"
    (TRAMP + 0x84, 0x00000000),
    (TRAMP + 0x90, 0x0A315254),  # "TR1\n"
    (TRAMP + 0x94, 0x00000000),
]
EXPECT = [
    "push {r0, r1, lr}", "movw r0, #0x5080", "movt r0, #0x4007",
    "movw ip, #0x8fc8", "movt ip, #0x4000", "blx ip", "pop {r0, r1, lr}",
    "movw ip, #0x1244", "movt ip, #0x20", "blx ip",
    "movw r0, #0x5090", "movt r0, #0x4007", "movw ip, #0x8fc8",
    "movt ip, #0x4000", "blx ip", "movw r0, #0xd768", "movt r0, #0x2d",
    "movw ip, #0", "movt ip, #0x4000", "bx ip",
]
LDR_PC = 0xE51F2014  # ldr r2, [pc, #-0x14] -> [0x4000a5d8]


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


def check_insn(word, want):
    ins = list(MD.disasm(struct.pack("<I", word), 0))
    got = f"{ins[0].mnemonic} {ins[0].op_str}" if ins else "?"
    assert got == want, (hex(word), got, want)


def main():
    os.makedirs(OUTDIR, exist_ok=True)
    for w, want in zip(TRAMP_WORDS, EXPECT):
        check_insn(w, want)
    check_insn(LDR_PC, "ldr r2, [pc, #-0x14]")
    ins = list(MD.disasm(struct.pack("<I", TRAMP), 0))
    print("literal 0x40075000 decodes as:", ins[0].mnemonic, ins[0].op_str)
    d = open(DA2_FILE, "rb").read()
    data = d[DA2_OFF:DA2_OFF + DA2_LEN]
    assert len(data) == DA2_LEN
    digest = hashlib.sha256(data).digest()
    print("DA2 sha256:", digest.hex())
    tmpl = open(build_one("tbl_template.bin", "patchcpy29m", 0x42000000, 0x401), "rb").read()
    names = []
    build_one("nop.bin", "patchcpy29m", 0x4000A5D8, 0xE320F000)
    names.append("nop.bin")
    for i in range(8):
        w = struct.unpack("<I", digest[4 * i:4 * i + 4])[0]
        name = f"hs_{i:02d}.bin"
        open(os.path.join(OUTDIR, name), "wb").write(patch_word(tmpl, SLOT + 4 * i, w))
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
    for i, w in enumerate(TRAMP_WORDS):
        name = f"tramp{i}.bin"
        build_one(name, "patchcpy29m", TRAMP + 4 * i, w)
        names.append(name)
    for i, (addr, w) in enumerate(STRINGS):
        name = f"str{i}.bin"
        build_one(name, "patchcpy29m", addr, w)
        names.append(name)
    build_one("dciT.bin", "dcimvac", TRAMP)
    names.append("dciT.bin")
    names.append("ici.bin")
    # readback probes (their own rounds run before the call-site patch)
    build_one("rbSlot.bin", "readback2", SLOT, TM)          # expect 0x01
    names.append("rbSlot.bin")
    build_one("rbTramp.bin", "readback2", TRAMP + 0x80, TM)  # expect 0x54 'T'
    names.append("rbTramp.bin")
    # call-site patch LAST (the next command is the harness's BOOT-TO xml)
    build_one("lit.bin", "patchcpy29m", 0x4000A5D8, TRAMP)
    names.append("lit.bin")
    build_one("ldr.bin", "patchcpy29m", 0x4000A5E4, LDR_PC)
    names.append("ldr.bin")
    os.remove(os.path.join(OUTDIR, "tbl_template.bin"))
    paths = ["brom_da_test/da1boot/d42stub/" + n for n in names]
    os.makedirs(os.path.dirname(LIST_OUT), exist_ok=True)
    open(LIST_OUT, "w").write(",".join(paths))
    print(f"wrote {LIST_OUT} ({len(paths)} rounds)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
