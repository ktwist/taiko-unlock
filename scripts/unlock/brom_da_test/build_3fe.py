#!/usr/bin/env python3
"""Build the 3fe round list (offline) — 3fd + DA1 heap/log probes + heap reset.

3fd result: 1069/1069 rounds OK; probes rbSlot=0x01 (slot written) and
rbTramp='T' (marker written); after the BOOT-TO xml the trampoline logged
TR0 (it ran) but never TR1 -> the DA1 cmd_boot_to hung inside and sent no
CMD:DOWNLOAD-FILE.

3fe:
  - readback2 probes before the call-site patch: [0x2d1054] byte1 (DA1 heap
    head), [0x2d1050] byte1 (sentinel), [0x2d714] (log level), [0x2d718]
    (log flags), [0x2d1034] byte2 (log buffer ptr);
  - trampoline: TR0; call DA1 heap_init 0x20435c (resets sentinel 0x2d1050 +
    head, node 0x2e8000 size 0x100000); zero [0x2d1034] (log buffer ptr);
    TRH; call cmd_boot_to 0x201244; TR1; jump to 0x40000000 with r0=0x2dd768.
"""
import hashlib
import os
import struct
import subprocess

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM

ROOT = os.environ.get("TAIKO_ROOT", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PY = os.path.join(ROOT, "mtkclient/.venv/bin/python")
STUB = os.path.join(ROOT, "brom_da_test/build_l1_stub.py")
OUTDIR = os.path.join(ROOT, "brom_da_test/da1boot/d43stub")
LIST_OUT = os.path.join(ROOT, "brom_da_test/da1boot/l2run3fe/files.txt")
DA2_FILE = os.path.join(ROOT, "brom_da_test/DA_BR_custom.bin")
DA2_OFF, DA2_LEN = 0x69814, 0x65314
TRAMP = 0x40075000
TM = 0x4004E5C0
SLOT = 0x269628
MD = Cs(CS_ARCH_ARM, CS_MODE_ARM)

TRAMP_WORDS = [
    0xE92D4003,  # push {r0, r1, lr}
    0xE30500A0,  # movw r0, #0x50a0        "TR0\n" @0x400750a0
    0xE3440007,  # movt r0, #0x4007
    0xE308CFC8,  # movw ip, #0x8fc8
    0xE344C000,  # movt ip, #0x4000
    0xE12FFF3C,  # blx ip                  -> DA2 log("TR0")
    0xE304C35C,  # movw ip, #0x435c
    0xE340C204,  # movt ip, #0x0204        ip = 0x20435c (DA1 heap_init)
    0xE12FFF3C,  # blx ip                  reset the DA1 heap (sentinel 0x2d1050,
    0xE3012034,  # movw r2, #0x1034        node 0x2e8000 size 0x100000)
    0xE340202D,  # movt r2, #0x2d
    0xE3A03000,  # mov r3, #0
    0xE5823000,  # str r3, [r2]            [0x2d1034] = 0 (log buffer ptr)
    0xE30500C0,  # movw r0, #0x50c0        "TRH\n" @0x400750c0
    0xE3440007,  # movt r0, #0x4007
    0xE308CFC8,  # movw ip, #0x8fc8
    0xE344C000,  # movt ip, #0x4000
    0xE12FFF3C,  # blx ip                  -> DA2 log("TRH")
    0xE8BD4003,  # pop {r0, r1, lr}
    0xE301C244,  # movw ip, #0x1244
    0xE340C020,  # movt ip, #0x0020        ip = 0x00201244
    0xE12FFF3C,  # blx ip                  -> cmd_boot_to(sb, xml)
    0xE30500B0,  # movw r0, #0x50b0        "TR1\n" @0x400750b0 (returned)
    0xE3440007,  # movt r0, #0x4007
    0xE308CFC8,  # movw ip, #0x8fc8
    0xE344C000,  # movt ip, #0x4000
    0xE12FFF3C,  # blx ip                  -> DA2 log("TR1")
    0xE30D0768,  # movw r0, #0xd768
    0xE340002D,  # movt r0, #0x002d        r0 = 0x2dd768 (2nd-DA state)
    0xE300C000,  # movw ip, #0x0000
    0xE344C000,  # movt ip, #0x4000        ip = 0x40000000
    0xE12FFF1C,  # bx ip                  -> fresh custom DA2
]
STRINGS = [
    (TRAMP + 0xA0, 0x0A305254),  # "TR0\n"
    (TRAMP + 0xA4, 0x00000000),
    (TRAMP + 0xB0, 0x0A315254),  # "TR1\n"
    (TRAMP + 0xB4, 0x00000000),
    (TRAMP + 0xC0, 0x0A485254),  # "TRH\n"
    (TRAMP + 0xC4, 0x00000000),
]
EXPECT = [
    "push {r0, r1, lr}", "movw r0, #0x50a0", "movt r0, #0x4007",
    "movw ip, #0x8fc8", "movt ip, #0x4000", "blx ip",
    "movw ip, #0x435c", "movt ip, #0x204", "blx ip",
    "movw r2, #0x1034", "movt r2, #0x2d", "mov r3, #0", "str r3, [r2]",
    "movw r0, #0x50c0", "movt r0, #0x4007", "movw ip, #0x8fc8",
    "movt ip, #0x4000", "blx ip", "pop {r0, r1, lr}",
    "movw ip, #0x1244", "movt ip, #0x20", "blx ip",
    "movw r0, #0x50b0", "movt r0, #0x4007", "movw ip, #0x8fc8",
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
    # readback probes (their own rounds run before the call-site patch):
    # DA1 heap state + log globals, pre-reset
    for name, src_addr in (
        ("rbHead.bin", 0x2D1055),   # [0x2d1054] byte1: 0x80 if head=0x2e8000
        ("rbSent.bin", 0x2D1051),   # [0x2d1050] byte1: 0x10 (sentinel 0x2d1050)
        ("rbLvl.bin", 0x2D714),     # log level
        ("rbFlg.bin", 0x2D718),     # log flags
        ("rbLogp.bin", 0x2D1036),   # [0x2d1034] byte2: 0x2e if logbuf in heap
    ):
        build_one(name, "readback2", src_addr, TM)
        names.append(name)
    # call-site patch LAST (the next command is the harness's BOOT-TO xml)
    build_one("lit.bin", "patchcpy29m", 0x4000A5D8, TRAMP)
    names.append("lit.bin")
    build_one("ldr.bin", "patchcpy29m", 0x4000A5E4, LDR_PC)
    names.append("ldr.bin")
    os.remove(os.path.join(OUTDIR, "tbl_template.bin"))
    paths = ["brom_da_test/da1boot/d43stub/" + n for n in names]
    os.makedirs(os.path.dirname(LIST_OUT), exist_ok=True)
    open(LIST_OUT, "w").write(",".join(paths))
    print(f"wrote {LIST_OUT} ({len(paths)} rounds)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
