#!/usr/bin/env python3
"""Build the 3fj round list (offline) — 3fg + runtime USB profile words in the served image.

3fg result (r0 = sb = DA2 ctx): TR0 → CMD:DOWNLOAD-FILE → OK@0x65314 → chunks
0..97 acked, chunk 98 (VA 0x40062000–0x40062FFF) timed out.  Chunk 98 zeros
the DA2's USB profile at 0x40062650..0x4006265c (image has 0, the running DA2
has profile init 0x40009f38's USB-branch values = [0x62668], [0x6266c],
[0x6266c], [0x62678]) → the DA's next ack write breaks.
3fh (r0 = DA1 ctx 0x266f30): the request went out via the DA1's write cb, but
the DA1's raw USB read ([0x266f48]) never got the host's frames → timeout at
OK@0x65314.  So keep the DA2 ctx.

3fj = 3fg (simple TR0/TR1 trampoline, r0 = sb) with the served image patched:
DA_BR_custom_rt.bin = DA_BR_custom.bin with the 4 profile words at
0x40062650..0x4006265c filled with the runtime values; the hs_00..07 slot
words carry sha256 of the patched DA2 part.  Run with
L1_DA2_FILE=brom_da_test/DA_BR_custom_rt.bin.
"""
import hashlib
import os
import struct
import subprocess

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM

ROOT = os.environ.get("TAIKO_ROOT", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PY = os.path.join(ROOT, "mtkclient/.venv/bin/python")
STUB = os.path.join(ROOT, "brom_da_test/build_l1_stub.py")
OUTDIR = os.path.join(ROOT, "brom_da_test/da1boot/d48stub")
LIST_OUT = os.path.join(ROOT, "brom_da_test/da1boot/l2run3fj/files.txt")
DA2_SRC = os.path.join(ROOT, "brom_da_test/DA_BR_custom.bin")
DA2_FILE = os.path.join(ROOT, "brom_da_test/DA_BR_custom_rt.bin")
DA2_OFF, DA2_LEN = 0x69814, 0x65314
# runtime-written USB profile words at 0x40062650..0x4006265c (profile init
# 0x40009f38 USB branch copies [0x62668],[0x6266c],[0x6266c],[0x62678]); the
# image has zeros there and the DA2 download overwrites them at chunk 98.
RT_PROFILE = [
    (0x40062650, 0x40035D88),  # read
    (0x40062654, 0x40035D60),  # write
    (0x40062658, 0x40035D60),  # write (log-USB sender uses this)
    (0x4006265C, 0x4003573C),  # init/connect
]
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
]
EXPECT = [
    "push {r0, r1, lr}", "movw r0, #0x50a0", "movt r0, #0x4007",
    "movw ip, #0x8fc8", "movt ip, #0x4000", "blx ip", "pop {r0, r1, lr}",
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
    d = bytearray(open(DA2_SRC, "rb").read())
    for va, val in RT_PROFILE:
        struct.pack_into("<I", d, DA2_OFF + (va - 0x40000000), val)
    open(DA2_FILE, "wb").write(bytes(d))
    d = bytes(d)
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
    build_one("tis.bin", "tlbiis")          # DSB+TLBIALLIS+ISB: mmufix3's bare TLBIALL was not enough
    names.append("tis.bin")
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
    names.append("tis.bin")
    names.append("ici.bin")
    # readback probes (their own rounds run before the call-site patch):
    # DA1 heap state + log globals, pre-reset
    for name, src_addr in (
        ("rbLvl.bin", 0x2D714),     # log level (aligned)
        ("rbFlg.bin", 0x2D718),     # log flags (aligned)
        ("rbSent.bin", 0x2D1050),   # heap sentinel word: 0x50 if 0x2d1050 (aligned)
        ("rbHead.bin", 0x2D1055),   # [0x2d1054] byte1: 0x80 if head=0x2e8000 (unaligned)
        ("rbLogp.bin", 0x2D1036),   # [0x2d1034] byte2: 0x2e if logbuf in heap (unaligned)
    ):
        build_one(name, "readback2", src_addr, TM)
        names.append(name)
    # call-site patch LAST (the next command is the harness's BOOT-TO xml)
    build_one("lit.bin", "patchcpy29m", 0x4000A5D8, TRAMP)
    names.append("lit.bin")
    build_one("ldr.bin", "patchcpy29m", 0x4000A5E4, LDR_PC)
    names.append("ldr.bin")
    os.remove(os.path.join(OUTDIR, "tbl_template.bin"))
    paths = ["brom_da_test/da1boot/d48stub/" + n for n in names]
    os.makedirs(os.path.dirname(LIST_OUT), exist_ok=True)
    open(LIST_OUT, "w").write(",".join(paths))
    print(f"wrote {LIST_OUT} ({len(paths)} rounds)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
