#!/usr/bin/env python3
"""Build the two no-relocation xdata loaders (run 3aq).

  xdata_hop.bin   (56 B) : read ONE frame (the loop code) to 0x68010000, jump there
  xdata_loop.bin  (92 B) : read chunks with read_packet (cap 0x200) to 0x68000000
                           until a 0-length frame (or an error), then jump to
                           0x68000000 (the xdata); r4/r5/r6/lr preserved.

Both are read by handler_x's read_packet (cap 0xFFFF): they are host frames, not
hijack-round payloads (no 13-word / 68 B limit).  No copy loop: the loop code
runs at 0x68010000, above the 0x68000000..0x6800410c xdata region.

  python brom_da_test/build_xdata_loader2.py   -> xdata_hop.bin, xdata_loop.bin
"""
import struct

EXT = 0x40062638          # &{read_packet, write_packet}
HOP_DST = 0x68010000
XDATA = 0x68000000
SP = 13


def movw(rd, imm):
    imm &= 0xFFFF
    return 0xE3000000 | ((imm >> 12) << 16) | (rd << 12) | (imm & 0xFFF)


def movt(rd, imm):
    imm &= 0xFFFF
    return 0xE3400000 | ((imm >> 12) << 16) | (rd << 12) | (imm & 0xFFF)


def ldr(rd, rn):
    return 0xE5900000 | (rn << 16) | (rd << 12)


def mov(rd, rm):
    return 0xE1A00000 | (rd << 12) | rm


def add_imm(rd, rn, imm):
    return 0xE2800000 | (rn << 16) | (rd << 12) | imm


def sub_imm(rd, rn, imm):
    return 0xE2400000 | (rn << 16) | (rd << 12) | imm


def add_reg(rd, rn, rm):
    return 0xE0800000 | (rn << 16) | (rd << 12) | rm


def str_sp(rd):
    return 0xE58D0000 | (rd << 12)


def ldr_sp(rd):
    return 0xE59D0000 | (rd << 12)


def blx(rm):
    return 0xE12FFF30 | rm


def bx(rm):
    return 0xE12FFF10 | rm


def cmp_imm(rd, imm):
    return 0xE3500000 | (rd << 16) | imm


def bcond(cond, addr, tgt):
    return cond | (((tgt - (addr + 8)) >> 2) & 0xFFFFFF)


def stmdb_sp(reglist):
    return 0xE92D0000 | reglist


def ldmia_sp(reglist):
    return 0xE8BD0000 | reglist


def stmdb_sp(reglist):
    return 0xE92D0000 | reglist


def ldmia_sp(reglist):
    return 0xE8BD0000 | reglist


def build_hop():
    return [
        stmdb_sp(0x4010),              # push {r4, lr}   (keep lr for the return)
        movw(0, HOP_DST & 0xFFFF),
        movt(0, HOP_DST >> 16),
        movw(3, 0x1000),              # cap = 0x1000
        sub_imm(SP, SP, 8),
        str_sp(3),
        mov(1, SP),                   # r1 = &cap
        movw(2, EXT & 0xFFFF),
        movt(2, EXT >> 16),
        ldr(2, 2),                    # read_packet
        blx(2),                       # read_packet(HOP_DST, &cap)
        add_imm(SP, SP, 8),
        ldmia_sp(0x4010),              # pop {r4, lr}
        movw(0, HOP_DST & 0xFFFF),
        movt(0, HOP_DST >> 16),
        bx(0),                        # -> loop code at 0x68010000
    ]


def build_hop_noret():
    """Control (run 3at): read the frame to 0x68010000, then return to the handler
    (no jump) with r0 = 0 — tells whether the write at 0x68010000 itself works."""
    return [
        stmdb_sp(0x4010),              # push {r4, lr}
        movw(0, HOP_DST & 0xFFFF),
        movt(0, HOP_DST >> 16),
        movw(3, 0x1000),              # cap = 0x1000
        sub_imm(SP, SP, 8),
        str_sp(3),
        mov(1, SP),                    # r1 = &cap
        movw(2, EXT & 0xFFFF),
        movt(2, EXT >> 16),
        ldr(2, 2),
        blx(2),                        # read_packet(0x68010000, &cap)
        add_imm(SP, SP, 8),
        mov(0, 0),                     # r0 = 0
        ldmia_sp(0x4010),              # pop {r4, lr}
        bx(14),                        # bx lr -> back into handler_x
    ]


def build_loop():
    ins = []
    labels = {}
    fix = []
    a = [0]

    def emit(w):
        ins.append(w(a[0]) if callable(w) else w)
        a[0] += 4

    emit(stmdb_sp(0x4070))            # push {r4, r5, r6, lr}
    emit(sub_imm(SP, SP, 8))
    emit(movw(5, XDATA & 0xFFFF))
    emit(movt(5, XDATA >> 16))
    labels["top"] = a[0]
    emit(movw(4, 0x200))              # cap = 0x200
    emit(str_sp(4))
    emit(mov(0, 5))                   # r0 = dst
    emit(mov(1, SP))                  # r1 = &cap
    emit(movw(2, EXT & 0xFFFF))
    emit(movt(2, EXT >> 16))
    emit(ldr(2, 2))
    emit(blx(2))
    emit(cmp_imm(0, 0))               # read error? (r0 != 0)
    fix.append(("ne", a[0]))
    emit(0)
    emit(ldr_sp(3))                   # r3 = length read
    emit(cmp_imm(3, 0))               # 0-length frame = end of xdata
    fix.append(("eq", a[0]))
    emit(0)
    emit(add_reg(5, 5, 3))            # dst += length
    fix.append(("b", a[0]))
    emit(0)
    labels["done"] = a[0]
    emit(add_imm(SP, SP, 8))
    emit(ldmia_sp(0x4070))            # pop {r4, r5, r6, lr}
    emit(movw(0, XDATA & 0xFFFF))
    emit(movt(0, XDATA >> 16))
    emit(bx(0))                       # -> xdata at 0x68000000
    conds = {"ne": 0x1A000000, "eq": 0x0A000000, "b": 0xEA000000}
    for cond, at in fix:
        ins[at // 4] = bcond(conds[cond], at, labels["done"] if cond != "b" else labels["top"])
    return ins


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1:
        HOP_DST = int(sys.argv[1], 0)          # e.g. 0x68005000
        tag = "_%x" % HOP_DST
        outs = [("xdata_hop" + tag + ".bin", build_hop()),
                ("xdata_hop_noret" + tag + ".bin", build_hop_noret()),
                ("xdata_loop" + tag + ".bin", build_loop())]
    else:
        outs = [("xdata_hop.bin", build_hop()), ("xdata_hop_noret.bin", build_hop_noret()),
                ("xdata_loop.bin", build_loop())]
    for name, ins in outs:
        raw = b"".join(struct.pack("<I", w) for w in ins)
        open("brom_da_test/" + name, "wb").write(raw)
        print(name, len(raw), [hex(w) for w in ins])
