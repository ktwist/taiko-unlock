#!/usr/bin/env python3
"""Emulate a hijack-round payload with unicorn (offline sanity check).

Sets up the round-3 hijack state (C = 0x40075400 with the payload at its
user pointer C + 0xC, the write callback = C, r6 = 0x400674d4, sb =
0x40062638, lr = 0x4000a688) and runs the payload code from C until it
returns to the dispatcher.  Checks the free-list repair, the write-callback
restore and the 0x400023c8 handler body.

  python brom_da_test/sim_stub.py [payload] [--body handler_x.bin]
"""
import argparse
import struct
import sys

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_MODE_LITTLE_ENDIAN, UC_HOOK_CODE
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4,
    UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_R8, UC_ARM_REG_R9,
    UC_ARM_REG_R10, UC_ARM_REG_R11, UC_ARM_REG_R12, UC_ARM_REG_SP, UC_ARM_REG_LR,
    UC_ARM_REG_PC, UC_ARM_REG_CPSR,
)

C = 0x40075400
H = 0x400674E0
SB = 0x40062638
R6 = 0x400674D4
REAL_WRITE = 0x40009AF0
BODY = 0x400023C8
MEMCPY = 0x4004A700
RET = 0x4000A688          # the dispatcher's instruction after the write call

# a byte-wise memcpy that keeps r4-r11 (armv4t safe: ldrb/strb + subs/bne)
MEMCPY_CODE = [
    0xE3A03000,   # mov r3, #0
    0xE3520000,   # cmp r2, #0
    0x012FFF1E,   # bxeq lr
    0xE7D1C003,   # ldrb ip, [r1, r3]
    0xE7C0C003,   # strb ip, [r0, r3]
    0xE2833001,   # add r3, r3, #1
    0xE1530002,   # cmp r3, r2
    0x1AFFFFFA,   # bne loop
    0xE12FFF1E,   # bx lr
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("payload", nargs="?",
                    default="brom_da_test/l1_stub49_patchcpy28_payload.bin")
    ap.add_argument("--body", default="brom_da_test/handler_x.bin")
    args = ap.parse_args()
    payload = open(args.payload, "rb").read()
    body = open(args.body, "rb").read()

    mu = Uc(UC_ARCH_ARM, UC_MODE_ARM | UC_MODE_LITTLE_ENDIAN)
    for base, size in ((0x40000000, 0x1000000), (0x68000000, 0x100000),
                       (0x3FF00000, 0x100000)):
        mu.mem_map(base, size)

    # the hijack's free-list state after the free (hdr = X, Y, S+0xC, 0, 0, S)
    x, y, s = struct.unpack("<III", payload[:12])
    hdr = [x, y, s + 0xC, 0, 0, s]
    mu.mem_write(C, struct.pack("<6I", *hdr))
    mu.mem_write(C + 0xC, payload)
    mu.mem_write(SB, struct.pack("<II", 0x40009B34, C))       # [sb] read, [sb+4] = C
    mu.mem_write(H, struct.pack("<II", C, C))
    mu.mem_write(REAL_WRITE, struct.pack("<I", 0xE12FFF1E))   # bx lr
    mu.mem_write(MEMCPY, struct.pack("<%dI" % len(MEMCPY_CODE), *MEMCPY_CODE))
    mu.mem_write(0x40009B34, struct.pack("<I", 0xE12FFF1E))

    sp = 0x400FF000
    mu.reg_write(UC_ARM_REG_SP, sp)
    mu.reg_write(UC_ARM_REG_R0, 0x50000000)   # the write call's buf
    mu.reg_write(UC_ARM_REG_R1, 0x100)        # the write call's len
    mu.reg_write(UC_ARM_REG_R2, C)
    mu.reg_write(UC_ARM_REG_R3, 0xDEAD0003)
    mu.reg_write(UC_ARM_REG_R4, 0xDEAD0004)
    mu.reg_write(UC_ARM_REG_R5, 0x50000000)
    mu.reg_write(UC_ARM_REG_R6, R6)
    mu.reg_write(UC_ARM_REG_R7, 0xC0010001)
    mu.reg_write(UC_ARM_REG_R8, 0xDEAD0008)
    mu.reg_write(UC_ARM_REG_R9, SB)           # sb
    mu.reg_write(UC_ARM_REG_R10, R6)          # sl
    mu.reg_write(UC_ARM_REG_R11, 0xDEAD000B)
    mu.reg_write(UC_ARM_REG_R12, 0xDEAD000C)
    mu.reg_write(UC_ARM_REG_LR, RET)
    mu.reg_write(UC_ARM_REG_CPSR, 0x60000013)  # SVC, Z clear (cond EQ false)

    trace = []

    def hook(uc, addr, size, _):
        w = int.from_bytes(uc.mem_read(addr, 4), "little")
        trace.append((addr, w))

    mu.hook_add(UC_HOOK_CODE, hook)
    try:
        mu.emu_start(C, RET, count=2000, timeout=2000000)
    except Exception as e:  # noqa: BLE001
        print("emu error:", e)

    pc = mu.reg_read(UC_ARM_REG_PC)
    print(f"stopped at pc={pc:08x} after {len(trace)} instructions")
    h = bytes(mu.mem_read(H, 16))
    print("H[0],H[1],H[2],H[3] =", [hex(v) for v in struct.unpack("<4I", h)])
    sb = bytes(mu.mem_read(SB, 8))
    print("[sb],[sb+4] =", [hex(v) for v in struct.unpack("<2I", sb)])
    got = bytes(mu.mem_read(BODY, len(body)))
    print("body @0x400023c8:", "MATCH" if got == body else f"DIFF {got[:16].hex()}")
    print(f"r0={mu.reg_read(UC_ARM_REG_R0):08x} r1={mu.reg_read(UC_ARM_REG_R1):08x} "
          f"r2={mu.reg_read(UC_ARM_REG_R2):08x} r6={mu.reg_read(UC_ARM_REG_R6):08x} "
          f"sb={mu.reg_read(UC_ARM_REG_R9):08x} r7={mu.reg_read(UC_ARM_REG_R7):08x}")
    ok = (pc == RET and struct.unpack("<2I", sb) == (0x40009B34, REAL_WRITE)
          and struct.unpack("<2I", h[:8]) == (C, C) and got == body)
    print("SIM", "OK" if ok else "FAILED")
    if not ok:
        for a, w in trace[:40]:
            print(f"  {a:08x} {w:08x}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
