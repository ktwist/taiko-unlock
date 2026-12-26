#!/usr/bin/env python3
"""Emulate the run-3aq no-relocation loader chain with unicorn (offline check).

handler_x -> hop (0x68000000) -> loop (0x68010000) -> chunks -> xdata 0x68000000
The fake read_packet at FAKE_READ serves a script of frames (cap check like the
real 0x4002e454: length > cap -> 0xc0010006).
"""
import struct
import sys
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_MODE_LITTLE_ENDIAN, UC_HOOK_CODE
from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
                               UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_SP, UC_ARM_REG_LR,
                               UC_ARM_REG_PC)

EXT = 0x40062638
FAKE_READ = 0x40005000
RET = 0x4000A688


def main():
    hop = open("brom_da_test/xdata_hop.bin", "rb").read()
    loop = open("brom_da_test/xdata_loop.bin", "rb").read()
    chunk1 = struct.pack("<I", 0xE12FFF1E) + bytes(0xFC)       # 256 B, bx lr first
    chunk2 = b"\x42" * 0x100
    frames = [loop, chunk1, chunk2, b""]
    st = {"i": 0, "reads": []}

    mu = Uc(UC_ARCH_ARM, UC_MODE_ARM | UC_MODE_LITTLE_ENDIAN)
    mu.mem_map(0x40000000, 0x100000)
    mu.mem_map(0x68000000, 0x20000)
    mu.mem_write(EXT, struct.pack("<I", FAKE_READ))
    mu.mem_write(0x68000000, hop)

    def on_code(uc, addr, size, _):
        if addr == FAKE_READ:
            dst = uc.reg_read(UC_ARM_REG_R0)
            cap = struct.unpack("<I", uc.mem_read(uc.reg_read(UC_ARM_REG_R1), 4))[0]
            fr = frames[st["i"]] if st["i"] < len(frames) else b""
            st["i"] += 1
            st["reads"].append((hex(dst), cap, len(fr)))
            if len(fr) > cap:
                uc.reg_write(UC_ARM_REG_R0, 0xC0010006)
            else:
                uc.mem_write(uc.reg_read(UC_ARM_REG_R1), struct.pack("<I", len(fr)))
                if fr:
                    uc.mem_write(dst, fr)
                    try:
                        uc.ctl_remove_cache(dst, dst + len(fr))   # the code area was translated
                    except Exception:  # noqa: BLE001
                        pass
                uc.reg_write(UC_ARM_REG_R0, 0)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
        elif addr == RET:
            st["ret"] = True
            uc.emu_stop()

    mu.hook_add(UC_HOOK_CODE, on_code)
    sp = 0x6801F000
    mu.reg_write(UC_ARM_REG_SP, sp)
    mu.reg_write(UC_ARM_REG_LR, RET)
    mu.reg_write(UC_ARM_REG_R0, 0x68000000)     # handler_x's blxeq r0
    try:
        mu.emu_start(0x68000000, RET, count=2000, timeout=2_000_000)
    except Exception as e:  # noqa: BLE001
        print("emu error:", e)
    got = bytes(mu.mem_read(0x68000000, 0x200))
    body = (b"\x1e\xff\x2f\xe1" + bytes(0xFC))
    ok = (mu.reg_read(UC_ARM_REG_PC) == RET and mu.reg_read(UC_ARM_REG_LR) == RET
          and got[:0x100] == body and got[0x100:0x200] == chunk2
          and mu.reg_read(UC_ARM_REG_SP) == sp)
    print("reads:", st["reads"])
    print("pc=%08x sp=%08x lr=%08x r0=%08x" % (
        mu.reg_read(UC_ARM_REG_PC), mu.reg_read(UC_ARM_REG_SP),
        mu.reg_read(UC_ARM_REG_LR), mu.reg_read(UC_ARM_REG_R0)))
    print("xdata @0x68000000:", "MATCH" if got[:0x200] == body + chunk2 else "DIFF " + got[:16].hex())
    print("SIM", "OK" if ok else "FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
