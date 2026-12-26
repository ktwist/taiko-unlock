#!/usr/bin/env python3
"""Full-protocol sim: the DA1 cmd_boot_to with the DA2's real write_packet and a
scripted host side (text replies: OK / OK@0x... as the harness sends)."""
import struct, sys
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_MODE_LITTLE_ENDIAN, UC_HOOK_CODE, UC_HOOK_MEM_UNMAPPED, UcError
from unicorn.arm_const import *

DA = "<worktree>/brom_da_test/DA_BR.bin"
DA1_VA = 0x1FFF44
DA1_LEN = 0x69814
DA2_OFF = 0x69814
DA2_LEN = 0x65314
BUF = 0x68000000
STACK = 0x68040000
HEAP = 0x68100000
STUB_READ = 0x68080000
STUB_RAW = 0x68080040
REALWP = 0x40009AF0

XML = (b'<?xml version="1.0" encoding="utf-8"?><da><version>1.0</version>'
       b'<command>CMD:SET-HOST-INFO</command><arg><at_address>0x40000000</at_address>'
       b'<jmp_address>0x40000000</jmp_address>'
       b'<source_file>MEM://0x8000000:0x65314</source_file></arg></da>\x00')

def main():
    d = open(DA, "rb").read()
    mu = Uc(UC_ARCH_ARM, UC_MODE_ARM | UC_MODE_LITTLE_ENDIAN)
    mu.mem_map(0x00000000, 0x40000000)
    mu.mem_write(DA1_VA, d[:DA1_LEN])
    mu.mem_map(0x40000000, 0x80000)
    mu.mem_write(0x40000000, d[DA2_OFF:DA2_OFF + DA2_LEN])
    mu.mem_map(0x68000000, 0x200000)
    mu.mem_write(BUF, XML)
    mu.mem_write(STUB_READ, struct.pack("<II", 0xE3A00000, 0xE12FFF1E))
    mu.mem_write(STUB_RAW, struct.pack("<II", 0xE3A00000, 0xE12FFF1E))
    mu.mem_write(0x40062638, struct.pack("<II", STUB_READ, REALWP))
    mu.mem_write(0x40062654, struct.pack("<I", STUB_RAW))
    mu.mem_write(0x40067514, struct.pack("<I", 0x1234))   # current thread
    mu.mem_write(0x4006C54C, struct.pack("<I", 0))        # mutex owner
    # DA1 heap: sentinel 0x2d1050 (+4 head), one node at 0x2d2000, size 0x10000
    node = 0x2D2000
    mu.mem_write(0x2D1050, struct.pack("<II", node, node))
    mu.mem_write(node, struct.pack("<III", 0x2D1050, 0x2D1050, 0x10000))
    import os
    state = {"heap": HEAP, "n": 0, "pending": b"", "readfail": int(os.environ.get("SIM_READFAIL", "0"), 0),
             "replies": [b"OK\x00", b"OK@0x65314\x00", b"OK\x00", b"OK@0x0\x00", b"OK\x00"]}
    frames = []

    def cstr(addr, maxlen=200):
        try:
            return bytes(mu.mem_read(addr, maxlen)).split(b"\0")[0]
        except Exception:
            return b"?"

    def hcode(mu, addr, size, user):
        state["n"] += 1
        if state["n"] > 2000000:
            print("... 2M ins; pc=%#x" % addr); mu.emu_stop(); return
        if addr == STUB_RAW:
            r0 = mu.reg_read(UC_ARM_REG_R0); r1 = mu.reg_read(UC_ARM_REG_R1)
            if r1 == 12:
                magic, typ, ln = struct.unpack("<III", bytes(mu.mem_read(r0, 12)))
                print("RAW hdr len=%#x magic=%#x" % (ln, magic))
            else:
                print("RAW data len=%#x %r" % (r1, bytes(mu.mem_read(r0, min(r1, 40)))))
        elif addr == STUB_READ:
            r0 = mu.reg_read(UC_ARM_REG_R0); r1 = mu.reg_read(UC_ARM_REG_R1)
            if state.get("readfail", 0):
                state["readfail"] -= 1
                print("READ cb buf=%#x -> ERROR (no data)" % r0)
                mu.reg_write(UC_ARM_REG_R0, 1)
                mu.reg_write(UC_ARM_REG_PC, mu.reg_read(UC_ARM_REG_LR))
                return
            rep = state["replies"].pop(0) if state["replies"] else b"OK\x00"
            if r1: mu.mem_write(r1, struct.pack("<I", len(rep)))
            mu.mem_write(r0, rep)
            print("READ cb buf=%#x -> reply %r" % (r0, rep))
            mu.reg_write(UC_ARM_REG_R0, 0)
            mu.reg_write(UC_ARM_REG_PC, mu.reg_read(UC_ARM_REG_LR))
        elif addr == 0x204ccc:
            n = mu.reg_read(UC_ARM_REG_R0)
            a = state["heap"]; state["heap"] += (n + 15) & ~15
            mu.reg_write(UC_ARM_REG_R0, a); mu.reg_write(UC_ARM_REG_PC, mu.reg_read(UC_ARM_REG_LR))
        elif addr == 0x204288:
            mu.reg_write(UC_ARM_REG_PC, mu.reg_read(UC_ARM_REG_LR))
        elif addr in (0x203698, 0x202b28):
            print("LOG(%#x) %r" % (mu.reg_read(UC_ARM_REG_R0), cstr(mu.reg_read(UC_ARM_REG_R0))))
        elif addr == 0x202bf0:
            mu.reg_write(UC_ARM_REG_R0, 4); mu.reg_write(UC_ARM_REG_PC, mu.reg_read(UC_ARM_REG_LR))
        elif addr == 0x40008e40:
            print("PANIC r1=%#x %r" % (mu.reg_read(UC_ARM_REG_R1), cstr(mu.reg_read(UC_ARM_REG_R1))))
        elif addr == 0x24d244:
            r1 = mu.reg_read(UC_ARM_REG_R1)
            try: txt = bytes(mu.mem_read(r1, 16))
            except Exception: txt = b"?"
            print("== 0x24d244 check text %r" % txt)
        elif addr == 0x24d06c:
            print("== 0x24d06c read 1")
        elif addr == 0x24d208:
            print("== 0x24d208 read (0x24d1f0 block)")
        elif addr == 0x24d0f4:
            print("== 0x24d0f4 read 2")
        elif addr == 0x2013b4:
            print("== at 0x2013b4 (return 0xc0010001)")
        elif addr == 0x2013c8:
            print("== at 0x2013c8 (hash/boot path)")

    def hunmap(mu, access, addr, size, value, user):
        print("UNMAPPED access=%d addr=%#x size=%d pc=%#x" % (access, addr, size, mu.reg_read(UC_ARM_REG_PC)))
        return False

    mu.hook_add(UC_HOOK_CODE, hcode)
    mu.hook_add(UC_HOOK_MEM_UNMAPPED, hunmap)
    mu.reg_write(UC_ARM_REG_R0, 0x40062638)
    mu.reg_write(UC_ARM_REG_R1, BUF)
    mu.reg_write(UC_ARM_REG_SP, STACK)
    mu.reg_write(UC_ARM_REG_LR, 0xDEAD0000)
    try:
        mu.emu_start(0x201244, 0xDEAD0000, count=2000000)
    except UcError as e:
        print("UcError", e, "pc=%#x" % mu.reg_read(UC_ARM_REG_PC))
    print("stop pc=%#x r0=%#x after %d ins" % (mu.reg_read(UC_ARM_REG_PC), mu.reg_read(UC_ARM_REG_R0), state["n"]))
    return 0

if __name__ == "__main__":
    sys.exit(main())
