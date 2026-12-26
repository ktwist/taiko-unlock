#!/usr/bin/env python3
"""Emulate the DA1 cmd_boot_to (0x201244) called from the DA2 dispatcher context.

DA1 image (file 0..0x69814) at VA 0x1FFF44 (same as on the device), DA2 image at
0x40000000, XML buffer at 0x68000000, stack at 0x68040000, malloc hook (DA1
0x204ccc -> bump allocator in 0x68100000), log hooks print the DA1's messages.
"""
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
STUB_WRITE = 0x68080020

XML = (b'<?xml version="1.0" encoding="utf-8"?><da><version>1.0</version>'
       b'<command>CMD:SET-HOST-INFO</command><arg><at_address>0x40000000</at_address>'
       b'<jmp_address>0x40000000</jmp_address>'
       b'<source_file>MEM://0x8000000:0x65314</source_file></arg></da>\x00')

def main():
    d = open(DA, "rb").read()
    mu = Uc(UC_ARCH_ARM, UC_MODE_ARM | UC_MODE_LITTLE_ENDIAN)
    mu.mem_map(0x00000000, 0x40000000)   # the DA2 maps 0..0x40000000 identity
    mu.mem_write(DA1_VA, d[:DA1_LEN])
    mu.mem_map(0x40000000, 0x80000)
    mu.mem_write(0x40000000, d[DA2_OFF:DA2_OFF + DA2_LEN])
    mu.mem_map(0x68000000, 0x200000)
    mu.mem_write(BUF, XML)
    mu.mem_write(STUB_READ, struct.pack("<II", 0xE3A00000, 0xE12FFF1E))   # mov r0,#0; bx lr
    mu.mem_write(STUB_WRITE, struct.pack("<II", 0xE3A00000, 0xE12FFF1E))
    mu.mem_write(0x40062638, struct.pack("<II", STUB_READ, STUB_WRITE))
    state = {"heap": HEAP, "n": 0}
    # DA1 heap: sentinel at 0x2d1050 (head at 0x2d1054), one free node at 0x2d2000
    node = 0x2D2000
    d1b = bytearray(mu.mem_read(0x2D1000, 0x2000))
    mu.mem_write(0x2D1050, struct.pack("<II", node, node))
    mu.mem_write(node, struct.pack("<III", 0x2D1050, 0x2D1050, 0x100000))

    def cstr(addr, maxlen=200):
        try:
            b = bytes(mu.mem_read(addr, maxlen))
            return b.split(b"\0")[0]
        except Exception:
            return b"?"

    def hcode(mu, addr, size, user):
        state["n"] += 1
        if state["n"] > 300000:
            print("... 300000 ins; pc=%#x" % addr); mu.emu_stop(); return
        if addr == STUB_WRITE:
            r0 = mu.reg_read(UC_ARM_REG_R0); r1 = mu.reg_read(UC_ARM_REG_R1)
            print("WRITE cb buf=%#x len=%#x %r" % (r0, r1, cstr(r0, min(r1, 80))))
        elif addr == STUB_READ:
            print("READ cb buf=%#x cap=%#x" % (mu.reg_read(UC_ARM_REG_R0), mu.reg_read(UC_ARM_REG_R1)))
        elif addr == 0x204ccc:      # DA1 malloc(n)
            n = mu.reg_read(UC_ARM_REG_R0)
            a = state["heap"]; state["heap"] += (n + 15) & ~15
            print("MALLOC %#x -> %#x" % (n, a))
            mu.reg_write(UC_ARM_REG_R0, a)
            mu.reg_write(UC_ARM_REG_PC, mu.reg_read(UC_ARM_REG_LR))
        elif addr == 0x204288:      # DA1 free(p)
            print("FREE %#x" % mu.reg_read(UC_ARM_REG_R0))
            mu.reg_write(UC_ARM_REG_PC, mu.reg_read(UC_ARM_REG_LR))
        elif addr in (0x203698, 0x202b28):   # DA1 log(fmt, ...)
            fmt = mu.reg_read(UC_ARM_REG_R0)
            print("LOG(%#x) %r" % (fmt, cstr(fmt)))
        elif addr == 0x202bf0:      # log level
            mu.reg_write(UC_ARM_REG_R0, 4)
            mu.reg_write(UC_ARM_REG_PC, mu.reg_read(UC_ARM_REG_LR))
        elif addr == 0x24cef0:      # the host file request
            print("== 0x24cef0 host file request: r0=%#x r1=%#x %r" % (
                mu.reg_read(UC_ARM_REG_R0), mu.reg_read(UC_ARM_REG_R1),
                cstr(mu.reg_read(UC_ARM_REG_R1))))
        elif addr == 0x2013b4:
            print("== at 0x2013b4 (error return 0xc0010001)")
        elif addr == 0x2013c8:
            print("== at 0x2013c8 (hash/boot path)")

    def hunmap(mu, access, addr, size, value, user):
        print("UNMAPPED access=%d addr=%#x size=%d pc=%#x" % (access, addr, size, mu.reg_read(UC_ARM_REG_PC)))
        return False

    mu.hook_add(UC_HOOK_CODE, hcode)
    mu.hook_add(UC_HOOK_MEM_UNMAPPED, hunmap)
    mu.reg_write(UC_ARM_REG_R0, 0x40062638)   # ctx (sb)
    mu.reg_write(UC_ARM_REG_R1, BUF)          # xml text
    mu.reg_write(UC_ARM_REG_R2, 0)
    mu.reg_write(UC_ARM_REG_R3, 0)
    mu.reg_write(UC_ARM_REG_SP, STACK)
    mu.reg_write(UC_ARM_REG_LR, 0xDEAD0000)
    try:
        mu.emu_start(0x201244, 0xDEAD0000, count=300000)
    except UcError as e:
        print("UcError", e, "pc=%#x" % mu.reg_read(UC_ARM_REG_PC))
    print("stop pc=%#x r0=%#x after %d ins" % (mu.reg_read(UC_ARM_REG_PC), mu.reg_read(UC_ARM_REG_R0), state["n"]))
    return 0

if __name__ == "__main__":
    sys.exit(main())
