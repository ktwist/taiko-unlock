#!/usr/bin/env python3
"""Offline sim of the DA2 dispatcher's post-ack path (0x4000a5c4) with a fake
registry entry and the SET-HOST-INFO handler (0x400023c0), unicorn.

The da1boot step (CMD:SET-HOST-INFO + BOOT-TO xml) is ack-OK on the device but
never gives the round-2 CMD:END OK afterwards.  This sim runs the dispatcher
code from 0x4000a5c4 (after the ack) with:
  r4 = a fake registry entry (handler 0x400023c0), sl = 0x400674d4 (cmd buffer
  ptr slot), sb = 0x40062638, [0x4006cab4] = 0, [0x400674d4] = the xml.
The DA2's XML parse / lookup / malloc / log calls are stubbed (the DA2 heap
is not initialised here).

Modes (argv): stock | body | entry
  stock : handler as in DA_BR.bin (0x400023c0)  -- needs <info> in the xml
  body  : 0x400023c8 = mov r0,#0; 0x400023cc = pop {r4,r5,r6,sl,fp,pc}
  entry : 0x400023c0 = mov r0,#0; 0x400023c4 = bx lr
"""
import os
import struct
import sys

from unicorn import (Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_MODE_LITTLE_ENDIAN,
                      UC_HOOK_CODE, UC_HOOK_MEM_UNMAPPED, UcError)
from unicorn.arm_const import *

ROOT = os.environ.get("TAIKO_ROOT", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DA = ROOT + "/brom_da_test/DA_BR.bin"
DA2_OFF, DA2_LEN = 0x69814, 0x65314
BASE = 0x40000000

XML_SHORT = (b'<?xml version="1.0" encoding="utf-8"?><da><version>1.0</version>'
             b'<command>CMD:SET-HOST-INFO</command><arg><at_address>0x40000000</at_address>'
             b'<jmp_address>0x40000000</jmp_address>'
             b'<source_file>MEM://0x8000000:0x65314</source_file>'
             b'<info>1</info></arg></da>\x00')

STACK_TOP = 0x6807F000
XML_ADDR = 0x68001000
NAME_ADDR = 0x68002000
TEXT_ADDR = 0x68002020
NODE_ADDR = 0x40074000
TREE_ADDR = 0x40074100
HEAP_ADDR = 0x68010000


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "stock"
    d = open(DA, "rb").read()
    mu = Uc(UC_ARCH_ARM, UC_MODE_ARM | UC_MODE_LITTLE_ENDIAN)
    mu.mem_map(0x00000000, 0x40000000)
    mu.mem_map(0x40000000, 0x100000)
    mu.mem_map(0x68000000, 0x800000)
    mu.mem_write(BASE, d[DA2_OFF:DA2_OFF + DA2_LEN])
    mu.mem_write(XML_ADDR, XML_SHORT)
    mu.mem_write(NAME_ADDR, b"CMD:SET-HOST-INFO\x00")
    mu.mem_write(TEXT_ADDR, b"1\x00")
    mu.mem_write(0x400674D4, struct.pack("<I", XML_ADDR))     # cmd buffer ptr
    import os
    mu.mem_write(0x4006CAB4, struct.pack("<I", int(os.environ.get("SIM_CAB4", "0"), 0)))  # the skip word
    # fake registry entry: next|ver|name|0|handler
    mu.mem_write(NODE_ADDR, struct.pack("<IIIII", 0, 0, NAME_ADDR, 0, 0x400023C0))
    if mode == "body":
        mu.mem_write(0x400023C8, struct.pack("<II", 0xE3A00000, 0xE8BD8C70))
    elif mode == "entry":
        mu.mem_write(0x400023C0, struct.pack("<II", 0xE3A00000, 0xE12FFF1E))

    state = {"heap": HEAP_ADDR, "writes": [], "ins": 0, "done": False}
    realmode = mode.startswith("real")
    # in "real" mode these run for real (the DA2 heap is initialised first)
    REAL_FREE = {0x40047FCC, 0x40001C70, 0x400098E8, 0x40009E0C,
                 0x4000C784, 0x4000D6E0, 0x4004A700, 0x40049AD8}

    def cstr(addr, n=120):
        try:
            return bytes(mu.mem_read(addr, n)).split(b"\0")[0]
        except Exception:
            return b"?"

    def ret(v=None):
        if v is not None:
            mu.reg_write(UC_ARM_REG_R0, v)
        mu.reg_write(UC_ARM_REG_PC, mu.reg_read(UC_ARM_REG_LR))

    STUBS = {
        0x40047FCC,   # mxmlLoadString -> fake tree
        0x40001C70,   # get node text by path -> "1"
        0x400098E8,   # get text
        0x40009E0C,   # (handler prologue call)
        0x40009E50,   # set_error_msg
        0x4000C784,   # malloc
        0x4000D6E0,   # memset
        0x4004A700,   # bounded strcpy
        0x40049AD8,   # free
        0x40008FB8,   # get log level
        0x40008EEC,   # log
        0x40009ED8,   # get error message ptr
        0x4004A0C8,   # build CMD:END xml
        0x4000DA04,   # strlen-ish
        0x40009AF0,   # write_packet
        0x40009B34,   # read_packet
        0x40008E40,   # panic
    }

    def hcode(mu, addr, size, user):
        state["ins"] += 1
        if state["ins"] > 4000000:
            print("... 4M ins; pc=%#x" % addr); mu.emu_stop(); return
        if addr == 0x4000A5A4 or addr == 0x4000A5A8:
            print("== after ack (%#x)" % addr)
        if addr == 0x4000A5E8:
            print("== handler call: r2=%#x r0=%#x r1=%#x" % (
                mu.reg_read(UC_ARM_REG_R2), mu.reg_read(UC_ARM_REG_R0),
                mu.reg_read(UC_ARM_REG_R1)))
        if addr == 0x4000A5EC:
            print("== handler returned: r0=%#x" % mu.reg_read(UC_ARM_REG_R0))
        if addr == 0x400023C0:
            print("== handler entered")
        if addr not in STUBS:
            return
        if realmode and addr in REAL_FREE:
            return
        if addr == 0x40047FCC:
            ret(TREE_ADDR)
        elif addr == 0x40001C70:
            print("   lookup %r" % cstr(mu.reg_read(UC_ARM_REG_R1)))
            ret(TEXT_ADDR)
        elif addr == 0x400098E8:
            ret(TEXT_ADDR)
        elif addr == 0x40009E0C:
            ret(0)
        elif addr == 0x40009E50:
            print("   set_error_msg %r" % cstr(mu.reg_read(UC_ARM_REG_R0)))
            ret(0)
        elif addr == 0x4000C784:
            n = mu.reg_read(UC_ARM_REG_R0)
            a = state["heap"]; state["heap"] += (n + 31) & ~15
            ret(a)
        elif addr == 0x4000D6E0:
            a = mu.reg_read(UC_ARM_REG_R0); n = mu.reg_read(UC_ARM_REG_R2)
            mu.mem_write(a, b"\0" * n); ret(a)
        elif addr == 0x4004A700:
            r0 = mu.reg_read(UC_ARM_REG_R0); r1 = mu.reg_read(UC_ARM_REG_R1)
            n = mu.reg_read(UC_ARM_REG_R2)
            s = cstr(r1, n); mu.mem_write(r0, s + b"\0"); ret(r0)
        elif addr == 0x40049AD8:
            ret(0)
        elif addr == 0x40008FB8:
            ret(5)
        elif addr == 0x40008EEC:
            ret(0)
        elif addr == 0x40009ED8:
            ret(TEXT_ADDR)
        elif addr == 0x4004A0C8:
            print("   build CMD:END: result=%r" % cstr(mu.reg_read(UC_ARM_REG_R3)))
            ret(0)
        elif addr == 0x4000DA04:
            ret(10)
        elif addr == 0x40009AF0:
            r0 = mu.reg_read(UC_ARM_REG_R0); r1 = mu.reg_read(UC_ARM_REG_R1)
            state["writes"].append(cstr(r0, 160))
            print("   write_packet(%#x, %d) %r" % (r0, r1, cstr(r0, 160)[:120]))
            if any(b"CMD:END" in w for w in state["writes"]):
                state["done"] = True
                mu.emu_stop()
            ret(0)
        elif addr == 0x40009B34:
            ret(1)   # read fails -> loop ends
        elif addr == 0x40008E40:
            print("   PANIC %r" % cstr(mu.reg_read(UC_ARM_REG_R1)))
            mu.emu_stop()

    def hunmap(mu, access, addr, size, value, user):
        print("UNMAPPED access=%d addr=%#x size=%d pc=%#x" % (
            access, addr, size, mu.reg_read(UC_ARM_REG_PC)))
        return False

    mu.hook_add(UC_HOOK_CODE, hcode)
    mu.hook_add(UC_HOOK_MEM_UNMAPPED, hunmap)
    mu.reg_write(UC_ARM_REG_SP, STACK_TOP)
    if realmode:
        mu.reg_write(UC_ARM_REG_LR, 0xDEAD0004)
        try:
            mu.emu_start(0x4000ABAC, 0xDEAD0004, count=2000000)
            print("heap_init -> pc=%#x  [0x400674d8..]=%s" % (
                mu.reg_read(UC_ARM_REG_PC),
                bytes(mu.mem_read(0x400674D8, 16)).hex()))
        except UcError as e:
            print("heap_init UcError", e, "pc=%#x" % mu.reg_read(UC_ARM_REG_PC))
        mu.reg_write(UC_ARM_REG_SP, STACK_TOP)
        if os.environ.get("SIM_WRAP"):
            # the wrap round's calloc(1, 0xFFFFFFFC+4 = 0) -> alloc(0)
            mu.reg_write(UC_ARM_REG_R0, 1); mu.reg_write(UC_ARM_REG_R1, 0)
            mu.reg_write(UC_ARM_REG_LR, 0xDEAD0008)
            try:
                mu.emu_start(0x4000C79C, 0xDEAD0008, count=2000000)
                p = mu.reg_read(UC_ARM_REG_R0)
                print("wrap calloc(1,0) -> %#x ; heap %s" % (
                    p, bytes(mu.mem_read(0x400674D8, 24)).hex()))
                if p:
                    mu.mem_write(p, bytes.fromhex("38260640e074064000c001000c3086e200c093e504c083e500308ce510c09fe504c089e5170f08ee"))
                    print("  payload written at %#x, [p..]=%s" % (p, bytes(mu.mem_read(p, 24)).hex()))
                if os.environ.get("SIM_FIX"):
                    # the round stub's free-list repair: H[1] = H[0]; [H[0]] = H
                    H = 0x400674E0
                    c = struct.unpack("<I", bytes(mu.mem_read(H, 4)))[0]
                    mu.mem_write(H + 4, struct.pack("<I", c))
                    mu.mem_write(c, struct.pack("<I", H))
                    print("  repair: H[1] = %#x, [%#x] = H ; heap %s" % (
                        c, c, bytes(mu.mem_read(0x400674D8, 24)).hex()))
            except UcError as e:
                print("wrap UcError", e, "pc=%#x" % mu.reg_read(UC_ARM_REG_PC))
            mu.reg_write(UC_ARM_REG_SP, STACK_TOP)
    mu.reg_write(UC_ARM_REG_R4, NODE_ADDR)
    mu.reg_write(UC_ARM_REG_R9, 0x40062638)      # sb
    mu.reg_write(UC_ARM_REG_R10, 0x400674D4)     # sl
    mu.reg_write(UC_ARM_REG_LR, 0xDEAD0000)
    try:
        mu.emu_start(0x4000A5C4, 0xDEAD0000, count=4000000)
    except UcError as e:
        print("UcError", e, "pc=%#x" % mu.reg_read(UC_ARM_REG_PC))
    print("done=%s pc=%#x r7=%#x ins=%d" % (
        state["done"], mu.reg_read(UC_ARM_REG_PC), mu.reg_read(UC_ARM_REG_R7),
        state["ins"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
