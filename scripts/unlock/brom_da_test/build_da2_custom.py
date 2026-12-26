#!/usr/bin/env python3
"""Build the 'patched DA2' image for the hash-slot route (offline, no device).

Does what mtkclient's DAXML patch_da2() would do on our 32-bit DA2 (plus the
SHA-256 slot fix in the DA1 part so the file stays self-consistent):

  - DA2 (file 0x69814, 0x65314 B, VA 0x40000000):
    * SLA verify 0x40008c54 -> `mov r0,#0; bx lr` (dummy SLA accepted);
    * the command string "CMD:SET-HOST-INFO" -> "CMD:CUSTOM";
    * the SET-HOST-INFO handler body (0x400023c0) -> mtkclient's 72 B
      CMD:CUSTOM handler (v6.py patch_custom_command, ARM32):
      read(0x6800F000, 4) -> read(0x68000000, size) -> blx 0x68000000.
  - DA1 (file 0..0x69814): the 32-byte sha256 of the patched DA2 at file
    0x696e4 (VA 0x269628), as build_da_slastub.py does.

Write: brom_da_test/DA_BR_custom.bin
"""
import hashlib
import struct
import sys

ROOT = os.environ.get("TAIKO_ROOT", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SRC = f"{ROOT}/brom_da_test/DA_BR.bin"
DST = f"{ROOT}/brom_da_test/DA_BR_custom.bin"
DA1_FILE_SLOT = 0x696E4      # VA 0x269628 in the loaded DA1
DA2_OFF = 0x69814
DA2_LEN = 0x65314
DA2_BASE = 0x40000000
VERIFY_VA = 0x40008C54
HANDLER_VA = 0x400023C0
VERIFY_STUB = bytes.fromhex("0000a0e31eff2fe1")          # mov r0,#0 ; bx lr
# CMD:CUSTOM handler (mtkclient v6.py ARM32 layout, with the `ldr r1,[r0]`
# that v6.py's hex omits: its hex would read 4 bytes instead of the size):
#   push {r4,r5,r6,sl,fp,lr}; add fp,sp,#0x10; mov r8,r0
#   r0=0x6800F000; r1=4; r2=[r8]; blx r2       ; read(0x6800F000, 4) = size
#   r0=0x6800F000; ldr r1,[r0]; r0=0x68000000; r2=[r8]; blx r2
#   r0=0x68000000; blx r0 ; pop
HANDLER = b"".join(struct.pack("<I", w) for w in (
    0xE92D4D70,   # push {r4, r5, r6, r8, sl, fp, lr}
    0xE24DD014,   # sub sp, sp, #0x14        (keeps 8-byte alignment; [sp] = size)
    0xE1A08000,   # mov r8, r0
    0xE3A00004,   # mov r0, #4
    0xE58D0000,   # str r0, [sp]             size = 4 (the DA2 read cb takes &size)
    0xE30F0000,   # movw r0, #0xf000
    0xE3460800,   # movt r0, #0x6800         0x6800F000
    0xE1A0100D,   # mov r1, sp               &size
    0xE5982000,   # ldr r2, [r8]             read cb
    0xE12FFF32,   # blx r2                   read(0x6800F000, &size)
    0xE30F0000,   # movw r0, #0xf000
    0xE3460800,   # movt r0, #0x6800
    0xE5901000,   # ldr r1, [r0]             r1 = size
    0xE58D1000,   # str r1, [sp]
    0xE3000000,   # movw r0, #0x0000
    0xE3460800,   # movt r0, #0x6800         0x68000000
    0xE1A0100D,   # mov r1, sp               &size
    0xE5982000,   # ldr r2, [r8]             read cb
    0xE12FFF32,   # blx r2                   read(0x68000000, &size)
    0xE3000000,   # movw r0, #0x0000
    0xE3460800,   # movt r0, #0x6800
    0xE12FFF30,   # blx r0                   call the payload
    0xE28DD014,   # add sp, sp, #0x14
    0xE8BD8D70,   # pop {r4, r5, r6, r8, sl, fp, pc}
))


def main():
    d = bytearray(open(SRC, "rb").read())
    assert len(d) == DA2_OFF + DA2_LEN + 0x100, len(d)
    da2 = bytes(d[DA2_OFF:DA2_OFF + DA2_LEN])

    # 1. SLA verifier stub (prologue check first)
    voff = DA2_OFF + (VERIFY_VA - DA2_BASE)
    assert d[voff:voff + 4] == bytes.fromhex("f0482de9"), d[voff:voff + 8].hex()
    d[voff:voff + len(VERIFY_STUB)] = VERIFY_STUB

    # 2. rename the command string
    idx = da2.find(b"\x00CMD:SET-HOST-INFO\x00")
    assert idx != -1 and da2.find(b"CMD:SET-HOST-INFO", idx + 2) == -1
    soff = DA2_OFF + idx + 1
    assert soff == 0xB47E5, hex(soff)
    d[soff:soff + len(b"CMD:CUSTOM\x00")] = b"CMD:CUSTOM\x00"
    print(f"string CMD:SET-HOST-INFO -> CMD:CUSTOM at file {soff:#x} VA {DA2_BASE + idx + 1:#x}")

    # 3. the CMD:CUSTOM handler
    hoff = DA2_OFF + (HANDLER_VA - DA2_BASE)
    assert d[hoff:hoff + 4] == bytes.fromhex("f0482de910b08de2")[:4]
    assert d[hoff:hoff + 8] == bytes.fromhex("f0482de910b08de2"), d[hoff:hoff + 16].hex()
    d[hoff:hoff + len(HANDLER)] = HANDLER
    print(f"handler {len(HANDLER)} B at file {hoff:#x} VA {HANDLER_VA:#x}")

    # 4. DA1 hash slot (file self-consistency)
    new_da2 = bytes(d[DA2_OFF:DA2_OFF + DA2_LEN])
    old = hashlib.sha256(da2).digest()
    assert bytes(d[DA1_FILE_SLOT:DA1_FILE_SLOT + 32]) == old
    new = hashlib.sha256(new_da2).digest()
    d[DA1_FILE_SLOT:DA1_FILE_SLOT + 32] = new
    print(f"DA2 sha256 {old.hex()} -> {new.hex()}")

    open(DST, "wb").write(d)
    print(f"wrote {DST} ({len(d)} B) sha256 {hashlib.sha256(d).hexdigest()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
