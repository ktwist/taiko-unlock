#!/usr/bin/env python3
"""Static dummy-SLA DA2 for taiko: stub DA2's SLA verify + fix DA1's DA2 hash.

Reads brom_da_test/DA_BR.bin (taiko OS3.0.304, DA_INFO ver 3) and writes
brom_da_test/DA_BR_slastub.bin:
  - DA2 (file 0x69814, 0x65314 B, VA 0x40000000): at VA 0x40008c54 (the SLA
    verify called by the SET-FLASH-POLICY handler 0x40007c04, returns <0 on
    failure) put `mov r0,#0; bx lr` (00 00 a0 e3 1e ff 2f e1);
  - DA1 (file 0, 0x69758 B, VA 0x200000): the 32-byte SHA-256 of DA2 sits at
    file 0x696e4 (VA 0x2696e4) -> rewrite it with the patched DA2's hash.

Nothing else in the file changes (DAA signature of DA1 stays valid).
"""
import hashlib
import struct
import sys

SRC = "brom_da_test/DA_BR.bin"
DST = "brom_da_test/DA_BR_slastub.bin"
DA1_LEN = 0x69758
DA2_OFF = 0x69814
DA2_LEN = 0x65314
DA2_BASE = 0x40000000
VERIFY_VA = 0x40008C54
STUB = bytes.fromhex("0000a0e31eff2fe1")
PROLOGUE = bytes.fromhex("f0482de9")  # push {r4, r5, r6, r7, fp, lr}


def main():
    d = bytearray(open(SRC, "rb").read())
    assert len(d) - (DA2_OFF + DA2_LEN) == 0x100, len(d)
    da1 = bytes(d[:DA1_LEN])
    da2 = bytes(d[DA2_OFF:DA2_OFF + DA2_LEN])

    old_hash = hashlib.sha256(da2).digest()
    slot = da1.find(old_hash)
    assert slot >= 0 and da1.find(old_hash, slot + 1) < 0, "hash slot not unique"
    print(f"DA2 sha256 {old_hash.hex()} slot file {slot:#x} VA {0x200000 + slot:#x}")

    voff = DA2_OFF + (VERIFY_VA - DA2_BASE)
    assert d[voff:voff + 4] == PROLOGUE, d[voff:voff + 8].hex()
    d[voff:voff + len(STUB)] = STUB

    new_da2 = bytes(d[DA2_OFF:DA2_OFF + DA2_LEN])
    new_hash = hashlib.sha256(new_da2).digest()
    d[slot:slot + 32] = new_hash
    open(DST, "wb").write(d)
    print(f"stub @ file {voff:#x} VA {VERIFY_VA:#x}: {STUB.hex()}")
    print(f"patched DA2 sha256 {new_hash.hex()}")
    print(f"wrote {DST} ({len(d)} B) sha256 {hashlib.sha256(d).hexdigest()}")


if __name__ == "__main__":
    sys.exit(main())
