#!/usr/bin/env python3
"""Build the patchcpy29 round series that writes a patched DA2's SHA-256 into
DA1's expected-hash slot at VA 0x269628 (file 0x696e4 in brom_da_test/DA_BR.bin).

DA1's CMD:BOOT-TO handler (0x201244) hashes the uploaded DA2 (0x24e728, SHA-256
over the source_file length) and compares it byte for byte with the RAM slot
0x269628; a mismatch returns 0xc0070004 ("DA Hash mismatch").  The slot is plain
RAM, so 8 x 4 B hijack rounds (patchcpy29, 4 B per round into any dst) update
it.  See notes/da1_hash_check_2026-12-22.md.

  python brom_da_test/build_hashslot.py [da file] [--outdir brom_da_test/hashslot]

The DA file must contain the patched DA2 at file 0x69814 (0x65314 B) and a stock
DA1 image (the DA1 slot in the file is not touched by this script).
"""
import argparse
import hashlib
import os
import struct
import subprocess
import sys

ROOT = os.environ.get("TAIKO_ROOT", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DA2_OFF = 0x69814
DA2_LEN = 0x65314
DA1_VA = 0x200000
SLOT_VA = 0x269628        # VA of the slot in the loaded DA1
SLOT_FILE = 0x696e4       # = SLOT_VA - DA1_VA + 0xbc (DA1 image at file 0xbc)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("da", nargs="?", default=os.path.join(ROOT, "brom_da_test/DA_BR_slastub.bin"))
    ap.add_argument("--outdir", default=os.path.join(ROOT, "brom_da_test/hashslot"))
    args = ap.parse_args()
    d = open(args.da, "rb").read()
    assert len(d) == DA2_OFF + DA2_LEN + 0x100, len(d)
    da2 = d[DA2_OFF:DA2_OFF + DA2_LEN]
    digest = hashlib.sha256(da2).digest()
    stock = hashlib.sha256(open(os.path.join(ROOT, "brom_da_test/DA_BR.bin"), "rb").read()[
        DA2_OFF:DA2_OFF + DA2_LEN]).digest()
    print(f"DA2 {args.da}: sha256 {digest.hex()}")
    print(f"stock DA2 sha256 {stock.hex()}  differs={digest != stock}")
    print(f"slot VA {SLOT_VA:#x} (file {SLOT_FILE:#x})")

    os.makedirs(args.outdir, exist_ok=True)
    files = []
    for i in range(0, 32, 4):
        word = struct.unpack("<I", digest[i:i + 4])[0]
        dst = SLOT_VA + i
        out = os.path.join(args.outdir, f"hs_{i // 4:02d}.bin")
        cmd = [os.path.join(ROOT, "mtkclient/.venv/bin/python"),
               os.path.join(ROOT, "brom_da_test/build_l1_stub.py"),
               "--mode", "patchcpy29", "--s", "0x1c000",
               "--dst", hex(dst), "--word", hex(word), "--out", out]
        r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
        assert r.returncode == 0 and "verify OK" in r.stdout, r.stdout + r.stderr
        files.append(out)
        print(f"{os.path.relpath(out, ROOT)}  {dst:#x} <- {word:08x}")

    # self-check: applying the words to the file slot makes it equal the digest
    chk = bytearray(d[:DA2_OFF])
    chk[SLOT_FILE:SLOT_FILE + 32] = digest
    got = bytes(chk[SLOT_FILE:SLOT_FILE + 32])
    print("self-check slot == sha256(DA2):", got == hashlib.sha256(da2).digest())
    print("L1_ROUND3_FILE=" + ",".join(files))
    return 0


if __name__ == "__main__":
    sys.exit(main())
