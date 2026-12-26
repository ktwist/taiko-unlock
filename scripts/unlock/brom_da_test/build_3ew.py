#!/usr/bin/env python3
"""Build the 3ew round list (offline) — L2 table + DPC call into DA1 code.

3ev: the DPC call to DA1 0x201244 (Device+XN in the DA2's map, patched to
`mov r0,#0; bx lr`) logged "DPC CALL" then went silent → the fetch from the
XN section faults, so the DA1 range needs an executable mapping (the L2
table idea of 3dc, now with correct 64 B stub words).

Rounds (`d35stub`, all patchcpy29m 64 B unless noted):
  nop;
  w0 0x201244 = 0xE3A00000 (mov r0,#0); w1 0x201248 = 0xE12FFF1E (bx lr);
  1024 table words at 0x42000000 (512 LPAE 2 MB block descriptors:
    entry 0: low 0x405, high 0            -> 0-2 MB  Normal NC (AttrIndx 1), XN=0
    entry 1: low 0x200405, high 0         -> 2-4 MB  Normal NC, XN=0 (DA1 0x200000+)
    entry j>=2: low 0x401 | (j<<21), high 0x400000  -> Device + XN);
  l1low 0x400673C0 = 0x42000003 (L1[0] -> table);
  mmufix3 (0x400673C4 = 0 + TLBIALL, built as-is 64 B);
  g1 0x4006CA98 = 2; g0 0x4006CA94 = 0; d0 0x400673E8 = 0;
  c0 0x400673EC = 0x00201244 (cb = DA1 0x201244, patched to return 0) LAST.

If the c0 round completes (DPC CALL -> Tx START-CMD -> CMD:START) the DA1
code ran from the Normal NC mapping; then the real cmd_boot_to can follow.

Run: L1_DA1BOOT=1 L1_DA1BOOT_INFO=1 L1_ROUND3_FILE="$(cat brom_da_test/da1boot/l2run3ew/files.txt)" \
     ./brom_da_test/run_l1.sh 3ew
"""
import os
import struct
import subprocess

ROOT = os.environ.get("TAIKO_ROOT", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PY = os.path.join(ROOT, "mtkclient/.venv/bin/python")
STUB = os.path.join(ROOT, "brom_da_test/build_l1_stub.py")
OUTDIR = os.path.join(ROOT, "brom_da_test/da1boot/d35stub")
LIST_OUT = os.path.join(ROOT, "brom_da_test/da1boot/l2run3ew/files.txt")


def patch_word(payload, dst, word):
    """patchcpy29m payload: rewrite dst literal (0x3c) and the movw/movt data
    words (code[7] at 0x28, code[8] at 0x2c)."""
    p = bytearray(payload)
    struct.pack_into("<I", p, 0x3C, dst & 0xFFFFFFFF)
    lo = word & 0xFFFF
    hi = (word >> 16) & 0xFFFF
    struct.pack_into("<I", p, 0x28, 0xE3000000 | (((lo >> 12) & 0xF) << 16) | (2 << 12) | (lo & 0xFFF))
    struct.pack_into("<I", p, 0x2C, 0xE3400000 | (((hi >> 12) & 0xF) << 16) | (2 << 12) | (hi & 0xFFF))
    return bytes(p)


def build_one(name, mode, dst=0, word=0, extra=()):
    out = os.path.join(OUTDIR, name)
    cmd = [PY, STUB, "--mode", mode, "--s", "0x1c000",
           "--dst", hex(dst), "--word", hex(word), "--out", out] + list(extra)
    r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    assert r.returncode == 0 and "verify OK" in r.stdout, r.stdout + r.stderr
    return out


def main():
    os.makedirs(OUTDIR, exist_ok=True)
    tmpl = open(build_one("tbl_template.bin", "patchcpy29m", 0x42000000, 0x401), "rb").read()
    assert len(tmpl) == 64
    names = []
    for name, dst, word in (
        ("nop.bin", 0x4000A5D8, 0xE320F000),
        ("w0.bin", 0x00201244, 0xE3A00000),
        ("w1.bin", 0x00201248, 0xE12FFF1E),
    ):
        build_one(name, "patchcpy29m", dst, word)
        names.append(name)
    # 512 LPAE L2 entries (2 words each) at 0x42000000
    table = []
    for j in range(512):
        if j == 0:
            low, high = 0x405, 0
        elif j == 1:
            low, high = 0x200405, 0
        else:
            low, high = 0x401 | (j << 21), 0x400000
        table += [low, high]
    for i, w in enumerate(table):
        name = f"tbl_{i:04d}.bin"
        open(os.path.join(OUTDIR, name), "wb").write(patch_word(tmpl, 0x42000000 + 4 * i, w))
        names.append(name)
    build_one("l1low.bin", "patchcpy29m", 0x400673C0, 0x42000003)
    names.append("l1low.bin")
    build_one("mmufix3.bin", "mmufix3")
    names.append("mmufix3.bin")
    for name, dst, word in (
        ("g1.bin", 0x4006CA98, 0x00000002),
        ("g0.bin", 0x4006CA94, 0x00000000),
        ("d0.bin", 0x400673E8, 0x00000000),
        ("c0.bin", 0x400673EC, 0x00201244),
    ):
        build_one(name, "patchcpy29m", dst, word)
        names.append(name)
    os.remove(os.path.join(OUTDIR, "tbl_template.bin"))
    paths = ["brom_da_test/da1boot/d35stub/" + n for n in names]
    os.makedirs(os.path.dirname(LIST_OUT), exist_ok=True)
    open(LIST_OUT, "w").write(",".join(paths))
    print(f"wrote {LIST_OUT} ({len(paths)} rounds)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
