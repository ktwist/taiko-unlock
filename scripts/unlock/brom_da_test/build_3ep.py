#!/usr/bin/env python3
"""Build the 3ep round list (offline) — turn the DA2's log channel to USB
(3eo hung on the p1 write: [0x4006265c] = 0x4003573c (putchar) — the default
flags have bit0 (UART) set, so the next log calls it and the DA hangs; drop
p1 and set flags = 2 (bit1 only) BEFORE the level).
with the message transport pointers written explicitly.

3en set [0x4006ca94]=0 and [0x4006ca98]=2 but no type-2 frame came: the
type-2 sender 0x4002e67c writes via [0x40062658] (raw write) which the DA2
init only fills when 0x40035db0 (bit 6 of the byte at 0x11200001) is set,
else it zeroes [0x40062658]/[0x4006265c].  So also write
  0x40062658 = 0x40035D60 (raw write fn, same as [0x40062654])
  0x4006265c = 0x4003573C (putchar text fn, for the UART path)
plus the level/flags/key as in 3en.

The DA2 has no CMD:SET-RUNTIME-PARAMETER string (only the DA1 does); its log
level / channel are the boot-arg globals copied to 0x4006ca90.. :
  [0x4006ca94] = level  (0 = log everything; checks are `cmp r0, #N; bhi skip`)
  [0x4006ca98] = flags  (bit0 = UART path 0x4002e78c, bit1 = USB type-2
                         Message frames via 0x4002e67c: 16 B hdr {magic, 2,
                         len+4, 1} + text, which mtkclient's xread skips)
So two patchcpy29 rounds set level 0 and flags 2 (bit1 only; bit0 must be
clear or the UART path wins).  After that every DA log call goes out as a
type-2 frame — we should see the dispatcher's "@Protocol: DPC CALL" line in
the c0 round and find where the block stops.

Rounds: nop; g0 0x4006CA94 = 0; g1 0x4006CA98 = 2; d0 key = 0;
        c0 cb = 0x40000F2C LAST.
Harness: `debug` is wrapped in patch_sla() to print "[DA] ..." lines.

Run: L1_DA1BOOT=1 L1_DA1BOOT_INFO=1 L1_ROUND3_FILE="$(cat brom_da_test/da1boot/l2run3en/files.txt)" \
     ./brom_da_test/run_l1.sh 3en
"""
import os
import subprocess

ROOT = os.environ.get("TAIKO_ROOT", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PY = os.path.join(ROOT, "mtkclient/.venv/bin/python")
STUB = os.path.join(ROOT, "brom_da_test/build_l1_stub.py")
OUTDIR = os.path.join(ROOT, "brom_da_test/da1boot/d28stub")
LIST_OUT = os.path.join(ROOT, "brom_da_test/da1boot/l2run3ep/files.txt")

ROUNDS = [
    ("nop.bin", 0x4000A5D8, 0xE320F000),   # nop the bne (as in every run)
    ("p0.bin", 0x40062658, 0x40035D60),    # [raw write] for the type-2 sender
    ("g1.bin", 0x4006CA98, 0x00000002),    # flags = bit1 only (USB; clears bit0 UART)
    ("g0.bin", 0x4006CA94, 0x00000000),    # da log level = 0 (log everything)
    ("d0.bin", 0x400673E8, 0x00000000),    # dpc key = 0
    ("c0.bin", 0x400673EC, 0x40000F2C),    # dpc cb = command loop entry LAST
]


if __name__ != "__main__":
    pass


def main():
    os.makedirs(OUTDIR, exist_ok=True)
    for name, dst, word in ROUNDS:
        out = os.path.join(OUTDIR, name)
        r = subprocess.run([PY, STUB, "--mode", "patchcpy29", "--s", "0x1c000",
                            "--dst", hex(dst), "--word", hex(word), "--out", out],
                           cwd=ROOT, capture_output=True, text=True)
        assert r.returncode == 0 and "verify OK" in r.stdout, r.stdout + r.stderr
        print(f"{out}  {hex(dst)} <- {word:08x}")
    new = ["brom_da_test/da1boot/d28stub/" + n for n, _, _ in ROUNDS]
    os.makedirs(os.path.dirname(LIST_OUT), exist_ok=True)
    open(LIST_OUT, "w").write(",".join(new))
    print(f"wrote {LIST_OUT} ({len(new)} rounds: nop, p0, p1, g0, g1, d0, c0)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
