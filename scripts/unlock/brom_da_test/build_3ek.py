#!/usr/bin/env python3
"""Build the 3ek round list (offline) — DPC cb = 0x4002ce3c (the bare SW-reset
write), key = 0, log call nop'd.

3ei (key "reboot", cb 0x40035dc0) and 3ej (key "reboot", cb 0x4000a884 MARK)
both went silent, no MARK, and the device showed up as MT65xx Preloader only
~30-50 s later — in both traces usbwrite(12)+usbwrite(106) at +20 s returned
True (USB still alive).  So the preloader is the watchdog reset after the DA2
goes silent, not the reboot cb: the DPC block still dies before the cb.

3ek: cb = 0x4002ce3c — `movw r0,#0x7008; movw r1,#0x1971; movt r0,#0x1000;
str r1,[r0]; bx lr` (writes 0x1971 to 0x10007008 = WDT SW reset, the write
0x4002ce98 does).  No arguments needed, no helper calls.  Key = 0, log call
skipped (L0 + N0) so the DPC block is only getters + `blx r5`:
  nop; L0 (0x4000a6e4 = b 0x4000a6f4); N0 (0x4000a6f0 = nop);
  d0 (0x400673E8 = 0); c0 (0x400673EC = 0x4002CE3C LAST)
If the DPC calls the cb: the SoC resets at once — the harness's
usbwrite(12)/(106) at +20 s fail (False) / the device is MT65xx Preloader
immediately.  Silence + usbwrite True at +20 s = the block dies before blx.

Run: L1_DA1BOOT=1 L1_DA1BOOT_INFO=1 L1_ROUND3_FILE="$(cat brom_da_test/da1boot/l2run3ek/files.txt)" \
     ./brom_da_test/run_l1.sh 3ek
"""
import os
import subprocess

ROOT = os.environ.get("TAIKO_ROOT", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PY = os.path.join(ROOT, "mtkclient/.venv/bin/python")
STUB = os.path.join(ROOT, "brom_da_test/build_l1_stub.py")
OUTDIR = os.path.join(ROOT, "brom_da_test/da1boot/d24stub")
LIST_OUT = os.path.join(ROOT, "brom_da_test/da1boot/l2run3ek/files.txt")

ROUNDS = [
    ("nop.bin", 0x4000A5D8, 0xE320F000),   # nop the bne (as in every run)
    ("L0.bin", 0x4000A6E4, 0xEA000002),    # b 0x4000a6f4  (skip the level check)
    ("N0.bin", 0x4000A6F0, 0xE320F000),    # nop the DPC CALL log call
    ("d0.bin", 0x400673E8, 0x00000000),    # dpc key = 0
    ("c0.bin", 0x400673EC, 0x4002CE3C),    # dpc cb = SW reset write LAST
]


def main():
    os.makedirs(OUTDIR, exist_ok=True)
    for name, dst, word in ROUNDS:
        out = os.path.join(OUTDIR, name)
        r = subprocess.run([PY, STUB, "--mode", "patchcpy29", "--s", "0x1c000",
                            "--dst", hex(dst), "--word", hex(word), "--out", out],
                           cwd=ROOT, capture_output=True, text=True)
        assert r.returncode == 0 and "verify OK" in r.stdout, r.stdout + r.stderr
        print(f"{out}  {hex(dst)} <- {word:08x}")
    new = ["brom_da_test/da1boot/d24stub/" + n for n, _, _ in ROUNDS]
    os.makedirs(os.path.dirname(LIST_OUT), exist_ok=True)
    open(LIST_OUT, "w").write(",".join(new))
    print(f"wrote {LIST_OUT} ({len(new)} rounds: nop, L0, N0, d0, c0)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
