#!/usr/bin/env python3
"""Build the 3em round list (offline) — DPC cb = 0x40000f2c (the DA2's command
loop function, branch B / hakujoudai's dagent_command_loop2).

3el (repeat of 3ek) showed the USB product name is "MT65xx Preloader" the whole
run (1 s ioreg poll, 20:53:30..20:55:55, no gap) and usbwrite at +20 s was
True → no reset in 48 s after the c0 round; the earlier "device became
preloader" observation was just the normal USB name.  So the reset is not a
usable signal (the bare 0x1971 write without 0x4002cd40 does not reset, and
in 3ei the full 0x40035dc0 path also did not reset) → the DPC block still
dies before the cb, or the cb runs and the post-call path dies.

3em makes the cb produce its own frame: cb = 0x40000f2c — the function that
calls the dispatcher 0x4000a220 (`bl 0x4000a220` at 0x40000f94); it takes no
args and the dispatcher's first action is to write CMD:START (102 B) via
write_packet.  key = 0, log nop'd:
  nop; L0; N0; d0 (0x400673E8 = 0); c0 (0x400673EC = 0x40000F2C LAST)
CMD:START frame after the c0 round's ERR ack = the DPC block called our cb
(and the DA re-entered the command loop).  No frame = the block dies before
blx r5.

Run: L1_DA1BOOT=1 L1_DA1BOOT_INFO=1 L1_ROUND3_FILE="$(cat brom_da_test/da1boot/l2run3em/files.txt)" \
     ./brom_da_test/run_l1.sh 3em
"""
import os
import subprocess

ROOT = os.environ.get("TAIKO_ROOT", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PY = os.path.join(ROOT, "mtkclient/.venv/bin/python")
STUB = os.path.join(ROOT, "brom_da_test/build_l1_stub.py")
OUTDIR = os.path.join(ROOT, "brom_da_test/da1boot/d25stub")
LIST_OUT = os.path.join(ROOT, "brom_da_test/da1boot/l2run3em/files.txt")

ROUNDS = [
    ("nop.bin", 0x4000A5D8, 0xE320F000),   # nop the bne (as in every run)
    ("L0.bin", 0x4000A6E4, 0xEA000002),    # b 0x4000a6f4  (skip the level check)
    ("N0.bin", 0x4000A6F0, 0xE320F000),    # nop the DPC CALL log call
    ("d0.bin", 0x400673E8, 0x00000000),    # dpc key = 0
    ("c0.bin", 0x400673EC, 0x40000F2C),    # dpc cb = command loop entry LAST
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
    new = ["brom_da_test/da1boot/d25stub/" + n for n, _, _ in ROUNDS]
    os.makedirs(os.path.dirname(LIST_OUT), exist_ok=True)
    open(LIST_OUT, "w").write(",".join(new))
    print(f"wrote {LIST_OUT} ({len(new)} rounds: nop, L0, N0, d0, c0)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
