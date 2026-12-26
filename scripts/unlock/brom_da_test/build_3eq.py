#!/usr/bin/env python3
"""Build the 3eq round list (offline) — direct log-channel call probes.

3ep set [0x40062658] = 0x40035D60, flags = 2 and level = 0, yet the DA's own
log calls produced no type-2 frames.  This run bypasses the level/flags and
calls the log functions directly from the round-3 stub (tail-call: lr is still
the dispatcher return 0x4000a688):

  q0 (callusb, 64 B): FUN_4002e67c("ERR", 3) — the USB type-2 sender
      (uses [0x40062658], set by p0)
  q1 (calllog, 60 B): FUN_40008fc8("ERR") — the log output dispatcher
      (reads [0x4006ca98]: bit0 UART [0x4006265c], bit1 USB [0x40062640])

Rounds: nop; p0 0x40062658 = 0x40035D60; q0; g1 0x4006CA98 = 2;
        g0 0x4006CA94 = 0; q1; d0 0x400673E8 = 0; c0 0x400673EC = 0x400007C8
        (cb = bx lr) LAST.

If q0/q1 work the harness logs `[l1] da: [DA] 1 ERR` (xread's DT_MESSAGE
debug wrapper) and the c0 round shows how far the DPC block gets.

Run: L1_DA1BOOT=1 L1_DA1BOOT_INFO=1 L1_ROUND3_FILE="$(cat brom_da_test/da1boot/l2run3eq/files.txt)" \
     ./brom_da_test/run_l1.sh 3eq
"""
import os
import subprocess

ROOT = os.environ.get("TAIKO_ROOT", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PY = os.path.join(ROOT, "mtkclient/.venv/bin/python")
STUB = os.path.join(ROOT, "brom_da_test/build_l1_stub.py")
OUTDIR = os.path.join(ROOT, "brom_da_test/da1boot/d29stub")
LIST_OUT = os.path.join(ROOT, "brom_da_test/da1boot/l2run3eq/files.txt")

PATCH_ROUNDS = [
    ("nop.bin", 0x4000A5D8, 0xE320F000),   # nop the bne (as in every run)
    ("p0.bin", 0x40062658, 0x40035D60),    # [raw write] for the type-2 sender
    ("g1.bin", 0x4006CA98, 0x00000002),    # flags = bit1 only (USB)
    ("g0.bin", 0x4006CA94, 0x00000000),    # da log level = 0
    ("d0.bin", 0x400673E8, 0x00000000),    # dpc key = 0
    ("c0.bin", 0x400673EC, 0x400007C8),    # dpc cb = bx lr LAST
]
PROBES = [
    ("q0.bin", "callusb", 2),              # after p0: index in ROUNDS
    ("q1.bin", "calllog", 5),              # after g0
]


def main():
    os.makedirs(OUTDIR, exist_ok=True)
    built = {}
    for name, dst, word in PATCH_ROUNDS:
        out = os.path.join(OUTDIR, name)
        r = subprocess.run([PY, STUB, "--mode", "patchcpy29", "--s", "0x1c000",
                            "--dst", hex(dst), "--word", hex(word), "--out", out],
                           cwd=ROOT, capture_output=True, text=True)
        assert r.returncode == 0 and "verify OK" in r.stdout, r.stdout + r.stderr
        built[name] = out
        print(f"{out}  {hex(dst)} <- {word:08x}")
    for name, mode, _ in PROBES:
        out = os.path.join(OUTDIR, name)
        r = subprocess.run([PY, STUB, "--mode", mode, "--s", "0x1c000", "--out", out],
                           cwd=ROOT, capture_output=True, text=True)
        assert r.returncode == 0 and "verify OK" in r.stdout, r.stdout + r.stderr
        built[name] = out
        print(f"{out}  {mode} {os.path.getsize(out)} B")

    order = ["nop.bin", "p0.bin", "q0.bin", "g1.bin", "g0.bin", "q1.bin",
             "d0.bin", "c0.bin"]
    new = ["brom_da_test/da1boot/d29stub/" + n for n in order]
    os.makedirs(os.path.dirname(LIST_OUT), exist_ok=True)
    open(LIST_OUT, "w").write(",".join(new))
    print(f"wrote {LIST_OUT} ({len(new)} rounds: " + " ".join(order) + ")")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
