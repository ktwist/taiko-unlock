#!/usr/bin/env python3
"""Build the 3er round list (offline) — read back the DA2 log globals.

3eq showed that a round-3 stub that tail-calls the USB type-2 sender
FUN_4002e67c("ERR", 3) kills the DA (no frame, USB gone in ~6 s).  3ep set
[0x4006ca98]=2 and [0x4006ca94]=0 and the next rounds completed without
frames, so we do not know whether those patchcpy29 writes landed at all.

This run copies the low byte of a global into the DA's CMD:START xml string
(0x4004e562, the '<' of the trailing "</host>" at 0x4004e5c0 - "CMD:START"
stays intact and a 0 byte only shortens the tail) with the readback probe
(ldr r2,[src]; strb r2,[dst]; repair; restore; bx lr).  The same round's
CMD:START frame (the harness's `round3 read 1`) then shows the byte.

Rounds: nop; rb0 (flags now); g1 flags=2; rb1 (flags after g1);
        g0 level=0; rb2 (level after g0); nop3.

Run: L1_DA1BOOT=1 L1_DA1BOOT_INFO=1 L1_ROUND3_FILE="$(cat brom_da_test/da1boot/l2run3er/files.txt)" \
     ./brom_da_test/run_l1.sh 3er
"""
import os
import subprocess

ROOT = os.environ.get("TAIKO_ROOT", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PY = os.path.join(ROOT, "mtkclient/.venv/bin/python")
STUB = os.path.join(ROOT, "brom_da_test/build_l1_stub.py")
OUTDIR = os.path.join(ROOT, "brom_da_test/da1boot/d30stub")
LIST_OUT = os.path.join(ROOT, "brom_da_test/da1boot/l2run3er/files.txt")

DST = 0x4004E5C0          # '<' of the CMD:START xml's trailing "</host>"
FLAGS = 0x4006CA98
LEVEL = 0x4006CA94

ROUNDS = [
    ("nop.bin", 0x4000A5D8, 0xE320F000, 0),
    ("rb0.bin", "readback", FLAGS, DST),
    ("g1.bin", 0x4006CA98, 0x00000002, 0),
    ("rb1.bin", "readback", FLAGS, DST),
    ("g0.bin", 0x4006CA94, 0x00000000, 0),
    ("rb2.bin", "readback", LEVEL, DST),
    ("nop3.bin", 0x4000A5D8, 0xE320F000, 0),
]


def main():
    os.makedirs(OUTDIR, exist_ok=True)
    for name, a, b, c in ROUNDS:
        out = os.path.join(OUTDIR, name)
        if a == "readback":
            cmd = [PY, STUB, "--mode", "readback", "--s", "0x1c000",
                   "--dst", hex(b), "--word", hex(c), "--out", out]
        else:
            cmd = [PY, STUB, "--mode", "patchcpy29", "--s", "0x1c000",
                   "--dst", hex(a), "--word", hex(b), "--out", out]
        r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
        assert r.returncode == 0 and "verify OK" in r.stdout, r.stdout + r.stderr
        print(f"{out}  {a if isinstance(a, str) else hex(a)} {os.path.getsize(out)} B")
    new = ["brom_da_test/da1boot/d30stub/" + n for n, _, _, _ in ROUNDS]
    os.makedirs(os.path.dirname(LIST_OUT), exist_ok=True)
    open(LIST_OUT, "w").write(",".join(new))
    print(f"wrote {LIST_OUT} ({len(new)} rounds)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
