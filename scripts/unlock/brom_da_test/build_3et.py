#!/usr/bin/env python3
"""Build the 3et round list (offline) — 64-byte stubs (no payload[0x40]).

3es showed: patchcpy29 writes DO land (w0 changed the CMD:START template at
0x4004E5C0), but the *data* word came out as 0x402fd184 instead of 0x44434241
("ABCD"): the payload's last word (payload[0x40]) is clobbered before the stub
runs (the 68 B payload's last word sits on a DA variable that gets rewritten).
Same reason the 3er/3es readback (dst literal at payload[0x40]) wrote nowhere.

New 64-byte modes (data within payload 0x00..0x3f):
  patchcpy29m: 11 code + 2 lits (movw/movt for the word, dst literal at 0x3c)
  readback2 : add r1,pc + ldmia {r0,r2,ip} loads [dst, src, REAL_WRITE] from
              payload 0x34/0x38/0x3c; ldr r2,[src]; strb r2,[dst]; restore

Rounds (`d32stub`): nop; w0m 0x4004E5C0 = "ABCD"; rba2 src 0x40062690 ->
0x4004E5C0 (expect 'b'); g1m 0x4006CA98 = 2; rbb2 src 0x4006CA98 -> 0x4004E5C0
(expect 0x02); g0m 0x4006CA94 = 0; rbc2 src 0x4006CA94 -> 0x4004E5C0 (expect
0x00 -> the CMD:START xml truncates at 94, 95 B frame); nop3.

Run: L1_DA1BOOT=1 L1_DA1BOOT_INFO=1 L1_ROUND3_FILE="$(cat brom_da_test/da1boot/l2run3et/files.txt)" \
     ./brom_da_test/run_l1.sh 3et
"""
import os
import subprocess

ROOT = os.environ.get("TAIKO_ROOT", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PY = os.path.join(ROOT, "mtkclient/.venv/bin/python")
STUB = os.path.join(ROOT, "brom_da_test/build_l1_stub.py")
OUTDIR = os.path.join(ROOT, "brom_da_test/da1boot/d32stub")
LIST_OUT = os.path.join(ROOT, "brom_da_test/da1boot/l2run3et/files.txt")

TM = 0x4004E5C0           # '<' of the CMD:START xml's trailing "</host>"
PTR = 0x40062690          # holds 0x4004E562
FLAGS = 0x4006CA98
LEVEL = 0x4006CA94

ROUNDS = [
    ("nop.bin", "patchcpy29m", 0x4000A5D8, 0xE320F000),
    ("w0.bin", "patchcpy29m", TM, 0x44434241),          # "ABCD"
    ("rba.bin", "readback2", PTR, TM),                  # expect 0x62 'b'
    ("g1.bin", "patchcpy29m", FLAGS, 0x00000002),
    ("rbb.bin", "readback2", FLAGS, TM),                # expect 0x02
    ("g0.bin", "patchcpy29m", LEVEL, 0x00000000),
    ("rbc.bin", "readback2", LEVEL, TM),                # expect 0x00
    ("nop3.bin", "patchcpy29m", 0x4000A5D8, 0xE320F000),
]


def main():
    os.makedirs(OUTDIR, exist_ok=True)
    new = []
    for name, mode, a, b in ROUNDS:
        out = os.path.join(OUTDIR, name)
        cmd = [PY, STUB, "--mode", mode, "--s", "0x1c000",
               "--dst", hex(a), "--word", hex(b), "--out", out]
        r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
        assert r.returncode == 0 and "verify OK" in r.stdout, r.stdout + r.stderr
        new.append("brom_da_test/da1boot/d32stub/" + name)
        print(f"{out}  {mode} {hex(a)} {hex(b)} {os.path.getsize(out)} B")
    os.makedirs(os.path.dirname(LIST_OUT), exist_ok=True)
    open(LIST_OUT, "w").write(",".join(new))
    print(f"wrote {LIST_OUT} ({len(new)} rounds)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
