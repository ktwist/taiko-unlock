#!/usr/bin/env python3
"""Build the 3ef round list (offline, no device) — a884 code test without the
DPC block, plus the DPC block with its log call skipped.

3ee (19:28, cb = 0x4000a884, code `mov r7,#0; bx lr`) → d1 round ERR acked →
silence, same as 3ec / 3ed.  So the DPC branch (cb != 0) still never reaches
CMD:START.  Two suspects: our words at 0x4000a884 never run (the original
"halt" code runs → epilogue → dispatcher returns), or the DPC block dies
before the blx (the only call there is the log 0x40008eec at 0x4000a6f0).

3ef p0: rewrite the cb test branch 0x4000a6d8 `beq 0x4000a838` → `beq
0x4000a884`.  With cb = 0 (normal rounds) the flow now falls into our code
at 0x4000a884 — no DPC block involved.  The code there must jump back by
itself (lr is 0x4000a6d0, not 0x4000a808, on the branch path):
  0x4000a884  mov r7, #0
  0x4000a888  b 0x4000a808          (same target as the blx r5 return)
p0 round → CMD:START = the a884 words land and run; silence = they do not
(the original `mov r8,r0; bl log; ...` runs → epilogue).

3ef L0: 0x4000a6e4 `bhi 0x4000a6f4` → `b 0x4000a6f4` (always skip the
"\n@Protocol: DPC CALL\n" log call in the DPC block).

Rounds: nop, L0, t0, t1, d0, p0, d1 (cb = 0x4000a884 LAST).
  p0 True + d1 True → the a884 code and the DPC call both work with the
    log skipped → the log call at 0x4000a6f0 is the killer.
  p0 True + d1 False → the DPC block dies even with the log skipped.
  p0 False (silence) → the a884 words never run.

Run: L1_DA1BOOT=1 L1_DA1BOOT_INFO=1 L1_ROUND3_FILE="$(cat brom_da_test/da1boot/l2run3ef/files.txt)" \
     ./brom_da_test/run_l1.sh 3ef
"""
import os
import subprocess

ROOT = os.environ.get("TAIKO_ROOT", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PY = os.path.join(ROOT, "mtkclient/.venv/bin/python")
STUB = os.path.join(ROOT, "brom_da_test/build_l1_stub.py")
OUTDIR = os.path.join(ROOT, "brom_da_test/da1boot/d19stub")
LIST_OUT = os.path.join(ROOT, "brom_da_test/da1boot/l2run3ef/files.txt")

ROUNDS = [
    ("nop.bin", 0x4000A5D8, 0xE320F000),   # nop the bne (as in 3ec..3ee)
    ("L0.bin", 0x4000A6E4, 0xEA000002),    # b 0x4000a6f4  (skip the DPC CALL log)
    ("t0.bin", 0x4000A884, 0xE3A07000),    # mov r7, #0
    ("t1.bin", 0x4000A888, 0xEAFFFFDE),    # b 0x4000a808   (0x4000a888+8-0x88)
    ("d0.bin", 0x400673E8, 0x00000000),    # dpc name = 0
    ("p0.bin", 0x4000A6D8, 0x0A000069),    # beq 0x4000a884 (was beq 0x4000a838)
    ("d1.bin", 0x400673EC, 0x4000A884),    # dpc cb = 0x4000a884 LAST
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
    new = ["brom_da_test/da1boot/d19stub/" + n for n, _, _ in ROUNDS]
    os.makedirs(os.path.dirname(LIST_OUT), exist_ok=True)
    open(LIST_OUT, "w").write(",".join(new))
    print(f"wrote {LIST_OUT} ({len(new)} rounds: nop, L0, t0, t1, d0, p0, d1)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
