#!/usr/bin/env python3
"""Build the patchcpy29 round series: one 68 B payload per 4 bytes of the
handler body (handler_x.bin -> 0x400023c8..).  A 128 B single-round payload
(run 71, the body embedded in the payload) died: the hijack payload only has
room for ~68 B (the free-list hole), so the body is installed 4 B per hijack
round, 15 rounds in one session.

  python brom_da_test/build_patchcpy29.py [body] [--outdir brom_da_test/r29]
"""
import argparse
import os
import struct
import subprocess
import sys

ROOT = os.environ.get("TAIKO_ROOT", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BODY = 0x400023C8


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("body", nargs="?", default=os.path.join(ROOT, "brom_da_test/handler_x.bin"))
    ap.add_argument("--outdir", default=os.path.join(ROOT, "brom_da_test/r29"))
    args = ap.parse_args()
    body = open(args.body, "rb").read()
    assert len(body) % 4 == 0, len(body)
    os.makedirs(args.outdir, exist_ok=True)
    files = []
    for i in range(0, len(body), 4):
        word = struct.unpack("<I", body[i:i + 4])[0]
        dst = BODY + i
        out = os.path.join(args.outdir, f"r29_{i // 4:02d}.bin")
        cmd = [os.path.join(ROOT, "mtkclient/.venv/bin/python"),
               os.path.join(ROOT, "brom_da_test/build_l1_stub.py"),
               "--mode", "patchcpy29", "--s", "0x1c000",
               "--dst", hex(dst), "--word", hex(word), "--out", out]
        r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
        assert r.returncode == 0 and "verify OK" in r.stdout, r.stdout + r.stderr
        files.append(out)
        print(f"{out}  {hex(dst)} <- {word:08x}")
    print(",".join(files))


if __name__ == "__main__":
    sys.exit(main())
