#!/usr/bin/env python3
"""Build the 3dl control list (offline, no device): the 3dg list WITHOUT the
L2/L1 switch.

Before the round-3 series the harness's round-2 CMD:SET-HOST-INFO (with
<info>) got CMD:END OK.  After the round-3 series (L2 table at 0x42000000,
L1[0] -> the table, mmufix3, tlbsync) the same command got CMD:END ERR (3dg/
3dh) and the handler stubs at 0x400023c0 gave nothing at all (3di/3dj/3dk).

3dl keeps everything of the 3dg list that does not touch the MMU/L1:
hs_00..07 + da1heap w0..w4 + da1ret0 w0/w1 + d3stub nop/h0/h1 (18 rounds)
and drops the 1024 L2 words, l1low, mmufix3 and tlbsync.

Run with L1_DA1BOOT=1 L1_DA1BOOT_INFO=1 (the <info> that round-2 had):
  CMD:END OK (or a reply at all) -> the L1/L2 switch is what breaks the
  da1boot step;  ERR/silence again -> it is not the switch.
"""
import os

ROOT = os.environ.get("TAIKO_ROOT", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
LIST_IN = os.path.join(ROOT, "brom_da_test/da1boot/l2run3dg/files.txt")
LIST_OUT = os.path.join(ROOT, "brom_da_test/da1boot/l2run3dl/files.txt")

DROP = ("/l2/e", "l2/l1low", "mmufix3", "tlbsync")


def main():
    files = open(LIST_IN).read().strip().split(",")
    keep = [f for f in files if not any(d in f for d in DROP)]
    os.makedirs(os.path.dirname(LIST_OUT), exist_ok=True)
    open(LIST_OUT, "w").write(",".join(keep))
    print(f"wrote {LIST_OUT} ({len(keep)} of {len(files)} rounds)")
    for f in keep:
        print("  ", f.split("/")[-2] + "/" + f.split("/")[-1])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
