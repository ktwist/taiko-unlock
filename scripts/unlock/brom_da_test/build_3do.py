#!/usr/bin/env python3
"""Build the 3do list (offline, no device): 3dn's single nop round + the body stub.

3dn: one round only (the dispatcher nop at 0x4000a5d8), stock SET-HOST-INFO
handler, `<info>` in the xml -> ack OK -> silence (no CMD:END).
3dl/3dm (18 rounds incl. nop + h0/h1, `<info>`) -> CMD:END ERR.
round-2 (no rounds) -> CMD:END OK.

3do = 3dn's nop + the two body-stub writes (0x400023c8 = mov r0,#0,
0x400023cc = pop {r4,r5,r6,sl,fp,pc}) = 3 rounds:

  CMD:END ERR -> the body stub runs after one round (silence -> ERR), same as
                 after 18;  CMD:END OK -> the 18-round list has another
                 trigger besides the stub.
"""
import os

ROOT = os.environ.get("TAIKO_ROOT", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
LIST_OUT = os.path.join(ROOT, "brom_da_test/da1boot/l2run3do/files.txt")


def main():
    files = [
        "brom_da_test/da1boot/d3stub/nop.bin",
        "brom_da_test/da1boot/d3stub/h0.bin",
        "brom_da_test/da1boot/d3stub/h1.bin",
    ]
    os.makedirs(os.path.dirname(LIST_OUT), exist_ok=True)
    open(LIST_OUT, "w").write(",".join(files))
    print(f"wrote {LIST_OUT} ({len(files)} rounds)")
    for f in files:
        assert os.path.exists(os.path.join(ROOT, f)), f
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
