#!/usr/bin/env python3
"""Build the 3dn list (offline, no device): minimal rounds — only the nop.

3dm: the round-2 SET-HOST-INFO XML shape (<arg><info>1</info></arg>, 130 B)
after the 18 rounds of 3dl (hs x8, da1heap x5, da1ret0 x2, nop, h0/h1) ->
CMD:END ERR again, while round-2's own SET-HOST-INFO with <info> was OK.
So neither the L2/L1 switch nor the XML shape is the trigger; what is left
is the rounds themselves (their dst writes).

3dn keeps only the dispatcher `nop` round (0x4000a5d8 <- 0xE320F000): the
handler body at 0x400023c8 is left stock, so the stock SET-HOST-INFO handler
with <info> should answer OK exactly as in round 2.

  CMD:END OK  -> the stock handler + <info> still works after a single round
                 -> the breakage is in the h0/h1 body write (or hs/da1heap/
                 da1ret0); bisect from there.
  ERR/silence -> even the nop round (or anything after the round-2 handler
                 install) breaks the da1boot SET-HOST-INFO step.
"""
import os

ROOT = os.environ.get("TAIKO_ROOT", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
LIST_OUT = os.path.join(ROOT, "brom_da_test/da1boot/l2run3dn/files.txt")


def main():
    files = ["brom_da_test/da1boot/d3stub/nop.bin"]
    os.makedirs(os.path.dirname(LIST_OUT), exist_ok=True)
    open(LIST_OUT, "w").write(",".join(files))
    print(f"wrote {LIST_OUT} ({len(files)} round)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
