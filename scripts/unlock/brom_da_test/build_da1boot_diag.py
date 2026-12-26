#!/usr/bin/env python3
"""Diagnostic stubs for the run 3bb silence (offline, no device).

Run 3bb: the da1boot stub called the DA1 cmd_boot_to (0x201244) and nothing
came back (the DA2 dispatcher would otherwise have written CMD:END).  These
small stubs are installed at the same address (0x400023c0, the DA2 SET-HOST-INFO
handler) instead of da1boot_stub.bin, and each returns a plain value so the
harness sees the dispatcher's CMD:END result:

  ret    mov r0,#0 ; bx lr                     -> CMD:END OK (stub path control)
  log    call 0x203654 (log-buffer clear)     -> CMD:END OK if the helper is fine
  parse  call 0x203654, then 0x2500f0(0, xml, 0x251f08) with the command XML
         (r1 on entry) -> returns the parse tree pointer (0 if the parse failed)

Builds brom_da_test/da1boot/<name>/db_XX.bin (patchcpy29, dst 0x400023c0 + 4*i)
and <name>/files.txt (comma list, for L1_ROUND3_FILE after the hs_00..07 words).

  python brom_da_test/build_da1boot_diag.py
"""
import os
import struct
import subprocess
import sys

ROOT = os.environ.get("TAIKO_ROOT", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
HANDLER_VA = 0x400023C0
LOG_CLEAR = 0x203654
XML_PARSE = 0x2500F0
XML_ROOT = 0x251F08       # "da" root path string used by cmd_boot_to


def movw(rd, imm16):
    return 0xE3000000 | ((imm16 >> 12) << 16) | (rd << 12) | (imm16 & 0xFFF)


def movt(rd, imm16):
    return 0xE3400000 | ((imm16 >> 12) << 16) | (rd << 12) | (imm16 & 0xFFF)


def call(reg, target):
    """movw/movt reg, target (3 words) - blx reg is appended by the caller."""
    return [movw(reg, target & 0xFFFF), movt(reg, target >> 16)]


def stubs():
    out = {}
    out["ret"] = [
        0xE3A00000,          # mov r0, #0
        0xE12FFF1E,          # bx lr
    ]
    # unsup: returns the dispatcher's "unsupported" code 0xc0010003 -> CMD:END
    # <result>ERR!UNSUPPORTED</result> if this written code actually runs
    out["unsup"] = [
        movw(0, 0x0003),     # movw r0, #3
        movt(0, 0xC001),     # movt r0, #0xc001     0xc0010003
        0xE12FFF1E,          # bx lr
    ]
    # mark: writes a 4 B "OK\0" frame with the DA's own write_packet (0x40009af0)
    # and then returns 0xc0010001: the frame proves the written stub at
    # 0x400023c0 really runs (the dispatcher's CMD:END never arrives otherwise)
    mark = [0xE92D4000]      # push {lr}
    mark += call(0, 0x4004D40D)   # r0 = "OK"
    mark += [0xE3A01004]     # mov r1, #4
    mark += call(2, 0x40009AF0)   # r2 = write_packet
    mark += [0xE12FFF32]     # blx r2
    mark += call(0, 0xC0010001)   # r0 = 0xc0010001
    mark += [0xE8BD8000]     # pop {pc}
    out["mark"] = mark
    # alloc: the stock handler first calls 0x40009e0c (allocate/reset the 0x1000
    # error buffer [0x400674c4]) - test whether a stub returning a plain error
    # code needs that call before the dispatcher's CMD:END `%s` message read
    alloc = [0xE92D4000]     # push {lr}
    alloc += call(2, 0x40009E0C)  # r2 = buffer alloc/reset
    alloc += [0xE12FFF32]    # blx r2
    alloc += call(0, 0xC0010001)  # r0 = 0xc0010001 (the stock handler's error)
    alloc += [0xE8BD8000]    # pop {pc}
    out["alloc"] = alloc
    log = [0xE92D4000]       # push {lr}
    log += call(2, LOG_CLEAR)
    log += [0xE12FFF32]      # blx r2
    log += [0xE3A00000]      # mov r0, #0
    log += [0xE8BD8000]      # pop {pc}
    out["log"] = log
    parse = [0xE92D4010,     # push {r4, lr}
             0xE1A04001]     # mov r4, r1 (the command XML text)
    parse += call(2, LOG_CLEAR)
    parse += [0xE12FFF32,    # blx r2
              0xE3A00000]    # mov r0, #0
    parse += [movw(2, XML_ROOT & 0xFFFF), movt(2, XML_ROOT >> 16)]
    parse += [0xE1A01004]    # mov r1, r4
    parse += call(3, XML_PARSE)
    parse += [0xE12FFF33,    # blx r3   (0x2500f0(0, xml, 0x251f08))
              0xE8BD8010]    # pop {r4, pc}
    out["parse"] = parse
    # probe: one [ctx] host read (read_packet(dst=0x68000000, &cap=0xFFFF)) and
    # return 0; if the stub is called the harness sees the read (its frame is
    # answered by L1_DA1BOOT_PROBE) and then the dispatcher's CMD:END
    probe = [0xE92D4010,     # push {r4, lr}
             0xE24DD008,     # sub sp, sp, #8
             0xE1A04000,     # mov r4, r0            (DA2 ctx)
             0xE5943000,     # ldr r3, [r4]          read fn
             0xE30F2FFF,     # movw r2, #0xffff
             0xE58D2000,     # str r2, [sp]          cap
             0xE1A0100D,     # mov r1, sp
             0xE3A00000,     # mov r0, #0
             0xE3460800,     # movt r0, #0x6800      0x68000000
             0xE12FFF33,     # blx r3
             0xE28DD008,     # add sp, sp, #8
             0xE8BD8010]     # pop {r4, pc}          returns the read result
    out["probe"] = probe
    return out


def main():
    base = os.path.join(ROOT, "brom_da_test/da1boot")
    for name, words in stubs().items():
        d = os.path.join(base, name)
        os.makedirs(d, exist_ok=True)
        files = []
        for i, w in enumerate(words):
            dst = HANDLER_VA + 4 * i
            out = os.path.join(d, f"db_{i:02d}.bin")
            cmd = [os.path.join(ROOT, "mtkclient/.venv/bin/python"),
                   os.path.join(ROOT, "brom_da_test/build_l1_stub.py"),
                   "--mode", "patchcpy29", "--s", "0x1c000",
                   "--dst", hex(dst), "--word", hex(w), "--out", out]
            r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
            assert r.returncode == 0 and "verify OK" in r.stdout, r.stdout + r.stderr
            files.append(out)
        open(os.path.join(d, "stub.bin"), "wb").write(b"".join(struct.pack("<I", w) for w in words))
        open(os.path.join(d, "files.txt"), "w").write(",".join(files))
        print(f"{name}: {len(words)} words, {os.path.relpath(d, ROOT)}/files.txt")
    return 0


if __name__ == "__main__":
    sys.exit(main())
