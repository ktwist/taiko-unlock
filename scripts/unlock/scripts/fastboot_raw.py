#!/usr/bin/env python3
"""Raw fastboot client over pyusb for the taiko bootloader.

Why this exists: on the 2026-12-25 session, the stock fastboot CLI timed out
against this tablet (silent/hung commands), while raw pyusb bulk fastboot
commands worked reliably and allowed multiple sequential commands.
Requires pyusb (the mtkclient venv has it: ../mtkclient/.venv/bin/python).

Examples:
  python3 fastboot_raw.py getvar unlocked
  python3 fastboot_raw.py oem lks
  python3 fastboot_raw.py get-token                 # parse `token:` INFO lines
  python3 fastboot_raw.py erase userdata
  python3 fastboot_raw.py flash misc assets/misc_pre_lktest_512k.bin
  python3 fastboot_raw.py stage assets/unlock_sig_<serial>.bin
  python3 fastboot_raw.py oem unlock
  python3 fastboot_raw.py unlock-with assets/unlock_sig_<serial>.bin  # stage + oem unlock
  python3 fastboot_raw.py reboot
  python3 fastboot_raw.py cmd "getvar:current-slot"
"""
import argparse
import sys
import time

import usb.core
import usb.util

VID, PID = 0x18D1, 0xD00D


class Fastboot:
    def __init__(self, serial=None):
        kwargs = {"idVendor": VID, "idProduct": PID}
        devs = list(usb.core.find(find_all=True, **kwargs))
        if not devs:
            raise SystemExit("no fastboot USB device %04x:%04x" % (VID, PID))
        dev = None
        for d in devs:
            try:
                s = usb.util.get_string(d, d.iSerialNumber) if d.iSerialNumber else ""
            except Exception:
                s = ""
            if not serial or s == serial:
                dev = d
                break
        if dev is None:
            raise SystemExit("no fastboot device with serial %s" % serial)
        self.dev = dev
        try:
            dev.set_configuration()
        except usb.core.USBError:
            pass
        cfg = dev.get_active_configuration()
        intf = cfg[(0, 0)]
        self.ep_out = usb.util.find_descriptor(
            intf, custom_match=lambda e: usb.util.endpoint_direction(e.bEndpointAddress) == usb.util.ENDPOINT_OUT)
        self.ep_in = usb.util.find_descriptor(
            intf, custom_match=lambda e: usb.util.endpoint_direction(e.bEndpointAddress) == usb.util.ENDPOINT_IN)
        usb.util.claim_interface(dev, 0)

    def close(self):
        try:
            usb.util.release_interface(self.dev, 0)
        except Exception:
            pass
        try:
            usb.util.dispose_resources(self.dev)
        except Exception:
            pass

    def _read_until_status(self, timeout=10.0):
        buf = b""
        t0 = time.time()
        while time.time() - t0 < timeout:
            try:
                chunk = bytes(self.ep_in.read(512, timeout=1000))
            except usb.core.USBTimeoutError:
                if buf:
                    continue
                continue
            if not chunk:
                continue
            buf += chunk
            # status can be at the start of a chunk or after INFO chunks
            if (b"OKAY" in buf) or (b"FAIL" in buf) or (b"DATA" in buf):
                # small grace read for a trailing part of the same response
                time.sleep(0.03)
                try:
                    while True:
                        buf += bytes(self.ep_in.read(512, timeout=60))
                except Exception:
                    pass
                break
        return buf

    def cmd(self, command, timeout=10.0, quiet=False):
        if not quiet:
            print("=>", command, flush=True)
        self.ep_out.write(command.encode("ascii"), timeout=2000)
        data = self._read_until_status(timeout)
        if not quiet:
            print("<-", repr(data[:2000]), flush=True)
        if b"FAIL" in data:
            return data, False
        return data, (b"OKAY" in data or b"DATA" in data)

    def download(self, blob, timeout=30.0):
        self.ep_out.write(("download:%08x" % len(blob)).encode(), timeout=2000)
        resp = self._read_until_status(timeout)
        print("<-", repr(resp[:120]), flush=True)
        if b"DATA" not in resp:
            raise SystemExit("download not accepted: %r" % resp[:80])
        # fastboot bulk OUT in 512-byte packets (wMaxPacketSize)
        for i in range(0, len(blob), 512):
            self.ep_out.write(blob[i:i + 512], timeout=3000)
        resp = self._read_until_status(timeout)
        print("<-", repr(resp[:200]), flush=True)
        if b"OKAY" not in resp:
            raise SystemExit("download failed: %r" % resp[:200])

    def flash(self, partition, path):
        blob = open(path, "rb").read()
        self.download(blob)
        return self.cmd("flash:" + partition, timeout=30.0)

    def stage(self, path):
        blob = open(path, "rb").read()
        self.download(blob)

    def unlock_with(self, path, do_oem_unlock=True):
        self.stage(path)
        if do_oem_unlock:
            return self.cmd("oem unlock", timeout=15.0)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--serial", default=None)
    sub = ap.add_subparsers(dest="what", required=True)
    p = sub.add_parser("getvar"); p.add_argument("name")
    p = sub.add_parser("oem"); p.add_argument("args", nargs="+")
    p = sub.add_parser("cmd"); p.add_argument("command")
    p = sub.add_parser("erase"); p.add_argument("partition")
    p = sub.add_parser("flash"); p.add_argument("partition"); p.add_argument("file")
    p = sub.add_parser("stage"); p.add_argument("file")
    p = sub.add_parser("unlock-with"); p.add_argument("file")
    sub.add_parser("reboot")
    sub.add_parser("get-token")
    args = ap.parse_args()

    fb = Fastboot(args.serial)
    try:
        if args.what == "getvar":
            data, ok = fb.cmd("getvar:" + args.name)
            print("VALUE:", data.split(b"OKAY", 1)[1].decode("latin1", "replace") if ok and b"OKAY" in data else "")
        elif args.what == "oem":
            data, ok = fb.cmd("oem " + " ".join(args.args))
            if not ok:
                sys.exit(2)
        elif args.what == "cmd":
            data, ok = fb.cmd(args.command)
            if not ok:
                sys.exit(2)
        elif args.what == "erase":
            data, ok = fb.cmd("erase:" + args.partition, timeout=60.0)
            if not ok:
                sys.exit(2)
        elif args.what == "flash":
            data, ok = fb.flash(args.partition, args.file)
            if not ok:
                sys.exit(2)
        elif args.what == "stage":
            fb.stage(args.file)
        elif args.what == "unlock-with":
            data, ok = fb.unlock_with(args.file)
            if not ok:
                sys.exit(2)
        elif args.what == "reboot":
            try:
                fb.cmd("reboot", timeout=3.0)
            except Exception as e:
                print("reboot sent (device may disconnect):", e)
        elif args.what == "get-token":
            data, ok = fb.cmd("oem get_token", timeout=20.0)
            text = data.decode("latin1", "replace")
            import re
            chunks = re.findall(r"token:\s*([A-Za-z0-9+/=]+)", text)
            tok = "".join(chunks)
            print("TOKEN_LEN:", len(tok))
            print("TOKEN:", tok)
            if tok:
                with open("token_live.txt", "w") as f:
                    f.write(tok + "\n")
                print("saved token_live.txt")
    finally:
        fb.close()


if __name__ == "__main__":
    main()
