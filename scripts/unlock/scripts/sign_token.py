#!/usr/bin/env python3
"""Sign a taiko unlock token with lk_unlock_work/private.pem (raw RSA).

The patched LK's cold_verify performs a raw RSA public operation (e=65537),
then accepts a lax PKCS#1 v1.5 type-1 padding block whose payload is the
base64 token string, and finally compares only TLV tag 2 (CPUID + UFS hash).

Usage:
  python3 sign_token.py --token-file assets/unlock_token_<serial>.txt \
      --key assets/private.pem --out /tmp/sig.bin
  python3 sign_token.py --token-file <(fastboot_raw.py get-token) --key ... --out ...

Requires `openssl` in PATH (parses the private key text).
"""
import argparse
import re
import subprocess
import sys


def load_key(path):
    out = subprocess.check_output(
        ["openssl", "rsa", "-in", path, "-text", "-noout"],
        text=True, stderr=subprocess.DEVNULL)
    lines = out.splitlines()

    def block(name):
        i = lines.index(name + ":") + 1
        hx = ""
        while i < len(lines) and lines[i].startswith("    "):
            hx += lines[i].strip()
            i += 1
        return int(hx.replace(":", ""), 16)

    n = block("modulus")
    d = block("privateExponent")
    e = int(re.search(r"publicExponent: (\d+)", out).group(1))
    return n, e, d


def normalize_token(text):
    # accept `(bootloader) token: XXXX` lines (from fastboot) or raw base64 lines
    chunks = []
    for line in text.splitlines():
        if "token:" in line:
            chunks.append(line.split("token:", 1)[1].strip())
        else:
            s = line.strip()
            if s:
                chunks.append(s)
    tok = "".join(chunks)
    if not tok or any(c.isspace() for c in tok):
        raise SystemExit("could not parse token")
    return tok


def sign(token, n, e, d):
    tb = token.encode("ascii")
    size = (n.bit_length() + 7) // 8
    ff = size - 3 - len(tb)
    if ff < 8:
        raise SystemExit("token too long for 2048-bit type-1 padding (%d bytes)" % len(tb))
    block = b"\x00\x01" + b"\xff" * ff + b"\x00" + tb
    m = int.from_bytes(block, "big")
    s = pow(m, d, n)
    sig = s.to_bytes(size, "big")
    if pow(int.from_bytes(sig, "big"), e, n) != m:
        raise SystemExit("RSA self-check failed")
    return sig, ff


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--token-file", required=True)
    ap.add_argument("--key", default="assets/private.pem")
    ap.add_argument("--out", default="/tmp/taiko_unlock_sig.bin")
    args = ap.parse_args()
    token = normalize_token(open(args.token_file).read())
    n, e, d = load_key(args.key)
    sig, ff = sign(token, n, e, d)
    open(args.out, "wb").write(sig)
    print("token_len=%d key_bits=%d ff_pad=%d sig=%s (%d B) sha256=%s" %
          (len(token), n.bit_length(), ff, args.out, len(sig),
           __import__("hashlib").sha256(sig).hexdigest()))


if __name__ == "__main__":
    main()
