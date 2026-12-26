#!/usr/bin/env python3
"""Rebuild the taiko hybrid lk_b container used for the 2026-12-25 unlock.

Inputs:
  --patched  OS3.0.304 lk container with the lk-unlock patch (lk_patched_4m.bin)
  --old      OS3.0.5.0 (April 2026) stock lk container (stock_lk_a_3050_4m.bin)

Output:
  new 4 MiB container:
    lk group          = patched 3.0.304 lk + its cert1 + override cert2 (1072 B)
    bl2_ext group     = old OS3.0.5.0 bl2_ext + its genuine cert1/cert2
    aee/lk_main_dtb/lk_dtbo = patched 3.0.304 (unchanged)
  padded with zeros to 4 MiB.

The script verifies every image's cert2 .2.1 (16-byte-padded payload SHA-256)
and .2.4 (header SHA-256) against the real image bytes before writing.
"""
import argparse
import hashlib
import struct
import sys

MAGIC = 0x58881688
ALIGN = 16
OID_P = bytes.fromhex("060760867693160201")  # 2.16.886.2454.2.1 payload hash
OID_H = bytes.fromhex("060760867693160204")  # 2.16.886.2454.2.4 header hash


def al16(n):
    return (n + ALIGN - 1) & ~(ALIGN - 1)


def parse_subimages(data):
    out = []
    off = 0
    while off + 0x200 <= len(data):
        magic, size = struct.unpack_from("<II", data, off)
        if magic != MAGIC:
            break
        end = off + 0x200 + size
        if end > len(data):
            break
        name = data[off + 8:off + 0x28].split(b"\0")[0].decode("latin1")
        out.append({
            "name": name,
            "off": off,
            "hdr": bytes(data[off:off + 0x200]),
            "body": bytes(data[off + 0x200:end]),
            "size": size,
        })
        off = al16(end)
    return out


def groups(subs):
    if len(subs) % 3:
        raise ValueError("subimage count not a multiple of 3")
    gs = []
    for i in range(0, len(subs), 3):
        g = subs[i:i + 3]
        if g[1]["name"] != "cert1" or g[2]["name"] != "cert2":
            raise ValueError("unexpected group layout at %d: %s" % (i, [x["name"] for x in g]))
        gs.append(g)
    return gs


def cert_hash(cert2_der, oid):
    at = cert2_der.find(oid)
    if at < 0:
        return None
    at += len(oid)
    if cert2_der[at:at + 2] != b"\x03\x21":
        return None
    return cert2_der[at + 3:at + 3 + 32]


def verify_group(g, label):
    img, cert1, cert2 = g
    padded = img["body"] + b"\0" * (al16(img["size"]) - img["size"])
    hp = cert_hash(cert2["body"], OID_P)
    hh = cert_hash(cert2["body"], OID_H)
    okp = hp == hashlib.sha256(padded).digest()
    okh = hh == hashlib.sha256(img["hdr"]).digest()
    print("  %-6s %-14s size=%-8d cert2=%-5d .2.1=%s .2.4=%s" %
          (label, img["name"], img["size"], cert2["size"], okp, okh))
    if not (okp and okh):
        raise ValueError("cert2 hash mismatch in %s %s" % (label, img["name"]))


def serialize(gs, total=4194304):
    out = bytearray()
    for g in gs:
        for s in g:
            out += s["hdr"] + s["body"]
            out += b"\0" * (al16(len(out)) - len(out))
    if len(out) > total:
        raise ValueError("container too large: %d" % len(out))
    out += b"\0" * (total - len(out))
    return bytes(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--patched", default="assets/lk_patched_304_4m.bin")
    ap.add_argument("--old", default="assets/stock_lk_a_3050_4m.bin")
    ap.add_argument("--out", default="assets/lk_b_hybrid_4m.bin")
    args = ap.parse_args()

    new_g = groups(parse_subimages(open(args.patched, "rb").read()))
    old_g = groups(parse_subimages(open(args.old, "rb").read()))
    if [g[0]["name"] for g in new_g] != ["lk", "bl2_ext", "aee", "lk_main_dtb", "lk_dtbo"]:
        raise SystemExit("unexpected new container groups: %s" % [g[0]["name"] for g in new_g])
    if [g[0]["name"] for g in old_g] != ["lk", "bl2_ext", "aee", "lk_main_dtb", "lk_dtbo"]:
        raise SystemExit("unexpected old container groups: %s" % [g[0]["name"] for g in old_g])

    print("input verification:")
    for g in new_g:
        verify_group(g, "new")
    for g in old_g:
        verify_group(g, "old")

    hybrid = [new_g[0], old_g[1], new_g[2], new_g[3], new_g[4]]
    blob = serialize(hybrid)
    open(args.out, "wb").write(blob)
    print("wrote %s (%d bytes) sha256=%s" % (args.out, len(blob), hashlib.sha256(blob).hexdigest()))
    print("output verification:")
    for g in groups(parse_subimages(blob)):
        verify_group(g, "out")


if __name__ == "__main__":
    main()
