import sys, struct, hashlib, lzma, json
import urllib.request

URL = sys.argv[1]
OUT = sys.argv[2]
WANT = sys.argv[3] if len(sys.argv) > 3 else 'preloader_raw'

def get_range(url, a, b):
    req = urllib.request.Request(url, headers={'Range': f'bytes={a}-{b}', 'User-Agent': 'Mozilla/5.0'})
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.read()

def get_head(url):
    req = urllib.request.Request(url, headers={'Range': 'bytes=0-0', 'User-Agent': 'Mozilla/5.0'})
    with urllib.request.urlopen(req, timeout=60) as r:
        cr = r.headers.get('Content-Range')  # bytes 0-0/5824899288
        return int(cr.split('/')[1])

total = get_head(URL)
print("size", total)

def find_eocd(tail, base_off):
    i = tail.rfind(b'PK\x05\x06')
    assert i >= 0
    (sig, disk, cddisk, n1, n2, cd_size, cd_off, clen) = struct.unpack_from('<IHHHHIIH', tail, i)
    return i, cd_size, cd_off, n1, n2

# fetch tail 512 KB
t0 = max(0, total - 512*1024)
tail = get_range(URL, t0, total-1)
i, cd_size, cd_off, n1, n2 = find_eocd(tail, t0)
zip64 = (cd_size == 0xFFFFFFFF or cd_off == 0xFFFFFFFF or n1 == 0xFFFF)
print("eocd at file", hex(t0+i), "zip64?", zip64, "cd_off", hex(cd_off), "cd_size", cd_size, "entries", n2)

if zip64:
    li = tail.rfind(b'PK\x06\x07')
    assert li >= 0
    (sig, disk, z64off, disks) = struct.unpack_from('<IIQI', tail, li)
    print("zip64 locator at", hex(t0+li), "z64 eocd off", hex(z64off))
    # fetch zip64 eocd (56 bytes)
    z = get_range(URL, z64off, z64off + 63)
    sig, size, vmade, vneed, disk, cddisk, ne_disk, ne, cd_size64, cd_off64 = struct.unpack_from('<IQHHIIQQQQ', z, 0)
    print("zip64 eocd:", hex(z64off), "entries", ne, "cd_off", hex(cd_off64), "cd_size", cd_size64)
    cd_off = cd_off64; cd_size = cd_size64

cd = get_range(URL, cd_off, cd_off + cd_size - 1)
# parse central directory entries
p = 0
entries = {}
while p + 46 <= len(cd) and cd[p:p+4] == b'PK\x01\x02':
    (sig, vmade, vneed, flag, method, mtime, mdate, crc, csize, usize, nlen, elen, clen, disk, iattr, eattr, off) = struct.unpack_from('<IHHHHHHIIIHHHHHII', cd, p)
    name = cd[p+46:p+46+nlen].decode('utf-8','replace')
    extra = cd[p+46+nlen:p+46+nlen+elen]
    # zip64 extra
    j = 0
    while j + 4 <= len(extra):
        hid, hsz = struct.unpack_from('<HH', extra, j)
        if hid == 1:
            q = j + 4
            vals = []
            if usize == 0xFFFFFFFF: vals.append(('usize', struct.unpack_from('<Q', extra, q)[0])); q += 8
            if csize == 0xFFFFFFFF: vals.append(('csize', struct.unpack_from('<Q', extra, q)[0])); q += 8
            if off == 0xFFFFFFFF: vals.append(('off', struct.unpack_from('<Q', extra, q)[0])); q += 8
            for k,v in vals:
                if k=='usize': usize=v
                if k=='csize': csize=v
                if k=='off': off=v
        j += 4 + hsz
    entries[name] = dict(method=method, csize=csize, usize=usize, off=off, crc=crc)
    p += 46 + nlen + elen + clen
print("entries:", {k:(v['method'],v['usize'],hex(v['off'])) for k,v in list(entries.items())[:6]}, "... total", len(entries))
e = entries['payload.bin']
print("payload.bin", e)
# local header
lh = get_range(URL, e['off'], e['off'] + 29)
(sig, vneed, flag, method, mtime, mdate, crc, csize, usize, nlen, elen) = struct.unpack_from('<IHHHHHIIIHH', lh, 0)
assert lh[:4] == b'PK\x03\x04'
pdata = e['off'] + 30 + nlen + elen
print("payload data starts at zip offset", hex(pdata), "method", method)

# payload header
h = get_range(URL, pdata, pdata + 24 + 300000 - 1)
assert h[:4] == b'CrAU'
ver = struct.unpack('>Q', h[4:12])[0]
msize = struct.unpack('>Q', h[12:20])[0]
sigsize = struct.unpack('>I', h[20:24])[0] if ver >= 2 else 0
print("payload ver", ver, "manifest", msize, "sig", sigsize)
if 24 + msize > len(h):
    h += get_range(URL, pdata + len(h), pdata + 24 + msize - 1)

sys.path.insert(0, '/tmp/payloadx')
from pb import parse_header, manifest_partitions
parts, hdr, msize, sigsize = manifest_partitions(h, msize, sigsize)
data_start = 24 + msize + sigsize
tgt = [p for p in parts if WANT in p['name']]
assert tgt, [p['name'] for p in parts]
for p in tgt:
    print("==", p['name'], p.get('info'))
    op = [o for o in p['ops'] if o['type'] != 6]
    for o in p['ops']:
        print("   op", o)
    # take first non-zero op
    o = p['ops'][0]
    doff = data_start + o['data_offset']; dlen = o['data_length']
    print("fetch payload blob", hex(doff), dlen, "type", o['type'])
    blob = get_range(URL, pdata + doff, pdata + doff + dlen - 1)
    if o['type'] == 8:
        raw = lzma.decompress(blob)
    else:
        raw = blob
    sha = hashlib.sha256(raw).hexdigest()
    print("decompressed", len(raw), "sha", sha, "info", p.get('info'))
    open(OUT, 'wb').write(raw)
    print("wrote", OUT)
