/* rpmb_bsg — legacy UFS RPMB via the MTK bsg RPMB device (/dev/0:0:0:49476).
 *
 * Transport: SG_IO with SCSI SECURITY PROTOCOL IN/OUT (0xA2/0xB5, protocol
 * 0xEC, CDB 12 bytes, alloc length = nblocks * 512 big-endian) — the same
 * framing libmtk_bsg.so uses (scsi_security_in/out, send_scsi_cmd).
 *
 * RPMB frame (512 B): MAC @0xC4, data @0xE4, nonce @0x1E4, write counter
 * @0x1F4, addr @0x1F8 (BE16), block count @0x1FA (BE16), result @0x1FC
 * (BE16), req/resp type @0x1FE (BE16).  MAC = HMAC-SHA256(key32, per block:
 * data[256] | nonce[16] | counter[4] | addr[2] | count[2] | result[2] |
 * type[2]) — same byte order as stored (rpmb_calc_hmac_sha256 in libmtk_bsg).
 *
 * Types: 1 = key prog, 2 = read write counter, 3 = write, 4 = read,
 * 5 = read result.  A write (3) is followed by an extra SECURITY OUT with a
 * zeroed frame of type 5 before the SECURITY IN (do_rpmb_op logic).
 *
 * usage:
 *   rpmb_bsg read <addr> [outfile]           read 1 block (256 B payload)
 *   rpmb_bsg counter                         read the write counter
 *   rpmb_bsg write <addr> <datafile> <keyfile>   write 1 block (256 B, key 32 B)
 *   rpmb_bsg install <sigfile> <keyfile>     write the unlock record:
 *        0xffe0 "Jz8PNRUF", 0xffe1 LE32 sig_len, 0xffe2 signature (<= 256 B)
 *   dev path defaults to /dev/0:0:0:49476, override with RPMB_DEV.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <sys/ioctl.h>

#define SG_IO 0x2285
#define F_MAC 0xC4
#define F_DATA 0xE4
#define F_NONCE 0x1E4
#define F_COUNTER 0x1F4
#define F_ADDR 0x1F8
#define F_COUNT 0x1FA
#define F_RESULT 0x1FC
#define F_TYPE 0x1FE

struct sg_io_v4 {
    int32_t guard;
    uint32_t protocol, subprotocol;
    uint32_t request_len; uint64_t request;
    uint64_t request_tag;
    uint32_t request_attr, request_priority, request_extra;
    uint32_t max_response_len; uint64_t response;
    uint32_t dout_iovec_count, dout_xfer_len, din_iovec_count, din_xfer_len;
    uint64_t dout_xferp, din_xferp;
    uint32_t timeout, flags;
    uint64_t usr_ptr;
    uint32_t spare_in;
    uint32_t driver_status, transport_status, device_status, retry_delay, info, duration;
    uint32_t response_len;
    int32_t din_resid, dout_resid;
    uint64_t generated_tag;
    uint32_t spare_out, padding;
};

static uint16_t rd_be16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static uint32_t rd_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static void wr_be16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void wr_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}

/* ---------- SHA-256 / HMAC-SHA-256 ---------- */
struct sha256_ctx { uint32_t h[8]; uint64_t len; uint8_t buf[64]; size_t n; };
static const uint32_t K256[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};
static uint32_t ror32(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }
static void sha256_block(struct sha256_ctx *c, const uint8_t *p) {
    uint32_t w[64], a, b, cc, d, e, f, g, h;
    for (int i = 0; i < 16; i++) w[i] = rd_be32(p + 4 * i);
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ror32(w[i-15], 7) ^ ror32(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = ror32(w[i-2], 17) ^ ror32(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    a=c->h[0]; b=c->h[1]; cc=c->h[2]; d=c->h[3]; e=c->h[4]; f=c->h[5]; g=c->h[6]; h=c->h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = ror32(e,6) ^ ror32(e,11) ^ ror32(e,25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = h + S1 + ch + K256[i] + w[i];
        uint32_t S0 = ror32(a,2) ^ ror32(a,13) ^ ror32(a,22);
        uint32_t maj = (a & b) ^ (a & cc) ^ (b & cc);
        uint32_t t2 = S0 + maj;
        h=g; g=f; f=e; e=d+t1; d=cc; cc=b; b=a; a=t1+t2;
    }
    c->h[0]+=a; c->h[1]+=b; c->h[2]+=cc; c->h[3]+=d; c->h[4]+=e; c->h[5]+=f; c->h[6]+=g; c->h[7]+=h;
}
static void sha256_init(struct sha256_ctx *c) {
    c->h[0]=0x6a09e667; c->h[1]=0xbb67ae85; c->h[2]=0x3c6ef372; c->h[3]=0xa54ff53a;
    c->h[4]=0x510e527f; c->h[5]=0x9b05688c; c->h[6]=0x1f83d9ab; c->h[7]=0x5be0cd19;
    c->len = 0; c->n = 0;
}
static void sha256_update(struct sha256_ctx *c, const uint8_t *p, size_t n) {
    c->len += n;
    while (n) {
        size_t k = 64 - c->n; if (k > n) k = n;
        memcpy(c->buf + c->n, p, k); c->n += k; p += k; n -= k;
        if (c->n == 64) { sha256_block(c, c->buf); c->n = 0; }
    }
}
static void sha256_final(struct sha256_ctx *c, uint8_t out[32]) {
    uint64_t bits = c->len * 8;
    uint8_t pad = 0x80; sha256_update(c, &pad, 1);
    uint8_t z = 0; while (c->n != 56) sha256_update(c, &z, 1);
    uint8_t lb[8]; for (int i = 0; i < 8; i++) lb[i] = (uint8_t)(bits >> (56 - 8 * i));
    sha256_update(c, lb, 8);
    for (int i = 0; i < 8; i++) {
        out[4*i]   = (uint8_t)(c->h[i] >> 24); out[4*i+1] = (uint8_t)(c->h[i] >> 16);
        out[4*i+2] = (uint8_t)(c->h[i] >> 8);  out[4*i+3] = (uint8_t)c->h[i];
    }
}
struct hmac_ctx { struct sha256_ctx inner; uint8_t okey[64]; };
static void hmac_init(struct hmac_ctx *h, const uint8_t *key, size_t klen) {
    uint8_t k[64]; memset(k, 0, sizeof k);
    if (klen > 64) { struct sha256_ctx t; sha256_init(&t); sha256_update(&t, key, klen); sha256_final(&t, k); }
    else memcpy(k, key, klen);
    uint8_t ipad[64]; for (int i = 0; i < 64; i++) { ipad[i] = k[i] ^ 0x36; h->okey[i] = k[i] ^ 0x5c; }
    sha256_init(&h->inner); sha256_update(&h->inner, ipad, 64);
}
static void hmac_update(struct hmac_ctx *h, const uint8_t *p, size_t n) { sha256_update(&h->inner, p, n); }
static void hmac_final(struct hmac_ctx *h, uint8_t out[32]) {
    uint8_t ih[32]; sha256_final(&h->inner, ih);
    struct sha256_ctx o; sha256_init(&o); sha256_update(&o, h->okey, 64); sha256_update(&o, ih, 32);
    sha256_final(&o, out);
}

/* ---------- bsg SCSI ---------- */
static int bsg_scsi(int fd, int is_in, const uint8_t *cdb, uint8_t *buf, uint32_t len) {
    struct sg_io_v4 io; memset(&io, 0, sizeof io);
    io.guard = 'Q'; io.protocol = 0; io.subprotocol = 0;
    io.request_len = 12; io.request = (uint64_t)(uintptr_t)cdb;
    if (is_in) { io.din_xfer_len = len; io.din_xferp = (uint64_t)(uintptr_t)buf; }
    else       { io.dout_xfer_len = len; io.dout_xferp = (uint64_t)(uintptr_t)buf; }
    io.timeout = 5000;
    int rc = ioctl(fd, SG_IO, &io);
    if (rc < 0) {
        fprintf(stderr, "SG_IO %s: rc=%d errno=%d (%s)\n", is_in ? "IN" : "OUT", rc, errno, strerror(errno));
        return -1;
    }
    if (io.driver_status || io.transport_status || io.device_status) {
        fprintf(stderr, "SG_IO %s: drv=0x%x trn=0x%x dev=0x%x resid=%d\n", is_in ? "IN" : "OUT",
                io.driver_status, io.transport_status, io.device_status,
                is_in ? io.din_resid : io.dout_resid);
        return -2;
    }
    return 0;
}

static int rpmb_scsi(int fd, int is_in, uint8_t *buf, unsigned nblocks) {
    uint8_t cdb[12]; memset(cdb, 0, sizeof cdb);
    cdb[0] = is_in ? 0xA2 : 0xB5;   /* SECURITY PROTOCOL IN / OUT */
    cdb[1] = 0xEC;                  /* UFS RPMB protocol */
    cdb[2] = 0x00;                  /* region */
    cdb[3] = 0x01;
    uint32_t len = nblocks * 512;
    cdb[6] = (uint8_t)(len >> 24); cdb[7] = (uint8_t)(len >> 16);
    cdb[8] = (uint8_t)(len >> 8);  cdb[9] = (uint8_t)len;
    return bsg_scsi(fd, is_in, cdb, buf, len);
}

static void fill_nonce(uint8_t *p) {
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) { ssize_t r = read(fd, p, 16); (void)r; close(fd); }
    else memset(p, 0x5a, 16);
}

static void rpmb_mac(const uint8_t key[32], const uint8_t *frames, unsigned n, uint8_t out[32]) {
    struct hmac_ctx h; hmac_init(&h, key, 32);
    for (unsigned i = 0; i < n; i++) {
        const uint8_t *f = frames + (size_t)i * 512;
        hmac_update(&h, f + F_DATA, 0x100);
        hmac_update(&h, f + F_NONCE, 0x10);
        hmac_update(&h, f + F_COUNTER, 4);
        hmac_update(&h, f + F_ADDR, 2);
        hmac_update(&h, f + F_COUNT, 2);
        hmac_update(&h, f + F_RESULT, 2);
        hmac_update(&h, f + F_TYPE, 2);
    }
    hmac_final(&h, out);
}

static int rpmb_counter(int fd, uint32_t *counter, uint16_t *result) {
    uint8_t req[512]; memset(req, 0, sizeof req);
    fill_nonce(req + F_NONCE);
    wr_be16(req + F_TYPE, 2);
    if (rpmb_scsi(fd, 0, req, 1) != 0) return -1;
    uint8_t rsp[512]; memset(rsp, 0, sizeof rsp);
    if (rpmb_scsi(fd, 1, rsp, 1) != 0) return -2;
    *result = rd_be16(rsp + F_RESULT);
    *counter = rd_be32(rsp + F_COUNTER);
    return 0;
}

static int rpmb_read(int fd, uint16_t addr, uint8_t data[256], uint16_t *result) {
    uint8_t req[512]; memset(req, 0, sizeof req);
    fill_nonce(req + F_NONCE);
    wr_be16(req + F_ADDR, addr);
    wr_be16(req + F_COUNT, 1);
    wr_be16(req + F_TYPE, 4);
    if (rpmb_scsi(fd, 0, req, 1) != 0) return -1;
    uint8_t rsp[512]; memset(rsp, 0, sizeof rsp);
    if (rpmb_scsi(fd, 1, rsp, 1) != 0) return -2;
    *result = rd_be16(rsp + F_RESULT);
    memcpy(data, rsp + F_DATA, 256);
    return 0;
}

static int rpmb_write(int fd, uint16_t addr, const uint8_t data[256], const uint8_t key[32], uint16_t *result) {
    uint32_t counter = 0; uint16_t res = 0;
    if (rpmb_counter(fd, &counter, &res) != 0) return -1;
    if (res != 0) { *result = res; return 0; }
    uint8_t req[512]; memset(req, 0, sizeof req);
    memcpy(req + F_DATA, data, 256);
    wr_be32(req + F_COUNTER, counter);
    wr_be16(req + F_ADDR, addr);
    wr_be16(req + F_COUNT, 1);
    wr_be16(req + F_TYPE, 3);
    uint8_t mac[32];
    rpmb_mac(key, req, 1, mac);
    memcpy(req + F_MAC, mac, 32);
    if (rpmb_scsi(fd, 0, req, 1) != 0) return -2;
    uint8_t rreq[512]; memset(rreq, 0, sizeof rreq);
    wr_be16(rreq + F_TYPE, 5);
    if (rpmb_scsi(fd, 0, rreq, 1) != 0) return -3;
    uint8_t rsp[512]; memset(rsp, 0, sizeof rsp);
    if (rpmb_scsi(fd, 1, rsp, 1) != 0) return -4;
    *result = rd_be16(rsp + F_RESULT);
    return 0;
}

#ifdef HOST_TEST
int main(void) {
    struct sha256_ctx c; uint8_t h[32];
    sha256_init(&c); sha256_update(&c, (const uint8_t *)"abc", 3); sha256_final(&c, h);
    printf("sha256(abc)=");
    for (int i = 0; i < 32; i++) printf("%02x", h[i]);
    printf("\n");
    struct hmac_ctx hm; uint8_t key[20]; memset(key, 0x0b, 20);
    hmac_init(&hm, key, 20); hmac_update(&hm, (const uint8_t *)"Hi There", 8); hmac_final(&hm, h);
    printf("hmac(rfc4231#1)=");
    for (int i = 0; i < 32; i++) printf("%02x", h[i]);
    printf("\n");
    return 0;
}
#else
static uint16_t g_result;
static int open_dev(void) {
    const char *dev = getenv("RPMB_DEV");
    if (!dev) dev = "/dev/0:0:0:49476";
    int fd = open(dev, O_RDWR);
    if (fd < 0) fprintf(stderr, "open %s: %s\n", dev, strerror(errno));
    return fd;
}
int main(int argc, char **argv) {
    const char *cmd = argc > 1 ? argv[1] : "";
    int fd = open_dev();
    if (fd < 0) return 2;
    if (!strcmp(cmd, "counter")) {
        uint32_t counter = 0;
        if (rpmb_counter(fd, &counter, &g_result) != 0) return 3;
        printf("result=%u counter=%u (0x%x)\n", g_result, counter, counter);
        return g_result ? 4 : 0;
    }
    if (!strcmp(cmd, "read") && argc > 2) {
        uint16_t addr = (uint16_t)strtoul(argv[2], 0, 0);
        uint8_t data[256];
        if (rpmb_read(fd, addr, data, &g_result) != 0) return 3;
        printf("result=%u addr=0x%04x\n", g_result, addr);
        if (g_result) return 4;
        const char *out = argc > 3 ? argv[3] : 0;
        if (out) {
            FILE *f = fopen(out, "wb");
            if (!f) { perror("fopen"); return 5; }
            fwrite(data, 1, 256, f); fclose(f);
        } else {
            fwrite(data, 1, 256, stdout);
        }
        return 0;
    }
    if (!strcmp(cmd, "write") && argc > 4) {
        uint16_t addr = (uint16_t)strtoul(argv[2], 0, 0);
        uint8_t data[256], key[32];
        FILE *f = fopen(argv[3], "rb");
        if (!f || fread(data, 1, 256, f) != 256) { fprintf(stderr, "bad data file\n"); return 5; }
        fclose(f);
        f = fopen(argv[4], "rb");
        if (!f || fread(key, 1, 32, f) != 32) { fprintf(stderr, "bad key file (need 32 bytes)\n"); return 5; }
        fclose(f);
        if (rpmb_write(fd, addr, data, key, &g_result) != 0) return 3;
        printf("result=%u addr=0x%04x\n", g_result, addr);
        return g_result ? 4 : 0;
    }
    if (!strcmp(cmd, "install") && argc > 3) {
        uint8_t sig[256], key[32], blk[256];
        memset(sig, 0, sizeof sig);
        FILE *f = fopen(argv[2], "rb");
        if (!f) { perror("sig file"); return 5; }
        size_t n = fread(sig, 1, sizeof sig, f);
        fclose(f);
        if (n == 0 || n > 256) { fprintf(stderr, "bad sig file (1..256 bytes)\n"); return 5; }
        f = fopen(argv[3], "rb");
        if (!f || fread(key, 1, 32, f) != 32) { fprintf(stderr, "bad key file (need 32 bytes)\n"); return 5; }
        fclose(f);
        /* 0xffe0: magic block (unchanged content) */
        memset(blk, 0, sizeof blk); memcpy(blk, "Jz8PNRUF", 8);
        if (rpmb_write(fd, 0xffe0, blk, key, &g_result) != 0) return 3;
        if (g_result) { printf("magic block result=%u\n", g_result); return 4; }
        /* 0xffe1: sig_len, native u32 LE (rpmb_commit_inner writes this dword) */
        memset(blk, 0, sizeof blk);
        blk[0] = (uint8_t)n; blk[1] = (uint8_t)(n >> 8); blk[2] = (uint8_t)(n >> 16); blk[3] = (uint8_t)(n >> 24);
        if (rpmb_write(fd, 0xffe1, blk, key, &g_result) != 0) return 3;
        if (g_result) { printf("len block result=%u\n", g_result); return 4; }
        /* 0xffe2: signature bytes (zero padded) */
        if (rpmb_write(fd, 0xffe2, sig, key, &g_result) != 0) return 3;
        printf("install done: sig_len=%zu result=%u\n", n, g_result);
        return g_result ? 4 : 0;
    }
    fprintf(stderr, "usage: %s read <addr> [out] | counter | write <addr> <data256> <key32> | install <sig> <key32>\n", argv[0]);
    return 1;
}
#endif
