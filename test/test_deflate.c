/* Unit tests for the hand-rolled DEFLATE / zlib / gzip compressor (RFC 1950,
 * RFC 1951, RFC 1952) in src/deflate.c.
 *
 * Decodes using an independently written RFC 1951 canonical-Huffman inflate
 * decoder below (bit-by-bit canonical range matching, not reverse tables), so
 * wire bit order, block framing and checksums are cross-validated.
 * External cross-check against Python zlib/gzip runs in test/run_tests.sh and
 * during development.
 *
 * Prints "UNIT-PASS <group>" lines for test/run_tests.sh and exits nonzero on
 * any failure.
 */
#include "deflate.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;

#define CHECK(cond, ...)                                                     \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "  FAIL %s:%d: ", __FILE__, __LINE__);           \
            fprintf(stderr, __VA_ARGS__);                                    \
            fprintf(stderr, "\n");                                           \
            failures++;                                                      \
        }                                                                    \
    } while (0)

/* --- Independent RFC 1951 inflate decoder --------------------------------- */

typedef struct {
    const uint8_t *p;
    size_t n, pos;
    uint32_t bitbuf;
    unsigned bitcnt;
} BitReader;

static int br_bits(BitReader *br, unsigned n, uint32_t *out) {
    while (br->bitcnt < n) {
        if (br->pos >= br->n) return -1;
        br->bitbuf |= (uint32_t)br->p[br->pos++] << br->bitcnt;
        br->bitcnt += 8;
    }
    *out = br->bitbuf & ((1u << n) - 1u);
    br->bitbuf >>= n;
    br->bitcnt -= n;
    return 0;
}

static void br_align(BitReader *br) {
    br->bitbuf = 0;
    br->bitcnt = 0;
}

typedef struct {
    uint16_t count[16];
    uint16_t offset[16];
    uint16_t sym[288];
} HuffDec;

static int huff_build(HuffDec *h, const uint8_t *lens, int n, int max_bits) {
    unsigned code = 0;
    int i, bits, total = 0;
    memset(h, 0, sizeof(*h));
    for (i = 0; i < n; i++) {
        if (lens[i] > max_bits) return -1;
        if (lens[i]) { h->count[lens[i]]++; total++; }
    }
    if (total == 0) return -1;
    /* Kraft sum must be <= 1 (complete tree check via left codes). */
    {
        int left = 1;
        for (bits = 1; bits <= max_bits; bits++) {
            left <<= 1;
            left -= h->count[bits];
            if (left < 0) return -1; /* over-subscribed */
            h->offset[bits] = (uint16_t)(h->offset[bits - 1] + h->count[bits - 1]);
        }
    }
    /* sorted symbols by (length, symbol) */
    {
        int k = 0;
        for (bits = 1; bits <= max_bits; bits++)
            for (i = 0; i < n; i++)
                if (lens[i] == bits) h->sym[k++] = (uint16_t)i;
    }
    /* verify canonical codes fit: compute first code per length stored implicitly */
    (void)code;
    return 0;
}

static int huff_decode(BitReader *br, const HuffDec *h, int max_bits) {
    unsigned code = 0, first_code = 0, idx = 0;
    int len;
    for (len = 1; len <= max_bits; len++) {
        uint32_t b;
        if (br_bits(br, 1, &b) != 0) return -1;
        code = (code << 1) | b;
        if (h->count[len]) {
            if (code >= first_code && code - first_code < h->count[len])
                return h->sym[idx + (code - first_code)];
        }
        first_code = (first_code + h->count[len]) << 1;
        idx += h->count[len];
    }
    return -1;
}

static const uint16_t T_LEN_BASE[29] = {
    3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,
    163,195,227,258
};
static const uint8_t T_LEN_EB[29] = {
    0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0
};
static const uint16_t T_DIST_BASE[30] = {
    1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,
    2049,3073,4097,6145,8193,12289,16385,24577
};
static const uint8_t T_DIST_EB[30] = {
    0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13
};
static const uint8_t CL_ORDER[19] = {
    16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15
};

typedef struct {
    uint8_t *data;
    size_t len, cap;
} OutBuf;

static int out_push(OutBuf *o, uint8_t b) {
    if (o->len == o->cap) {
        size_t nc = o->cap ? o->cap * 2 : 4096;
        uint8_t *nd = (uint8_t *)realloc(o->data, nc);
        if (!nd) return -1;
        o->data = nd;
        o->cap = nc;
    }
    o->data[o->len++] = b;
    return 0;
}

/* Inflate raw DEFLATE stream. out_block_types bitmask records BTYPE values seen. */
static int inflate_raw_ref(const uint8_t *in, size_t in_len, OutBuf *out,
                           unsigned *btype_mask) {
    BitReader br = {in, in_len, 0, 0, 0};
    int bfinal = 0;
    while (!bfinal) {
        uint32_t v, btype;
        if (br_bits(&br, 1, &v) != 0) return -1;
        bfinal = (int)v;
        if (br_bits(&br, 2, &btype) != 0) return -1;
        *btype_mask |= (1u << btype);
        if (btype == 0) {
            uint32_t len, nlen, b;
            size_t i;
            br_align(&br);
            if (br_bits(&br, 16, &len) != 0 || br_bits(&br, 16, &nlen) != 0)
                return -1;
            if (((len ^ nlen) & 0xffffu) != 0xffffu) return -1;
            for (i = 0; i < len; i++) {
                if (br_bits(&br, 8, &b) != 0) return -1;
                if (out_push(out, (uint8_t)b) != 0) return -1;
            }
        } else if (btype == 1 || btype == 2) {
            HuffDec lh, dh;
            uint8_t llens[288], dlens[32];
            int i, hlit = 286, hdist = 30;
            if (btype == 1) {
                for (i = 0; i < 288; i++) llens[i] = i < 144 ? 8 : (i < 256 ? 9 : (i < 280 ? 7 : 8));
                for (i = 0; i < 32; i++) dlens[i] = 5;
                if (huff_build(&lh, llens, 288, 15) != 0 ||
                    huff_build(&dh, dlens, 32, 5) != 0) return -1;
            } else {
                uint32_t hl, hd, hc, tmp;
                uint8_t cl_lens[19], all_lens[320];
                HuffDec clh;
                size_t n_all, k = 0;
                if (br_bits(&br, 5, &hl) != 0 || br_bits(&br, 5, &hd) != 0 ||
                    br_bits(&br, 4, &hc) != 0) return -1;
                hlit = (int)hl + 257;
                hdist = (int)hd + 1;
                if (hlit > 286 || hdist > 30) return -1; /* RFC 1951 limits */
                memset(cl_lens, 0, sizeof(cl_lens));
                for (i = 0; i < (int)hc + 4; i++) {
                    if (br_bits(&br, 3, &tmp) != 0) return -1;
                    cl_lens[CL_ORDER[i]] = (uint8_t)tmp;
                }
                if (huff_build(&clh, cl_lens, 19, 7) != 0) return -1;
                n_all = (size_t)hlit + (size_t)hdist;
                while (k < n_all) {
                    int s = huff_decode(&br, &clh, 7);
                    if (s < 0) return -1;
                    if (s < 16) {
                        all_lens[k++] = (uint8_t)s;
                    } else if (s == 16) {
                        uint32_t ex;
                        size_t r, j;
                        if (k == 0 || br_bits(&br, 2, &ex) != 0) return -1;
                        r = ex + 3;
                        if (k + r > n_all) return -1;
                        for (j = 0; j < r; j++) { all_lens[k] = all_lens[k - 1]; k++; }
                    } else if (s == 17 || s == 18) {
                        uint32_t ex;
                        size_t r, j;
                        unsigned nb = (s == 17) ? 3 : 7, add = (s == 17) ? 3 : 11;
                        if (br_bits(&br, nb, &ex) != 0) return -1;
                        r = ex + add;
                        if (k + r > n_all) return -1;
                        for (j = 0; j < r; j++) all_lens[k++] = 0;
                    } else {
                        return -1;
                    }
                }
                memcpy(llens, all_lens, hlit);
                memcpy(dlens, all_lens + hlit, hdist);
                memset(dlens + hdist, 0, 32 - hdist);
                if (llens[256] == 0) return -1; /* EOB must be coded */
                if (huff_build(&lh, llens, hlit, 15) != 0) return -1;
                /* distance alphabet may be incomplete with 1 code of length 1 */
                {
                    HuffDec tmp_dh;
                    int nz = 0;
                    for (i = 0; i < hdist; i++) if (dlens[i]) nz++;
                    if (nz == 0) {
                        memset(&dh, 0, sizeof(dh));
                    } else if (huff_build(&tmp_dh, dlens, hdist, 15) != 0) {
                        return -1;
                    } else {
                        dh = tmp_dh;
                    }
                }
            }
            for (;;) {
                int s = huff_decode(&br, &lh, 15);
                if (s < 0) return -1;
                if (s < 256) {
                    if (out_push(out, (uint8_t)s) != 0) return -1;
                } else if (s == 256) {
                    break;
                } else {
                    size_t lex, dex, dist;
                    uint32_t ev;
                    int dc;
                    int lc = s - 257;
                    if (lc >= 29) return -1; /* 286, 287 invalid */
                    if (br_bits(&br, T_LEN_EB[lc], &ev) != 0) return -1;
                    lex = T_LEN_BASE[lc] + ev;
                    dc = huff_decode(&br, &dh, 15);
                    if (dc < 0 || dc >= 30) return -1;
                    if (br_bits(&br, T_DIST_EB[dc], &ev) != 0) return -1;
                    dist = T_DIST_BASE[dc] + ev;
                    if (dist > out->len || dist == 0) return -1;
                    for (dex = 0; dex < lex; dex++) {
                        uint8_t b = out->data[out->len - dist];
                        if (out_push(out, b) != 0) return -1;
                    }
                }
            }
        } else {
            return -1; /* BTYPE=11 reserved */
        }
    }
    return 0;
}

static uint32_t ref_crc32(const uint8_t *p, size_t n) {
    uint32_t c = 0xffffffffu;
    size_t i;
    for (i = 0; i < n; i++) {
        int k;
        c ^= p[i];
        for (k = 0; k < 8; k++) c = (c >> 1) ^ (c & 1 ? 0xedb88320u : 0u);
    }
    return c ^ 0xffffffffu;
}

static uint32_t ref_adler32(const uint8_t *p, size_t n) {
    uint32_t a = 1, b = 0;
    size_t i;
    for (i = 0; i < n; i++) {
        a = (a + p[i]) % 65521u;
        b = (b + a) % 65521u;
    }
    return (b << 16) | a;
}

/* PRNG (splitmix64) */
static uint64_t rng_state = 0x9e3779b97f4a7c15ull;
static uint64_t rnd64(void) {
    uint64_t z = (rng_state += 0x9e3779b97f4a7c15ull);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
    return z ^ (z >> 31);
}

static void report_group(const char *name, int before) {
    if (failures == before) printf("UNIT-PASS %s\n", name);
    else fprintf(stderr, "UNIT-FAIL %s (%d new failures)\n", name, failures - before);
}

/* Round-trip through raw deflate, inflate_ref and compare. */
static int roundtrip_raw(const uint8_t *data, size_t len, int level, unsigned *types) {
    Buffer out = {0};
    OutBuf dec = {0};
    unsigned mask = 0;
    int ok = 1;
    if (mf_deflate_raw(data, len, &out, level) != 0) ok = 0;
    if (ok && inflate_raw_ref((const uint8_t *)out.data, out.len, &dec, &mask) != 0)
        ok = 0;
    if (ok && (dec.len != len || (len && memcmp(dec.data, data, len) != 0)))
        ok = 0;
    if (types) *types = mask;
    free(out.data);
    free(dec.data);
    return ok;
}

int main(void) {
    int b;

    /* 1. Checksum standard vectors */
    b = failures;
    CHECK(mf_crc32("", 0) == 0, "crc32 empty");
    CHECK(mf_crc32("123456789", 9) == 0xcbf43926u, "crc32 123456789 got %08x", mf_crc32("123456789", 9));
    CHECK(mf_crc32("a", 1) == 0xe8b7be43u, "crc32 a");
    CHECK(mf_adler32("", 0) == 1u, "adler empty");
    CHECK(mf_adler32("Wikipedia", 9) == 0x11e60398u, "adler Wikipedia got %08x", mf_adler32("Wikipedia", 9));
    CHECK(mf_adler32("a", 1) == 0x00620062u, "adler a");
    report_group("deflate-checksums", b);

    /* 2. Stored blocks on incompressible data */
    b = failures;
    {
        size_t n = 180000;
        uint8_t *buf = (uint8_t *)malloc(n);
        size_t i;
        unsigned mask = 0;
        for (i = 0; i < n; i++) buf[i] = (uint8_t)(rnd64() >> 56);
        CHECK(roundtrip_raw(buf, n, 6, &mask), "stored roundtrip 180k");
        CHECK((mask & (1u << 0)) != 0, "expected BTYPE=0 stored block, mask=%x", mask);
        free(buf);
    }
    report_group("deflate-stored-blocks", b);

    /* 3. Fixed blocks */
    b = failures;
    {
        const uint8_t small[] = "tiny fixed-block candidate payload xyz";
        unsigned mask = 0;
        CHECK(roundtrip_raw(small, sizeof(small) - 1, 6, &mask), "small roundtrip");
        CHECK((mask & (1u << 1)) != 0, "expected BTYPE=1 fixed block, mask=%x", mask);
    }
    report_group("deflate-fixed-blocks", b);

    /* 4. Dynamic Huffman blocks */
    b = failures;
    {
        size_t n = 120000, k = 0;
        uint8_t *buf = (uint8_t *)malloc(n);
        const char *frag = "<li class=\"entry\"><a href=\"/item/42\">Minnow dynamic Huffman</a></li>\n";
        size_t fl = strlen(frag);
        unsigned mask = 0;
        while (k + fl < n) {
            memcpy(buf + k, frag, fl);
            k += fl;
            if (k % 4096 == 0) buf[k++] = (uint8_t)(rnd64() & 0xff);
        }
        CHECK(roundtrip_raw(buf, k, 6, &mask), "html roundtrip");
        CHECK((mask & (1u << 2)) != 0, "expected BTYPE=2 dynamic block, mask=%x", mask);
        free(buf);
    }
    report_group("deflate-dynamic-blocks", b);

    /* 5. zlib wrapper framing (RFC 1950) */
    b = failures;
    {
        const char *msg = "RFC 1950 zlib wrapper verification payload, repeated. RFC 1950 zlib wrapper verification payload.";
        size_t ml = strlen(msg);
        int lv;
        for (lv = 1; lv <= 9; lv += 2) {
            Buffer z = {0};
            OutBuf dec = {0};
            unsigned mask = 0;
            uint32_t hdr, adler;
            CHECK(mf_zlib_compress(msg, ml, &z, lv) == 0, "zlib compress lv=%d", lv);
            CHECK(z.len > 6, "zlib minimum length");
            hdr = ((uint32_t)(uint8_t)z.data[0] << 8) | (uint8_t)z.data[1];
            CHECK(((uint8_t)z.data[0] & 0x0f) == 8, "CM must be 8");
            CHECK(((uint8_t)z.data[0] >> 4) <= 7, "CINFO must be <= 7");
            CHECK(hdr % 31 == 0, "FCHECK invalid hdr=%x", hdr);
            CHECK(((uint8_t)z.data[1] & 0x20) == 0, "FDICT must be 0");
            adler = ((uint32_t)(uint8_t)z.data[z.len - 4] << 24) |
                    ((uint32_t)(uint8_t)z.data[z.len - 3] << 16) |
                    ((uint32_t)(uint8_t)z.data[z.len - 2] << 8) |
                    (uint32_t)(uint8_t)z.data[z.len - 1];
            CHECK(adler == ref_adler32((const uint8_t *)msg, ml), "adler trailer mismatch");
            CHECK(inflate_raw_ref((const uint8_t *)z.data + 2, z.len - 6, &dec, &mask) == 0 &&
                  dec.len == ml && memcmp(dec.data, msg, ml) == 0, "zlib raw inflate mismatch");
            free(z.data);
            free(dec.data);
        }
    }
    report_group("deflate-zlib-framing", b);

    /* 6. gzip wrapper framing (RFC 1952) */
    b = failures;
    {
        size_t n = 70000, i;
        uint8_t *buf = (uint8_t *)malloc(n);
        for (i = 0; i < n; i++) buf[i] = (uint8_t)("abcdefghij"[i % 10] ^ (i % 7 == 0 ? (i & 0x1f) : 0));
        for (int lv = 1; lv <= 9; lv += 4) {
            Buffer gz = {0};
            OutBuf dec = {0};
            unsigned mask = 0;
            uint32_t crc, isize;
            CHECK(mf_gzip_compress(buf, n, &gz, lv) == 0, "gzip compress");
            CHECK(gz.len > 18, "gzip min size");
            CHECK((uint8_t)gz.data[0] == 0x1f && (uint8_t)gz.data[1] == 0x8b &&
                  (uint8_t)gz.data[2] == 8 && (uint8_t)gz.data[3] == 0, "gzip header bytes");
            crc = (uint32_t)(uint8_t)gz.data[gz.len - 8] |
                  ((uint32_t)(uint8_t)gz.data[gz.len - 7] << 8) |
                  ((uint32_t)(uint8_t)gz.data[gz.len - 6] << 16) |
                  ((uint32_t)(uint8_t)gz.data[gz.len - 5] << 24);
            isize = (uint32_t)(uint8_t)gz.data[gz.len - 4] |
                    ((uint32_t)(uint8_t)gz.data[gz.len - 3] << 8) |
                    ((uint32_t)(uint8_t)gz.data[gz.len - 2] << 16) |
                    ((uint32_t)(uint8_t)gz.data[gz.len - 1] << 24);
            CHECK(crc == mf_crc32(buf, n) && crc == ref_crc32(buf, n), "gzip crc32 mismatch");
            CHECK(isize == (uint32_t)n, "gzip isize mismatch");
            CHECK(inflate_raw_ref((const uint8_t *)gz.data + 10, gz.len - 18, &dec, &mask) == 0 &&
                  dec.len == n && memcmp(dec.data, buf, n) == 0, "gzip raw inflate mismatch");
            free(gz.data);
            free(dec.data);
        }
        /* Empty gzip stream */
        {
            Buffer egz = {0};
            OutBuf dec = {0};
            unsigned mask = 0;
            CHECK(mf_gzip_compress("", 0, &egz, 6) == 0 && egz.len == 20, "empty gzip len=%zu", egz.len);
            CHECK(inflate_raw_ref((const uint8_t *)egz.data + 10, 2, &dec, &mask) == 0 && dec.len == 0,
                  "empty gzip inflate");
            free(egz.data);
            free(dec.data);
        }
        free(buf);
    }
    report_group("deflate-gzip-framing", b);

    /* 7. 32 KiB window wraparound and far distances */
    b = failures;
    {
        size_t n = 100000;
        uint8_t *buf = (uint8_t *)malloc(n);
        size_t i;
        for (i = 0; i < 32700; i++) buf[i] = (uint8_t)(rnd64() >> 32);
        /* Repeat pattern right at window boundary and beyond */
        memcpy(buf + 32710, buf, 5000);
        for (i = 37710; i < 65000; i++) buf[i] = (uint8_t)('A' + (i % 23));
        memcpy(buf + 65010, buf, 10000); /* references ~65 KB back -> only tail in window */
        for (i = 75010; i < n; i++) buf[i] = (uint8_t)(rnd64() >> 40);
        for (int lv = 1; lv <= 9; lv += 2) {
            CHECK(roundtrip_raw(buf, n, lv, NULL), "window wrap lv=%d", lv);
        }
        free(buf);
    }
    report_group("deflate-window-wrap", b);

    /* 8. Block and match length boundaries */
    b = failures;
    {
        static const size_t sizes[] = {0, 1, 2, 3, 257, 258, 259, 65534, 65535, 65536,
                                       65537, 131069, 131070, 131071, 131072, 200000};
        size_t maxn = sizes[sizeof(sizes) / sizeof(sizes[0]) - 1];
        uint8_t *rbuf = (uint8_t *)malloc(maxn);
        uint8_t *mbuf = (uint8_t *)malloc(maxn);
        size_t i, s;
        for (i = 0; i < maxn; i++) {
            rbuf[i] = (uint8_t)(rnd64() >> 48);
            mbuf[i] = (uint8_t)((i % 258 < 259 && i % 251 < 3) ? (i & 3) : ('a' + (i % 5)));
        }
        for (s = 0; s < sizeof(sizes) / sizeof(sizes[0]); s++) {
            size_t n = sizes[s];
            for (int lv = 1; lv <= 9; lv += 4) {
                CHECK(roundtrip_raw(rbuf, n, lv, NULL), "rand boundary n=%zu lv=%d", n, lv);
                CHECK(roundtrip_raw(mbuf, n, lv, NULL), "match boundary n=%zu lv=%d", n, lv);
            }
        }
        /* Single-byte runs of exact length 3..258 and beyond */
        for (s = 1; s <= 600; s++) {
            memset(mbuf, 'Q', s);
            CHECK(roundtrip_raw(mbuf, s, 6, NULL), "run Q len=%zu", s);
        }
        free(rbuf);
        free(mbuf);
    }
    report_group("deflate-boundary-sizes", b);

    /* 9. Deep skewed Huffman distributions (15-bit limit enforcement) */
    b = failures;
    {
        size_t n = 65535;
        uint8_t *buf = (uint8_t *)malloc(n);
        size_t i;
        /* Fibonacci-like weights produce extremely deep naive Huffman trees */
        uint32_t w[256];
        w[0] = 1; w[1] = 1;
        for (i = 2; i < 40; i++) w[i] = w[i - 1] + w[i - 2];
        for (i = 40; i < 256; i++) w[i] = 1;
        uint64_t total = 0;
        for (i = 0; i < 40; i++) total += w[i];
        size_t pos = 0;
        while (pos < n - 256) {
            uint32_t r = (uint32_t)(rnd64() % (total / 40 + 1000000));
            int sym = 255;
            uint64_t acc = 0;
            for (int j = 0; j < 40; j++) {
                acc += w[j] * 400;
                if (r < acc) { sym = j; break; }
            }
            if (sym >= 0 && pos < n) buf[pos++] = (uint8_t)sym;
        }
        for (i = 0; i < 256; i++) { if (pos < n) buf[pos++] = (uint8_t)i; }
        for (int lv = 1; lv <= 9; lv += 2)
            CHECK(roundtrip_raw(buf, n, lv, NULL), "deep skewed lv=%d", lv);
        free(buf);
    }
    report_group("deflate-deep-huffman-limit", b);

    /* 10. Append semantics + determinism */
    b = failures;
    {
        Buffer a = {0}, b2 = {0}, prefix = {0};
        const char *txt = "determinism and append semantics check payload for Minnow deflate";
        const char *pfx = "PREFIX-";
        buffer_puts(&prefix, pfx);
        buffer_puts(&a, pfx);
        CHECK(mf_gzip_compress(txt, strlen(txt), &a, 7) == 0, "append gzip");
        CHECK(mf_gzip_compress(txt, strlen(txt), &b2, 7) == 0, "plain gzip");
        CHECK(a.len == b2.len + prefix.len, "appended size delta");
        CHECK(memcmp(a.data, pfx, prefix.len) == 0, "prefix preserved");
        CHECK(memcmp(a.data + prefix.len, b2.data, b2.len) == 0, "deterministic output");
        free(a.data);
        free(b2.data);
        free(prefix.data);
    }
    report_group("deflate-append-determinism", b);

    if (failures) {
        fprintf(stderr, "test_deflate FAILED: %d failures\n", failures);
        return 1;
    }
    printf("test_deflate: all groups passed\n");
    return 0;
}
