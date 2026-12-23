/* Keccak-f[1600] + SHA3-256/512 + SHAKE128/256 (FIPS 202).
 *
 * Plain-C loop form of the permutation; the tables below are the standard
 * ones (round constants per FIPS 202, rho/pi per the public domain Keccak
 * reference). Verified byte-exact against the system SHA3 and the NIST ACVP
 * vectors in test/crypto_kat.c.
 *
 * State layout: lane i (0..24). Theta parity groups are lanes with equal
 * i % 5; chi operates on contiguous blocks of five lanes (i / 5). */
#include "keccak.h"

#include <string.h>

#define ROL64(a, b) (((a) << (b)) | ((a) >> (64 - (b))))

static const uint64_t keccak_rc[24] = {
    UINT64_C(0x0000000000000001), UINT64_C(0x0000000000008082),
    UINT64_C(0x800000000000808A), UINT64_C(0x8000000080008000),
    UINT64_C(0x000000000000808B), UINT64_C(0x0000000080000001),
    UINT64_C(0x8000000080008081), UINT64_C(0x8000000000008009),
    UINT64_C(0x000000000000008A), UINT64_C(0x0000000000000088),
    UINT64_C(0x0000000080008009), UINT64_C(0x000000008000000A),
    UINT64_C(0x000000008000808B), UINT64_C(0x800000000000008B),
    UINT64_C(0x8000000000008089), UINT64_C(0x8000000000008003),
    UINT64_C(0x8000000000008002), UINT64_C(0x8000000000000080),
    UINT64_C(0x000000000000800A), UINT64_C(0x800000008000000A),
    UINT64_C(0x8000000080008081), UINT64_C(0x8000000000008080),
    UINT64_C(0x0000000080000001), UINT64_C(0x8000000080008008),
};

static const unsigned char keccak_rho[24] = {
    1,  3,  6,  10, 15, 21, 28, 36, 45, 55, 2,  14,
    27, 41, 56, 8,  25, 43, 62, 18, 39, 61, 20, 44,
};

static const unsigned char keccak_pi[24] = {
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
    15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
};

static void keccak_f1600(uint64_t st[25]) {
    int round, i;

    for (round = 0; round < 24; round++) {
        uint64_t par[5] = {0, 0, 0, 0, 0};
        uint64_t last;

        /* theta */
        for (i = 0; i < 25; i++)
            par[i % 5] ^= st[i];
        for (i = 0; i < 25; i++)
            st[i] ^= par[(i % 5 + 4) % 5] ^ ROL64(par[(i % 5 + 1) % 5], 1);

        /* rho + pi: walk the cycle starting at lane 1; lane 0 has rotation 0
         * and is the fixed point of the permutation of lanes. */
        last = st[1];
        for (i = 0; i < 24; i++) {
            uint64_t old = st[keccak_pi[i]];
            st[keccak_pi[i]] = ROL64(last, keccak_rho[i]);
            last = old;
        }

        /* chi */
        for (i = 0; i < 25; i += 5) {
            uint64_t b0 = st[i + 0], b1 = st[i + 1], b2 = st[i + 2];
            uint64_t b3 = st[i + 3], b4 = st[i + 4];
            st[i + 0] = b0 ^ ((~b1) & b2);
            st[i + 1] = b1 ^ ((~b2) & b3);
            st[i + 2] = b2 ^ ((~b3) & b4);
            st[i + 3] = b3 ^ ((~b4) & b0);
            st[i + 4] = b4 ^ ((~b0) & b1);
        }

        /* iota */
        st[0] ^= keccak_rc[round];
    }
}

void keccak_init(Keccak *ctx, size_t rate, unsigned char dsbyte) {
    memset(ctx->st, 0, sizeof(ctx->st));
    memset(ctx->buf, 0, rate);
    ctx->used = 0;
    ctx->rate = rate;
    ctx->dsbyte = dsbyte;
    ctx->sq = 0;
}

/* XOR one full rate-sized block (little-endian lanes) into the state and
 * permute. All supported rates (72/104/136/168) are multiples of 8. */
static void keccak_absorb_block(Keccak *ctx) {
    size_t i;
    int j;

    for (i = 0; i < ctx->rate; i += 8) {
        uint64_t lane = 0;
        for (j = 7; j >= 0; j--)
            lane = (lane << 8) | ctx->buf[i + (size_t)j];
        ctx->st[i / 8] ^= lane;
    }
    keccak_f1600(ctx->st);
}

void keccak_update(Keccak *ctx, const void *data, size_t len) {
    const unsigned char *p = data;

    while (len-- > 0) {
        ctx->buf[ctx->used] = *p++;
        ctx->used++;
        if (ctx->used == ctx->rate) {
            keccak_absorb_block(ctx);
            ctx->used = 0;
        }
    }
}

void keccak_pad(Keccak *ctx) {
    /* pad10*1 with the domain byte: the domain byte carries the first pad
     * bit (0x06 = SHA3 domain 01 + leading 1; 0x1F = SHAKE domain 11111
     * with its own LSB already the leading pad bit), zeros follow, and the
     * final 1 bit lands on the last byte of the block. When used == rate-1
     * both XORs land on the same byte, which is the correct convention.
     *
     * The tail of buf from `used` on must be zeroed first: after a full
     * block was absorbed mid-message it still holds stale message bytes,
     * which would otherwise leak into the padding. */
    memset(ctx->buf + ctx->used, 0, ctx->rate - ctx->used);
    ctx->buf[ctx->used] ^= ctx->dsbyte;
    ctx->buf[ctx->rate - 1] ^= 0x80;
    keccak_absorb_block(ctx);
    ctx->used = 0;
}

void keccak_squeeze(Keccak *ctx, unsigned char *out, size_t outlen) {
    size_t i;

    /* squeeze: rate bytes per permutation, little-endian lanes. The cursor
     * ctx->sq tracks the position within the current block, so repeated
     * calls form one continuous XOF stream (needed by the unbounded
     * rejection loops in ML-KEM/ML-DSA sampling). */
    while (outlen > 0) {
        size_t avail = ctx->rate - ctx->sq;
        size_t n = outlen < avail ? outlen : avail;
        for (i = 0; i < n; i++) {
            size_t idx = ctx->sq + i;
            size_t lane = idx / 8, off = idx % 8;
            out[i] = (unsigned char)(ctx->st[lane] >> (8 * off));
        }
        ctx->sq += n;
        out += n;
        outlen -= n;
        if (ctx->sq == ctx->rate) {
            ctx->sq = 0;
            keccak_f1600(ctx->st);
        }
    }
}

void keccak_final(Keccak *ctx, unsigned char *out, size_t outlen) {
    keccak_pad(ctx);
    keccak_squeeze(ctx, out, outlen);
}

void sha3_256(const void *in, size_t len, unsigned char out[32]) {
    Keccak ctx;
    keccak_init(&ctx, 136, 0x06);
    keccak_update(&ctx, in, len);
    keccak_final(&ctx, out, 32);
}

void sha3_512(const void *in, size_t len, unsigned char out[64]) {
    Keccak ctx;
    keccak_init(&ctx, 72, 0x06);
    keccak_update(&ctx, in, len);
    keccak_final(&ctx, out, 64);
}

void shake128(const void *in, size_t len, unsigned char *out, size_t outlen) {
    Keccak ctx;
    keccak_init(&ctx, 168, 0x1F);
    keccak_update(&ctx, in, len);
    keccak_final(&ctx, out, outlen);
}

void shake256(const void *in, size_t len, unsigned char *out, size_t outlen) {
    Keccak ctx;
    keccak_init(&ctx, 136, 0x1F);
    keccak_update(&ctx, in, len);
    keccak_final(&ctx, out, outlen);
}