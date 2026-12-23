/* ML-DSA (FIPS 204) signatures: parameterized by the 44/65/87 sets.
 *
 * All algorithm bodies follow FIPS 204 as verified against the primary
 * source text (Table 1 parameters, Algorithms 6-8, 14-21, 29-48):
 *
 *   q = 8380417, zeta = 1753 (512th root of unity), d = 13, shared by
 *   all three sets; per-set: (k,l), tau, eta, gamma1, gamma2, beta, omega.
 *   gamma2 = (q-1)/88 for ML-DSA-44 but (q-1)/32 for 65 and 87 (Table 1).
 *
 * Coefficients are kept in centered representation, i.e. in
 * [-(q-1)/2, (q-1)/2]; products go through int64 intermediates. The NTT
 * follows Algorithms 41/42 exactly: forward levels len = 128..1 with
 * zeta_tab[m] = 1753^BitRev8(m) mod q for m = 1..255 (generated once at
 * startup, as in kem_ml.c); the inverse runs the levels backwards with
 * z = -zeta_tab[m] and scales by f = 256^-1 mod q = 8347681.
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "keccak.h"
#include "dsa_ml.h"

#define Q 8380417
#define ZETA 1753
#define DROPPED 13                /* d: bits dropped from t */
#define F_INV 8347681             /* 256^-1 mod q (Algorithm 42 line 21) */
#define QHALF ((Q - 1) / 2)

typedef struct {
    int k, l;            /* dimensions of A: (k, l) */
    int tau;             /* hamming weight of the challenge c */
    int eta;             /* private key coefficient range */
    int gamma1;          /* y / z coefficient bound (power of two) */
    int gamma2;          /* low-order rounding range */
    int beta;            /* = tau * eta */
    int omega;           /* max # of 1's in the hint h */
    size_t ctilde;       /* lambda/4 bytes of commitment hash */
} MlDsaParams;

static const MlDsaParams kP44 = {4, 4, 39, 2, 131072, 95232, 78, 80, 32};
static const MlDsaParams kP65 = {6, 5, 49, 4, 524288, 261888, 196, 55, 48};
static const MlDsaParams kP87 = {8, 7, 60, 2, 524288, 261888, 120, 75, 64};

/* ---- modular arithmetic (centered representation) ----------------------- */

static inline int32_t redq(int64_t x)
{
    x %= Q;
    if (x > QHALF) x -= Q;
    else if (x < -QHALF) x += Q;
    return (int32_t)x;
}

static inline int32_t addq(int32_t a, int32_t b) { return redq((int64_t)a + b); }
static inline int32_t subq(int32_t a, int32_t b) { return redq((int64_t)a - b); }
static inline int32_t mulq(int32_t a, int32_t b) { return redq((int64_t)a * b); }
static inline int32_t negq(int32_t a) { return (int32_t)(-(int64_t)a); }

/* ---- NTT tables (generated once; see file header) ----------------------- */

static int32_t zeta_tab[256];      /* zeta_tab[m] = 1753^BitRev8(m), m=1..255 */
static int tables_ready;

static unsigned bitrev8(unsigned v)
{
    v = ((v & 0xF0) >> 4) | ((v & 0x0F) << 4);
    v = ((v & 0xCC) >> 2) | ((v & 0x33) << 2);
    v = ((v & 0xAA) >> 1) | ((v & 0x55) << 1);
    return v;
}

static int32_t modpow(int64_t base, unsigned e)
{
    int64_t r = 1, b = base % Q;
    while (e) {
        if (e & 1) r = r * b % Q;
        b = b * b % Q;
        e >>= 1;
    }
    return (int32_t)r;
}

static void dsa_init_tables(void)
{
    if (tables_ready) return;
    for (int m = 1; m < 256; m++)
        zeta_tab[m] = modpow(ZETA, bitrev8(m));
    tables_ready = 1;
}

/* ---- NTT / inverse NTT (Algorithms 41, 42) ------------------------------ */

static void dsa_ntt(int32_t f[256])
{
    int m = 0;
    for (int len = 128; len >= 1; len >>= 1)
        for (int start = 0; start < 256; start += 2 * len) {
            int32_t z = zeta_tab[++m];
            for (int j = start; j < start + len; j++) {
                int32_t t = mulq(z, f[j + len]);
                f[j + len] = subq(f[j], t);
                f[j] = addq(f[j], t);
            }
        }
}

static void dsa_intt(int32_t f[256])
{
    int m = 256;
    for (int len = 1; len < 256; len <<= 1)
        for (int start = 0; start < 256; start += 2 * len) {
            int32_t z = negq(zeta_tab[--m]);
            for (int j = start; j < start + len; j++) {
                int32_t t = f[j];
                f[j] = addq(t, f[j + len]);
                f[j + len] = mulq(z, subq(t, f[j + len]));
            }
        }
    for (int j = 0; j < 256; j++)
        f[j] = mulq(f[j], F_INV);
}

/* ---- hash wrappers (FIPS 204 §3: H = SHAKE256, G = SHAKE128) ----------- */

static void h_shake256(const unsigned char *in, size_t inlen,
                       unsigned char *out, size_t outlen)
{
    Keccak ctx;
    keccak_init(&ctx, 136, 0x1F);
    keccak_update(&ctx, in, inlen);
    keccak_final(&ctx, out, outlen);
}

/* ---- bit-string primitives (Algorithms 9-13, 16-19) ---------------------
 * Bit strings are little-endian: bit j of an integer is the (i*c+j)-th bit
 * of the byte stream, LSB first within each byte (BitsToInteger, Alg 10). */

static int bitlen_u(int64_t x)
{
    int n = 0;
    while (x) { n++; x >>= 1; }
    return n;
}

static void put_bits(unsigned char *z, size_t *bitpos, int64_t x, int cbits)
{
    for (int bit = 0; bit < cbits; bit++) {
        size_t idx = (*bitpos)++;
        z[idx >> 3] |= (unsigned char)(((x >> bit) & 1) << (idx & 7));
    }
}

static int64_t get_bits(const unsigned char *v, size_t bitoff, int cbits)
{
    int64_t x = 0;
    for (int bit = 0; bit < cbits; bit++) {
        size_t idx = bitoff + bit;
        x |= (int64_t)((v[idx >> 3] >> (idx & 7)) & 1) << bit;
    }
    return x;
}

/* SimpleBitUnpack (Alg 18): w_i = BitsToInteger(chunk_i, cbits), so the
 * coefficients land in [0, 2^cbits - 1]. */
static void simple_bit_unpack(const unsigned char *v, int cbits, int32_t w[256])
{
    for (int i = 0; i < 256; i++)
        w[i] = (int32_t)get_bits(v, (size_t)i * cbits, cbits);
}
/* BitUnpack (Alg 19): w_i = base - BitsToInteger(chunk_i, cbits). */
static void bit_unpack_base(const unsigned char *v, int cbits, int base,
                            int32_t w[256])
{
    for (int i = 0; i < 256; i++)
        w[i] = base - (int32_t)get_bits(v, (size_t)i * cbits, cbits);
}

/* ---- pseudorandom sampling (Algorithms 30, 31) -------------------------- */

/* CoeffFromThreeBytes (Alg 14): top bit of b2 cleared; reject if >= q. */
static int32_t coeff_from_three_bytes(unsigned char b0, unsigned char b1,
                                       unsigned char b2)
{
    int b2p = b2 > 127 ? b2 - 128 : b2;
    int v = (b2p << 16) | (b1 << 8) | b0;
    return v < Q ? v : -1;
}

/* RejNTTPoly (Alg 30): 34-byte seed -> a in T_q via G = SHAKE128. */
static void rej_ntt_poly(const unsigned char *seed, int32_t ahat[256])
{
    Keccak ctx;
    unsigned char C[3];
    int j = 0;

    keccak_init(&ctx, 168, 0x1F);
    keccak_update(&ctx, seed, 34);
    keccak_pad(&ctx);
    while (j < 256) {
        keccak_squeeze(&ctx, C, 3);
        int32_t v = coeff_from_three_bytes(C[0], C[1], C[2]);
        if (v >= 0) ahat[j++] = v;
    }
}

/* CoeffFromHalfByte (Alg 15): eta=2 accepts b<15 -> 2-(b mod 5);
 * eta=4 accepts b<9 -> 4-b. Returns MF_REJECT on rejection; note -1 is a
 * VALID coefficient for both etas, so rejection cannot use it as a flag. */
#define MF_REJECT (-1000)
static int coeff_from_half_byte(int b, int eta)
{
    if (eta == 2) return b < 15 ? 2 - (b % 5) : MF_REJECT;
    return b < 9 ? 4 - b : MF_REJECT;   /* eta == 4 */
}

/* RejBoundedPoly (Alg 31): 66-byte seed -> coefficients in [-eta, eta]
 * via H = SHAKE256, two nibbles per squeezed byte. */
static void rej_bounded_poly(const unsigned char *seed, size_t seedlen,
                             int eta, int32_t a[256])
{
    Keccak ctx;
    unsigned char z;
    int j = 0;

    keccak_init(&ctx, 136, 0x1F);
    keccak_update(&ctx, seed, seedlen);
    keccak_pad(&ctx);
    while (j < 256) {
        int v0, v1;
        keccak_squeeze(&ctx, &z, 1);
        v0 = coeff_from_half_byte(z & 0xF, eta);
        if (v0 != MF_REJECT) a[j++] = v0;
        if (j < 256) {
            v1 = coeff_from_half_byte(z >> 4, eta);
            if (v1 != MF_REJECT) a[j++] = v1;
        }
    }
}

/* ---- challenge sampling and matrix expansion (Algorithms 29, 32-34) ------ */

/* SampleInBall (Alg 29): c in R_q with coefficients {-1,0,1} and exactly
 * tau nonzeros. First 8 squeezed bytes give the 64 sign bits (little-endian
 * bit order); then a Fisher-Yates pass places +/-1 at positions 256-tau..255
 * with rejection back into {0..i}. */
static void sample_in_ball(const unsigned char *ctilde, size_t clen,
                           int tau, int32_t c[256])
{
    Keccak ctx;
    unsigned char s[8];

    memset(c, 0, 256 * sizeof *c);
    keccak_init(&ctx, 136, 0x1F);
    keccak_update(&ctx, ctilde, clen);
    keccak_pad(&ctx);
    keccak_squeeze(&ctx, s, 8);
    for (int i = 256 - tau; i < 256; i++) {
        unsigned char j;
        int signbit = (s[(i + tau - 256) >> 3] >> ((i + tau - 256) & 7)) & 1;
        do {
            keccak_squeeze(&ctx, &j, 1);
        } while (j > (unsigned)i);
        c[i] = c[j];
        c[j] = signbit ? -1 : 1;
    }
}

/* ExpandA (Alg 32): k x l matrix in NTT domain; seed for entry (r, s) is
 * rho || s || r (IntegerToBytes of the indices, 1 byte each). */
static void expand_a(const unsigned char rho[32], int k, int l,
                     int32_t Ahat[k * l][256])
{
    unsigned char seed[34];
    memcpy(seed, rho, 32);
    for (int r = 0; r < k; r++)
        for (int s = 0; s < l; s++) {
            seed[32] = (unsigned char)s;
            seed[33] = (unsigned char)r;
            rej_ntt_poly(seed, Ahat[r * l + s]);
        }
}

/* IntegerToBytes(x, 2), little-endian (Algorithms 11/24). */
static void put_u16(unsigned char *out, int x)
{
    out[0] = (unsigned char)(x & 0xFF);
    out[1] = (unsigned char)((x >> 8) & 0xFF);
}

/* ExpandS (Alg 33): s1 in R^l and s2 in R^k, coefficients in [-eta, eta];
 * seed for each polynomial is rho' || IntegerToBytes(index, 2). */
static void expand_s(const unsigned char rho[64], int k, int l, int eta,
                     int32_t s1[l][256], int32_t s2[k][256])
{
    unsigned char seed[66];
    memcpy(seed, rho, 64);
    for (int r = 0; r < l; r++) {
        put_u16(seed + 64, r);
        rej_bounded_poly(seed, 66, eta, s1[r]);
    }
    for (int r = 0; r < k; r++) {
        put_u16(seed + 64, r + l);
        rej_bounded_poly(seed, 66, eta, s2[r]);
    }
}

/* ExpandMask (Alg 34): y in R^l with coefficients in [-gamma1+1, gamma1];
 * seed for y[r] is rho'' || IntegerToBytes(kappa + r, 2), where kappa is
 * the rejection-sampling counter (Algorithm 7 line 11 passes the counter
 * as the "mu" argument). */
static void expand_mask(const unsigned char rhoprime[64], int kappa, int l,
                        int gamma1, int32_t y[l][256])
{
    unsigned char seed[66];
    int cbits = bitlen_u(2 * (int64_t)gamma1 - 1); /* = 1 + bitlen(gamma1-1) */
    memcpy(seed, rhoprime, 64);
    for (int r = 0; r < l; r++) {
        unsigned char v[640]; /* 32 * cbits; cbits <= 20 for gamma1 = 2^19 */
        put_u16(seed + 64, kappa + r);
        h_shake256(seed, 66, v, 32 * cbits);
        bit_unpack_base(v, cbits, gamma1, y[r]);
    }
}

/* ---- hint encoding (Algorithms 20, 21) --------------------------------- */

/* HintBitPack: first omega bytes hold the positions of the nonzero hint
 * coefficients (per polynomial, ascending), last k bytes hold the running
 * count after each polynomial. */
static void hint_bit_pack(const int32_t h[8][256], int k, int omega,
                          unsigned char *y)
{
    int idx = 0;
    memset(y, 0, (size_t)omega + k);
    for (int i = 0; i < k; i++) {
        for (int j = 0; j < 256; j++)
            if (h[i][j]) y[idx++] = (unsigned char)j;
        y[omega + i] = (unsigned char)idx;
    }
}

/* HintBitUnpack: returns 0 on success, -1 on malformed input (Alg 21:
 * counts must be non-decreasing and <= omega, positions strictly ascending
 * within each polynomial, leftover bytes zero). */
static int hint_bit_unpack(const unsigned char *y, int k, int omega,
                           int32_t h[8][256])
{
    int idx = 0;
    memset(h, 0, (size_t)k * 256 * sizeof h[0][0]);
    for (int i = 0; i < k; i++) {
        int first;
        if (y[omega + i] < idx || y[omega + i] > omega) return -1;
        first = idx;
        while (idx < y[omega + i]) {
            if (idx > first && y[idx - 1] >= y[idx]) return -1;
            h[i][y[idx]] = 1;
            idx++;
        }
    }
    for (int i = idx; i < omega; i++)
        if (y[i]) return -1;
    return 0;
}

/* ---- rounding and hints (Algorithms 35-40) -------------------------------
 * mod± maps to (-m/2, m/2] (ties round up), per the explanatory text of
 * §7.4: "r0 in [-(alpha/2)+1, alpha/2]". KAT against the ACVP vectors is
 * the final arbiter of this convention. */

static int32_t modpm(int32_t rp, int m) /* rp in [0, Q); m even */
{
    int32_t low = rp % m;
    return low > m / 2 ? low - m : low;
}

/* Power2Round (Alg 35): r = r1 * 2^d + r0 with r0 in (-2^(d-1), 2^(d-1)]. */
static void power2_round(int32_t r, int *r1, int *r0)
{
    int rp = r < 0 ? r + Q : r;
    int low = modpm(rp, 1 << DROPPED);
    *r0 = low;
    *r1 = (rp - low) >> DROPPED;
}

/* Decompose (Alg 36): r = r1 * 2*gamma2 + r0 with r0 in (-gamma2, gamma2],
 * except the wrap case r+ - r0 = q - 1 which maps to (0, -1) style output. */
static void decompose(int32_t r, int gamma2, int *r1, int *r0)
{
    int rp = r < 0 ? r + Q : r;
    int low = modpm(rp, 2 * gamma2);
    if (rp - low == Q - 1) {
        *r1 = 0;
        *r0 = low - 1;
    } else {
        *r1 = (rp - low) / (2 * gamma2);
        *r0 = low;
    }
}

/* HighBits / LowBits (Alg 37, 38). */
static int32_t high_bits(int32_t r, int gamma2)
{
    int r1, r0;
    decompose(r, gamma2, &r1, &r0);
    return r1;
}

static int32_t low_bits(int32_t r, int gamma2)
{
    int r1, r0;
    decompose(r, gamma2, &r1, &r0);
    return r0;
}

/* MakeHint (Alg 39): does adding z to r change its high bits? */
static int make_hint(int32_t z, int32_t r, int gamma2)
{
    return high_bits(r, gamma2) != high_bits(addq(r, z), gamma2);
}

/* UseHint (Alg 40): adjust the high bits of r by the hint; m = (q-1)/(2*gamma2)
 * is the modulus of the w1 coefficients. */
static int32_t use_hint(int h, int32_t r, int gamma2)
{
    int r1, r0, m = (Q - 1) / (2 * gamma2);
    decompose(r, gamma2, &r1, &r0);
    if (!h) return r1;
    if (r0 > 0) return (r1 + 1) % m;
    return (r1 - 1 + m) % m;
}

/* ---- key/signature byte encodings (Algorithms 22-28) -------------------- */

/* SimpleBitPack (Alg 16): w_i in [0, b], bitlen(b) bits each, little-endian. */
static void pack_simple(const int32_t w[256], int b, unsigned char *out)
{
    int cbits = bitlen_u(b);
    size_t bitpos = 0;
    memset(out, 0, 32 * (size_t)cbits);
    for (int i = 0; i < 256; i++)
        put_bits(out, &bitpos, w[i], cbits);
}

/* BitPack (Alg 17): stores (b - w_i) for w_i in [-a, b], bitlen(a+b) bits. */
static void pack_offset(const int32_t w[256], int a, int b, unsigned char *out)
{
    int cbits = bitlen_u(a + b);
    size_t bitpos = 0;
    memset(out, 0, 32 * (size_t)cbits);
    for (int i = 0; i < 256; i++)
        put_bits(out, &bitpos, b - w[i], cbits);
}

/* ---- ML-DSA.KeyGen_internal (Algorithm 6) ------------------------------- */

static void mldsa_keygen(const MlDsaParams *P, unsigned char *pk,
                         unsigned char *sk, const unsigned char xi[32])
{
    const int k = P->k, l = P->l, eta = P->eta;
    unsigned char hs[34], seedmat[128], rho[32], rhoprime[64], K[32];
    int t1_b = (1 << (bitlen_u(Q - 1) - DROPPED)) - 1; /* = 1023 */
    int32_t Ahat_buf[k * l][256];
    int32_t s1_buf[l][256], s2_buf[k][256];
    int32_t t1_buf[k][256], t0_buf[k][256];

    dsa_init_tables();

    /* 1: (rho, rho', K) <- H(xi || k || l, 128) */
    memcpy(hs, xi, 32);
    hs[32] = (unsigned char)k;
    hs[33] = (unsigned char)l;
    h_shake256(hs, 34, seedmat, 128);
    memcpy(rho, seedmat, 32);
    memcpy(rhoprime, seedmat + 32, 64);
    memcpy(K, seedmat + 96, 32);

    /* 3-4: A in NTT domain, (s1, s2) from rho' */
    expand_a(rho, k, l, Ahat_buf);
    expand_s(rhoprime, k, l, eta, s1_buf, s2_buf);

    /* 5-6: t <- NTT^-1(A . NTT(s1)) + s2; the standard-domain s2 is added
     * after the inverse NTT (same noise-placement lesson as ML-KEM), then
     * Power2Round splits each coefficient into (t1, t0). */
    for (int i = 0; i < k; i++) {
        int32_t acc[256] = {0};
        for (int j = 0; j < l; j++) {
            int32_t sh[256];
            memcpy(sh, s1_buf[j], sizeof sh);
            dsa_ntt(sh);
            for (int c = 0; c < 256; c++)
                acc[c] = addq(acc[c], mulq(Ahat_buf[i * l + j][c], sh[c]));
        }
        dsa_intt(acc);
        for (int c = 0; c < 256; c++) {
            int r1, r0;
            acc[c] = addq(acc[c], s2_buf[i][c]);
            power2_round(acc[c], &r1, &r0);
            t1_buf[i][c] = r1;
            t0_buf[i][c] = r0;
        }
    }

    /* 8-10: pk = rho || t1; tr = H(pk, 64); sk = rho||K||tr||s1||s2||t0 */
    memcpy(pk, rho, 32);
    for (int i = 0; i < k; i++)
        pack_simple(t1_buf[i], t1_b, pk + 32 + (size_t)i * 320);
    unsigned char *p = sk;
    memcpy(p, rho, 32); p += 32;
    memcpy(p, K, 32); p += 32;
    h_shake256(pk, 32 + (size_t)k * 320, p, 64); /* tr = H(pk, 64) */
    p += 64;
    for (int i = 0; i < l; i++) {
        pack_offset(s1_buf[i], eta, eta, p); p += 32 * bitlen_u(2 * eta);
    }
    for (int i = 0; i < k; i++) {
        pack_offset(s2_buf[i], eta, eta, p); p += 32 * bitlen_u(2 * eta);
    }
    for (int i = 0; i < k; i++) {
        pack_offset(t0_buf[i], (1 << (DROPPED - 1)) - 1, 1 << (DROPPED - 1), p);
        p += 32 * DROPPED;
    }
}

int mf_mldsa44_keypair(unsigned char pk[static MF_MLDSA44_PKBYTES],
                        unsigned char sk[static MF_MLDSA44_SKBYTES],
                        const unsigned char xi[static 32])
{
    mldsa_keygen(&kP44, pk, sk, xi);
    return 0;
}

int mf_mldsa65_keypair(unsigned char pk[static MF_MLDSA65_PKBYTES],
                        unsigned char sk[static MF_MLDSA65_SKBYTES],
                        const unsigned char xi[static 32])
{
    mldsa_keygen(&kP65, pk, sk, xi);
    return 0;
}

int mf_mldsa87_keypair(unsigned char pk[static MF_MLDSA87_PKBYTES],
                        unsigned char sk[static MF_MLDSA87_SKBYTES],
                        const unsigned char xi[static 32])
{
    mldsa_keygen(&kP87, pk, sk, xi);
    return 0;
}

/* ---- message formatting (ML-DSA.Sign, Algorithm 2 step 10) --------------- */

int mf_mldsa_fmt_mp(unsigned char *dst, size_t dstlen,
                     const unsigned char *ctx, size_t ctxlen,
                     const unsigned char *mp, size_t mplen)
{
    if (ctxlen > MF_MLDSA_MAXCTX || dstlen != 2 + ctxlen + mplen)
        return -1;
    dst[0] = 0;
    dst[1] = (unsigned char)ctxlen;
    if (ctxlen) memcpy(dst + 2, ctx, ctxlen);
    memcpy(dst + 2 + ctxlen, mp, mplen);
    return 0;
}

/* ---- ML-DSA.Sign_internal (Algorithm 7) -------------------------------- */

static void mldsa_sign(const MlDsaParams *P, unsigned char *sig,
                       const unsigned char *sk, const unsigned char *mp,
                       size_t mplen, const unsigned char rnd[32])
{
    const int k = P->k, l = P->l, eta = P->eta, gamma1 = P->gamma1;
    const int gamma2 = P->gamma2, beta = P->beta, omega = P->omega;
    const int m = (Q - 1) / (2 * gamma2);      /* w1 coefficient range+1 */
    const int w1cbits = bitlen_u(m - 1);
    const unsigned char *rho = sk, *K = sk + 32;
    const unsigned char *s1bytes = sk + 128;
    int32_t Ahat_buf[k * l][256];
    int32_t sh1_buf[l][256], sh2_buf[k][256], th0_buf[k][256];
    int32_t y_buf[l][256], yh_buf[l][256];
    int32_t w_buf[k][256];
    int32_t c[256];             /* challenge polynomial (Alg 16) */
    int32_t chat[256];          /* NTT(c): every c-product uses this (Alg 7
                                 * line 17; Alg 8 line 9 agrees) */
    int32_t cs2_buf[k][256];    /* <<c s2>> as centered true integers */
    int32_t ct0_buf[k][256];    /* <<c t0>> as centered true integers */
    int32_t h_buf[8][256];
    unsigned char w1enc[8 * 32 * 8], ctilde[64], mu[64], rhoprime[64];
    unsigned char zero32[32];
    int kappa = 0;

    dsa_init_tables();
    memset(zero32, 0, 32);

    /* 1: skDecode; 2-4: forward-NTT the secret polynomials. */
    {
        int sb = 32 * bitlen_u(2 * eta);       /* bytes per s polynomial */
        int tb = 32 * DROPPED;                  /* bytes per t0 polynomial */
        for (int i = 0; i < l; i++)
            bit_unpack_base(s1bytes + (size_t)i * sb, bitlen_u(2 * eta),
                            eta, sh1_buf[i]);
        for (int i = 0; i < k; i++) {
            bit_unpack_base(s1bytes + (size_t)l * sb + (size_t)i * sb,
                            bitlen_u(2 * eta), eta, sh2_buf[i]);
            bit_unpack_base(s1bytes + (size_t)(l + k) * sb + (size_t)i * tb,
                            DROPPED, 1 << (DROPPED - 1), th0_buf[i]);
        }
        for (int i = 0; i < l; i++) dsa_ntt(sh1_buf[i]);
        for (int i = 0; i < k; i++) {
            dsa_ntt(sh2_buf[i]);
            dsa_ntt(th0_buf[i]);
        }
    }

    /* 5: A in NTT domain. */
    expand_a(rho, k, l, Ahat_buf);

    /* 6-7: mu <- H(tr || M', 64); rho'' <- H(K || rnd || mu, 64).
     * tr is the 64 bytes at sk+64. */
    {
        /* mu <- H(tr || M', 64) — streamed: M' is unbounded, no stack buf */
        Keccak hctx;
        keccak_init(&hctx, 136, 0x1F);
        keccak_update(&hctx, sk + 64, 64);
        keccak_update(&hctx, mp, mplen);
        keccak_final(&hctx, mu, 64);
    }
    {
        unsigned char buf[128];
        memcpy(buf, K, 32);
        memcpy(buf + 32, rnd, 32);
        memcpy(buf + 64, mu, 64);
        h_shake256(buf, 128, rhoprime, 64);
    }

    /* 10-31: rejection sampling loop (Fiat-Shamir with aborts). */
    for (;;) {
        /* 11: y <- ExpandMask(rho'', kappa) */
        expand_mask(rhoprime, kappa, l, gamma1, y_buf);
        /* 12: w <- NTT^-1(A . NTT(y)) */
        for (int i = 0; i < k; i++) {
            int32_t acc[256] = {0};
            for (int j = 0; j < l; j++) {
                memcpy(yh_buf[j], y_buf[j], sizeof yh_buf[j]);
                dsa_ntt(yh_buf[j]);
                for (int c = 0; c < 256; c++)
                    acc[c] = addq(acc[c], mulq(Ahat_buf[i * l + j][c],
                                               yh_buf[j][c]));
            }
            dsa_intt(acc);
            memcpy(w_buf[i], acc, sizeof acc);
        }
        /* 13-15: w1 <- HighBits(w); c~ <- H(mu || w1Encode(w1), lambda/4) */
        {
            unsigned char *p = w1enc;
            size_t bitpos = 0;
            memset(w1enc, 0, sizeof w1enc);
            for (int i = 0; i < k; i++)
                for (int c = 0; c < 256; c++)
                    put_bits(p, &bitpos, high_bits(w_buf[i][c], gamma2),
                             w1cbits);
            {
                unsigned char hbuf[64 + 8 * 32 * 8];
                memcpy(hbuf, mu, 64);
                memcpy(hbuf + 64, w1enc, (size_t)k * 256 * w1cbits / 8);
                h_shake256(hbuf, 64 + (size_t)k * 256 * w1cbits / 8,
                           ctilde, P->ctilde);
            }
        }
        /* 16-20: c <- SampleInBall(c~); c-hat <- NTT(c);
         * z <- y + NTT^-1(c-hat . s1-hat). y is standard-domain; the
         * convolution is centered after INTT so the sum is the true integer
         * z (Alg 7 lines 17-20; line 33 packs z mod±q). */
        {
            sample_in_ball(ctilde, P->ctilde, P->tau, c);
            memcpy(chat, c, sizeof chat);
            dsa_ntt(chat);
            for (int i = 0; i < l; i++) {
                int32_t acc[256];
                for (int x = 0; x < 256; x++)
                    acc[x] = mulq(chat[x], sh1_buf[i][x]);
                dsa_intt(acc);
                for (int x = 0; x < 256; x++) {
                    int64_t v = acc[x];
                    if (v > Q / 2) v -= Q;
                    yh_buf[i][x] = (int32_t)(v + y_buf[i][x]);
                }
            }
        }
        /* 19, 21, 23: cs2 <- NTT^-1(c-hat . s2-hat) (centered); reject
         * unless ||z||_inf < gamma1 - beta and ||LowBits(w - cs2)||_inf <
         * gamma2 - beta. */
        {
            int ok = 1;
            for (int i = 0; i < k; i++) {
                for (int x = 0; x < 256; x++)
                    cs2_buf[i][x] = mulq(chat[x], sh2_buf[i][x]);
                dsa_intt(cs2_buf[i]);
                for (int x = 0; x < 256; x++) {
                    int64_t v = cs2_buf[i][x];
                    if (v > Q / 2) v -= Q;
                    cs2_buf[i][x] = (int32_t)v;
                }
            }
            for (int i = 0; i < l && ok; i++)
                for (int x = 0; x < 256; x++) {
                    int64_t z = yh_buf[i][x];
                    if (z >= -(int64_t)gamma1 + beta + 1 &&
                        z <= (int64_t)gamma1 - beta - 1) continue;
                    ok = 0;
                    break;
                }
            for (int i = 0; i < k && ok; i++)
                for (int x = 0; x < 256; x++) {
                    int64_t r0 = low_bits(subq(w_buf[i][x], cs2_buf[i][x]),
                                          gamma2);
                    if (r0 >= -(int64_t)gamma2 + beta + 1 &&
                        r0 <= (int64_t)gamma2 - beta - 1) continue;
                    ok = 0;
                    break;
                }
            if (ok) {
                /* 25-28: ct0 <- NTT^-1(c-hat . t0-hat) (centered);
                 * h <- MakeHint(-ct0, w - cs2 + ct0); reject if
                 * ||ct0||_inf >= gamma2 or the hint weight exceeds omega. */
                int hcount = 0;
                for (int i = 0; i < k && ok; i++) {
                    memcpy(ct0_buf[i], th0_buf[i], sizeof ct0_buf[i]);
                    for (int x = 0; x < 256; x++)
                        ct0_buf[i][x] = mulq(chat[x], ct0_buf[i][x]);
                    dsa_intt(ct0_buf[i]);
                    for (int x = 0; x < 256; x++) {
                        int64_t v = ct0_buf[i][x];
                        if (v > Q / 2) v -= Q;
                        ct0_buf[i][x] = (int32_t)v;
                        /* line 28: reject if ||ct0||_inf >= gamma2 */
                        if (v >= gamma2 || v <= -gamma2) {
                            ok = 0;
                            break;
                        }
                        int32_t diff = subq(w_buf[i][x], cs2_buf[i][x]);
                        int h = make_hint(negq(ct0_buf[i][x]),
                                          addq(diff, ct0_buf[i][x]), gamma2);
                        if (h) {
                            h_buf[i][x] = h;
                            hcount++;
                            if (hcount > omega) {
                                ok = 0;
                                break;
                            }
                        } else {
                            h_buf[i][x] = 0;
                        }
                    }
                }
                if (ok) break;   /* 30: acceptance -> sigEncode below */
            }
            kappa += l;          /* 31: rejection -> next mask */
        }
    }

    /* 32: sigEncode(c~, z mod±gamma1, h) */
    memcpy(sig, ctilde, P->ctilde);
    {
        unsigned char *p = sig + P->ctilde;
        for (int i = 0; i < l; i++)
            pack_offset(yh_buf[i], gamma1 - 1, gamma1, p),
            p += 32 * bitlen_u(2 * gamma1 - 1);
        hint_bit_pack(h_buf, k, omega, p);
    }
}

int mf_mldsa44_sign(unsigned char sig[static MF_MLDSA44_SIGBYTES],
                     const unsigned char sk[static MF_MLDSA44_SKBYTES],
                     const unsigned char *mp, size_t mplen,
                     const unsigned char rnd[static 32])
{
    mldsa_sign(&kP44, sig, sk, mp, mplen, rnd);
    return 0;
}

int mf_mldsa65_sign(unsigned char sig[static MF_MLDSA65_SIGBYTES],
                     const unsigned char sk[static MF_MLDSA65_SKBYTES],
                     const unsigned char *mp, size_t mplen,
                     const unsigned char rnd[static 32])
{
    mldsa_sign(&kP65, sig, sk, mp, mplen, rnd);
    return 0;
}

int mf_mldsa87_sign(unsigned char sig[static MF_MLDSA87_SIGBYTES],
                     const unsigned char sk[static MF_MLDSA87_SKBYTES],
                     const unsigned char *mp, size_t mplen,
                     const unsigned char rnd[static 32])
{
    mldsa_sign(&kP87, sig, sk, mp, mplen, rnd);
    return 0;
}

/* ---- ML-DSA.Verify_internal (Algorithm 8) --------------------------------
 * Returns 1 on acceptance, 0 on rejection; wrong pk/sig lengths are
 * rejected up front (§6.3). */

static int mldsa_verify(const MlDsaParams *P, const unsigned char *pk,
                        size_t pklen, const unsigned char *mp,
                        size_t mplen, const unsigned char *sig,
                        size_t siglen)
{
    const int k = P->k, l = P->l, gamma1 = P->gamma1;
    const int gamma2 = P->gamma2, beta = P->beta, omega = P->omega;
    const size_t pk_expect = 32 + (size_t)k * 320;
    const size_t sig_expect = P->ctilde + (size_t)l * 32 *
                              bitlen_u(2 * (int64_t)gamma1 - 1) + omega + k;
    int32_t Ahat_buf[k * l][256];
    int32_t z_buf[l][256];
    unsigned char ctilde[64], mu[64], w1enc[8 * 32 * 8];
    int32_t c[256];
    int32_t h_buf[8][256];

    if (pklen != pk_expect || siglen != sig_expect)
        return 0;
    dsa_init_tables();

    /* 2-3: sigDecode; malformed hint encoding is rejected. BitUnpack of z
     * uses bitlen(gamma1-1) bits per coefficient (sigEncode, Alg 26). */
    memcpy(ctilde, sig, P->ctilde);
    {
        const unsigned char *p = sig + P->ctilde;
        const int zcbits = bitlen_u(2 * (int64_t)gamma1 - 1);
        for (int i = 0; i < l; i++) {
            bit_unpack_base(p, zcbits, gamma1, z_buf[i]);
            p += 32 * (size_t)zcbits;
        }
        if (hint_bit_unpack(p, k, omega, h_buf)) {
            return 0;
        }
    }

    /* 5-7: A (NTT domain), tr, mu. */
    expand_a(pk, k, l, Ahat_buf);
    h_shake256(pk, pklen, mu, 64);
    {
        /* mu <- H(tr || M', 64) — streamed: M' is unbounded */
        Keccak hctx;
        keccak_init(&hctx, 136, 0x1F);
        keccak_update(&hctx, mu, 64);
        keccak_update(&hctx, mp, mplen);
        keccak_final(&hctx, mu, 64);
    }

    /* 8: verifier's challenge. */
    sample_in_ball(ctilde, P->ctilde, P->tau, c);

    /* 9: w' <- NTT^-1(A . NTT(z) - NTT(c) . NTT(t1 * 2^d)). All products
     * are in the NTT domain; t1 coefficients unpack from pk into [0, 1023]. */
    {
        const int m = (Q - 1) / (2 * gamma2);   /* w1 range+1 */
        const int w1cbits = bitlen_u(m - 1);
        int32_t t1[256];
        int32_t zntt_all[l][256];
        for (int j = 0; j < l; j++) {
            memcpy(zntt_all[j], z_buf[j], sizeof zntt_all[j]);
            dsa_ntt(zntt_all[j]);
        }
        memset(w1enc, 0, sizeof w1enc);
        for (int i = 0; i < k; i++) {
            int32_t acc[256] = {0};
            int32_t cntt[256], t1ntt[256];
            memcpy(cntt, c, sizeof cntt);
            dsa_ntt(cntt);
            simple_bit_unpack(pk + 32 + (size_t)i * 320, 10, t1);
            for (int x = 0; x < 256; x++)
                t1ntt[x] = t1[x] << DROPPED;
            dsa_ntt(t1ntt);
            for (int j = 0; j < l; j++)
                for (int x = 0; x < 256; x++)
                    acc[x] = addq(acc[x],
                                  mulq(Ahat_buf[i * l + j][x], zntt_all[j][x]));
            for (int x = 0; x < 256; x++)
                acc[x] = subq(acc[x], mulq(cntt[x], t1ntt[x]));
            dsa_intt(acc);

            /* 10-12: w1' <- UseHint(h, w'); w1Encode at this poly's offset. */
            {
                unsigned char *p = w1enc + (size_t)i * 32 * w1cbits;
                size_t bitpos = 0;
                for (int x = 0; x < 256; x++)
                    put_bits(p, &bitpos,
                             use_hint(h_buf[i][x], acc[x], gamma2), w1cbits);
            }
        }
    }

    /* 12-13: c~' <- H(mu || w1Encode(w1'), lambda/4); accept iff
     * ||z||_inf < gamma1 - beta and c~ == c~'. */
    {
        unsigned char ctilde2[64];
        const int m = (Q - 1) / (2 * gamma2);
        const int w1cbits = bitlen_u(m - 1);
        {
            unsigned char hbuf[64 + 8 * 32 * 8];
            memcpy(hbuf, mu, 64);
            memcpy(hbuf + 64, w1enc, (size_t)k * 256 * w1cbits / 8);
            h_shake256(hbuf, 64 + (size_t)k * 256 * w1cbits / 8,
                       ctilde2, P->ctilde);
        }
        int ok = 1;
        for (int i = 0; i < l && ok; i++)
            for (int x = 0; x < 256; x++) {
                int64_t zv = z_buf[i][x];
                if (zv >= -(int64_t)gamma1 + beta + 1 &&
                    zv <= (int64_t)gamma1 - beta - 1)
                    continue;
                ok = 0;
                break;
            }
        if (!ok)
            return 0;
        return memcmp(ctilde, ctilde2, P->ctilde) == 0 ? 1 : 0;
    }
}

int mf_mldsa44_verify(const unsigned char *pk, size_t pklen,
                      const unsigned char *mp, size_t mplen,
                      const unsigned char *sig, size_t siglen)
{
    return mldsa_verify(&kP44, pk, pklen, mp, mplen, sig, siglen);
}

int mf_mldsa65_verify(const unsigned char *pk, size_t pklen,
                      const unsigned char *mp, size_t mplen,
                      const unsigned char *sig, size_t siglen)
{
    return mldsa_verify(&kP65, pk, pklen, mp, mplen, sig, siglen);
}

int mf_mldsa87_verify(const unsigned char *pk, size_t pklen,
                      const unsigned char *mp, size_t mplen,
                      const unsigned char *sig, size_t siglen)
{
    return mldsa_verify(&kP87, pk, pklen, mp, mplen, sig, siglen);
}
