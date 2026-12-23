/* ML-KEM (FIPS 203): parameterized ML-KEM-512/768/1024 key encapsulation.
 *
 * Plain-C, plain-representation implementation of the FIPS 203 algorithms
 * (Algorithms 3-21). q = 3329 fits products of two residues in uint32_t, so
 * all arithmetic is exact integer arithmetic mod q; the modulus is a compile
 * constant, so the compiler turns `% KEM_Q` into a multiply-shift (no
 * division, constant-time).
 *
 * Hash instantiations (FIPS 203 §4.2, eqs 4.3-4.5):
 *   PRF_eta(s, b) = SHAKE256(s || b, 64*eta bytes)   [s = 32B seed, b = 1B]
 *   H(s)  = SHA3-256(s)          J(s) = SHAKE256(s, 32 bytes)
 *   G(c)  = SHA3-512(c)
 *
 * NTT zetas: zeta_tab[i] = psi^BitRev7(i) mod q with psi = 17 (the primitive
 * 256th root of unity, FIPS 203 §4.3); gamma_tab[i] = psi^(2*BitRev7(i)+1)
 * is the quadratic-extension modulus for T_q coordinate i (Algorithm 11).
 * Both tables are generated once at startup: deterministic and idempotent,
 * hence safe under fork-based workers.
 *
 * Rounding follows the FIPS 203 notation section exactly: ⌈x⌋ rounds to
 * nearest, ties to y+1 (half up), which is what compress_d/decompress_d
 * implement with pure integer arithmetic (no floating point, per §4.2.1).
 */
#include "kem_ml.h"

#include "keccak.h"

#include <string.h>

#define KEM_Q 3329
#define KEM_N 256
#define KEM_NCOORD 128 /* T_q = 128 quadratic extensions; also #zetas */

/* FIPS 203 Table 2 parameter sets: k, eta1, eta2, du, dv */
typedef struct {
    int k, eta1, eta2, du, dv;
} MlKemParams;

static const MlKemParams kP512  = {2, 3, 2, 10, 4};
static const MlKemParams kP768  = {3, 2, 2, 10, 4};
static const MlKemParams kP1024 = {4, 2, 2, 11, 5};

/* ------------------------------------------------------------------ */
/* Modular arithmetic: coefficients are stored in [0, q).              */
/* ------------------------------------------------------------------ */

static inline uint16_t addq(uint16_t a, uint16_t b)
{
    a = (uint16_t)(a + b);
    return a >= KEM_Q ? (uint16_t)(a - KEM_Q) : a;
}

static inline uint16_t subq(uint16_t a, uint16_t b)
{
    return a >= b ? (uint16_t)(a - b) : (uint16_t)(a - b + KEM_Q);
}

static inline uint16_t mulq(uint16_t a, uint16_t b)
{
    return (uint16_t)((uint32_t)a * b % KEM_Q);
}

/* ------------------------------------------------------------------ */
/* NTT tables (generated once, see file header)                        */
/* ------------------------------------------------------------------ */

static uint16_t zeta_tab[KEM_NCOORD];
static uint16_t gamma_tab[KEM_NCOORD];
static int tables_ready;

/* Bit-reverse the low 7 bits of v (BitRev7, FIPS 203 §4.3). */
static unsigned bitrev7(unsigned v)
{
    unsigned r = 0;
    int b;
    for (b = 0; b < 7; b++)
        r = (r << 1) | ((v >> b) & 1u);
    return r;
}

static void kem_init_tables(void)
{
    uint16_t pow[KEM_NCOORD]; /* pow[i] = psi^i mod q, psi = 17 */
    uint16_t t = 1;
    int i;

    if (tables_ready)
        return;
    for (i = 0; i < KEM_NCOORD; i++) {
        pow[i] = t;
        t = mulq(t, 17);
    }
    for (i = 0; i < KEM_NCOORD; i++) {
        uint16_t p = pow[bitrev7((unsigned)i)];
        zeta_tab[i] = p;
        gamma_tab[i] = mulq(mulq(p, p), 17); /* psi^(2*BitRev7(i)+1) */
    }
    tables_ready = 1;
}

/* ------------------------------------------------------------------ */
/* Conversion and compression (FIPS 203 Algorithms 3-6, §4.2.1)        */
/* ------------------------------------------------------------------ */

/* ByteEncode_d: 256 integers mod m (m = 2^d for d < 12, m = q for d = 12)
 * to 32*d bytes, d-bit LSB-first segments packed into the bit stream
 * b[i*d + j] -> B[i*d + j] bit (i*d+j) mod 8 (Algorithms 3, 5). */
static void byte_encode_d(const uint16_t F[KEM_N], int d, unsigned char *B)
{
    int i, j;

    memset(B, 0, (size_t)32 * (size_t)d);
    for (i = 0; i < KEM_N; i++) {
        uint32_t a = F[i];
        for (j = 0; j < d; j++) {
            int t = i * d + j;
            if ((a >> j) & 1u)
                B[t >> 3] = (unsigned char)(B[t >> 3] | (1u << (t & 7)));
        }
    }
}

/* Inverse of byte_encode_d (Algorithms 4, 6). For d = 12 the decoded
 * values are reduced mod q (the 12-bit segment space is larger than q). */
static void byte_decode_d(const unsigned char *B, int d, uint16_t F[KEM_N])
{
    int i, j;

    for (i = 0; i < KEM_N; i++) {
        uint32_t v = 0;
        for (j = 0; j < d; j++) {
            int t = i * d + j;
            v |= (uint32_t)((B[t >> 3] >> (t & 7)) & 1u) << j;
        }
        F[i] = d == 12 ? (uint16_t)(v % KEM_Q) : (uint16_t)v;
    }
}

/* Compress_d(x) = round-half-up(2^d * x / q) mod 2^d (eq 4.7).
 * Ties are impossible for x < q with q odd... except the mod-2^d wrap at
 * the top of the range (eq 4.7 carries the mod explicitly). */
static inline uint16_t compress_d(uint16_t x, int d)
{
    uint32_t r = (((uint32_t)x << (d + 1)) + KEM_Q) / (2 * KEM_Q);
    return (uint16_t)(r & ((1u << d) - 1u));
}

/* Decompress_d(y) = round-half-up(q * y / 2^d) (eq 4.8). Exactly one tie
 * value per d exists; the FIPS 203 notation section pins ties to y+1. */
static inline uint16_t decompress_d(uint16_t y, int d)
{
    return (uint16_t)((((uint32_t)KEM_Q * y) + (1u << (d - 1))) >> d);
}

/* ------------------------------------------------------------------ */
/* Sampling (FIPS 203 Algorithms 7, 8)                                 */
/* ------------------------------------------------------------------ */

/* SampleNTT: rejection-sample 256 coefficients from SHAKE256(B), B =
 * 32-byte seed || j || i (Algo 7). Unbounded rejection loop via the
 * streaming keccak interface. */
static void sample_ntt(const unsigned char B[34], uint16_t ahat[KEM_N])
{
    Keccak ctx;
    unsigned char C[3];
    int j = 0;

    /* FIPS 203 §4.1: the SampleNTT XOF is SHAKE128 (rate 168), not SHAKE256. */
    keccak_init(&ctx, 168, 0x1F);
    keccak_update(&ctx, B, 34);
    keccak_pad(&ctx);
    while (j < KEM_N) {
        int d1, d2;
        keccak_squeeze(&ctx, C, 3);
        d1 = (int)C[0] + 256 * (int)(C[1] & 0x0F);
        d2 = (int)(C[1] >> 4) + 16 * (int)C[2];
        if (d1 < KEM_Q)
            ahat[j++] = (uint16_t)d1;
        if (d2 < KEM_Q && j < KEM_N)
            ahat[j++] = (uint16_t)d2;
    }
}

/* SamplePolyCBD_eta: centered binomial sampling from 64*eta bytes (Algo 8).
 * Coefficient i uses bit range [2*i*eta, 2*i*eta + 2*eta) of the LSB-first
 * bit stream: first eta bits give x, next eta give y; output x - y mod q. */
static void sample_poly_cbd(const unsigned char *B, int eta, uint16_t f[KEM_N])
{
    int i, j;

    for (i = 0; i < KEM_N; i++) {
        int x = 0, y = 0;
        for (j = 0; j < eta; j++) {
            int t1 = 2 * i * eta + j;
            int t2 = t1 + eta;
            x += (B[t1 >> 3] >> (t1 & 7)) & 1;
            y += (B[t2 >> 3] >> (t2 & 7)) & 1;
        }
        f[i] = (uint16_t)(x >= y ? x - y : x - y + KEM_Q);
    }
}

/* ------------------------------------------------------------------ */
/* Hash instantiations (FIPS 203 §4.2, eqs 4.3-4.5)                    */
/* ------------------------------------------------------------------ */

static void h_sha3_256(const unsigned char *in, size_t inlen, unsigned char out[32])
{
    Keccak ctx;
    keccak_init(&ctx, 136, 0x06);
    keccak_update(&ctx, in, inlen);
    keccak_final(&ctx, out, 32);
}

static void h_sha3_512(const unsigned char *in, size_t inlen, unsigned char out[64])
{
    Keccak ctx;
    keccak_init(&ctx, 72, 0x06);
    keccak_update(&ctx, in, inlen);
    keccak_final(&ctx, out, 64);
}

static void h_shake256(const unsigned char *in, size_t inlen,
                       unsigned char *out, size_t outlen)
{
    Keccak ctx;
    keccak_init(&ctx, 136, 0x1F);
    keccak_update(&ctx, in, inlen);
    keccak_final(&ctx, out, outlen);
}

/* PRF_eta(s, b) = SHAKE256(s || b, 64*eta bytes); b is the 1-byte nonce
 * (eq 4.3). Output feeds sample_poly_cbd, which consumes exactly 64*eta
 * bytes (2*eta bits per coefficient x 256 coefficients). */
static void prf_eta(const unsigned char s[32], unsigned char b, int eta,
                    unsigned char *out)
{
    unsigned char buf[33];
    memcpy(buf, s, 32);
    buf[32] = b;
    h_shake256(buf, 33, out, (size_t)64 * (size_t)eta);
}

/* ------------------------------------------------------------------ */
/* NTT-domain transforms (FIPS 203 Algorithms 9-12)                    */
/* ------------------------------------------------------------------ */

/* Forward NTT, in place (Algorithm 9). The block counter i walks
 * 1..127 across the seven len levels; block i uses zeta_tab[i] =
 * 17^BitRev7(i) (zeta = 17 is the primitive 256th root, §4.3). */
static void kem_ntt(uint16_t f[KEM_N])
{
    int i = 1, len, start, j;

    kem_init_tables();
    for (len = 128; len >= 2; len >>= 1) {
        for (start = 0; start < KEM_N; start += 2 * len) {
            uint16_t zeta = zeta_tab[i++];
            for (j = start; j < start + len; j++) {
                uint16_t t = mulq(zeta, f[j + len]);
                f[j + len] = subq(f[j], t);
                f[j] = addq(f[j], t);
            }
        }
    }
}

/* Inverse NTT, in place (Algorithm 10): mirror of kem_ntt with i walking
 * 127..1, then scale every coefficient by 3303 = 256^-1 mod q. */
static void kem_intt(uint16_t f[KEM_N])
{
    int i = 127, len, start, j;

    for (len = 2; len <= 128; len <<= 1) {
        for (start = 0; start < KEM_N; start += 2 * len) {
            uint16_t zeta = zeta_tab[i--];
            for (j = start; j < start + len; j++) {
                uint16_t t = f[j];
                f[j] = addq(t, f[j + len]);
                f[j + len] = mulq(zeta, subq(f[j + len], t));
            }
        }
    }
    for (j = 0; j < KEM_N; j++)
        f[j] = mulq(f[j], 3303);
}

/* Product in T_q (Algorithm 11 + BaseCaseMultiply, Algorithm 12):
 * coordinate i is the pair (f[2i], f[2i+1]) reduced mod X^2 - gamma_i,
 * gamma_i = 17^(2*BitRev7(i)+1) (gamma_tab). */
static void kem_multiply_ntts(const uint16_t fh[KEM_N], const uint16_t gh[KEM_N],
                              uint16_t hh[KEM_N])
{
    int i;

    kem_init_tables();
    for (i = 0; i < KEM_NCOORD; i++) {
        uint16_t a0 = fh[2 * i], a1 = fh[2 * i + 1];
        uint16_t b0 = gh[2 * i], b1 = gh[2 * i + 1];
        uint16_t gamma = gamma_tab[i];
        hh[2 * i] = addq(mulq(a0, b0), mulq(mulq(a1, b1), gamma));
        hh[2 * i + 1] = addq(mulq(a0, b1), mulq(a1, b0));
    }
}

/* Expand the public matrix A[i][j] = SampleNTT(rho || j || i) (Algorithms
 * 13/14 share this expansion; j is byte 33, i is byte 34 of the 34-byte
 * SampleNTT input). */
static void kem_expand_a(const unsigned char rho[32], int k,
                         uint16_t A[4][4][KEM_N])
{
    unsigned char B[34];
    int i, j;

    memcpy(B, rho, 32);
    for (i = 0; i < k; i++) {
        B[33] = (unsigned char)i;
        for (j = 0; j < k; j++) {
            B[32] = (unsigned char)j;
            sample_ntt(B, A[i][j]);
        }
    }
}

/* ------------------------------------------------------------------ */
/* K-PKE (FIPS 203 Algorithms 13-15)                                   */
/* ------------------------------------------------------------------ */

/* K-PKE.KeyGen(d): dkPKE = ByteEncode12(s-hat), ekPKE = ByteEncode12(t-
 * hat) || rho, with (rho, sigma) <- G(d || k) = SHA3-512(d || k). */
static void kpke_keygen(const MlKemParams *P, const unsigned char d[32],
                        unsigned char ek[static 384 * 4 + 32],
                        unsigned char dk[static 384 * 4])
{
    int k = P->k, i, j, c, N = 0;
    unsigned char G[64], din[33], prf[64 * 3];
    uint16_t A[4][4][KEM_N], shat[4][KEM_N], ehat[4][KEM_N];
    uint16_t t[KEM_N], prod[KEM_N];

    kem_init_tables();

    din[32] = (unsigned char)k; /* domain-separation byte */
    memcpy(din, d, 32);
    h_sha3_512(din, 33, G); /* G: rho = G[0:32], sigma = G[32:64] */

    kem_expand_a(G, k, A);

    for (i = 0; i < k; i++) { /* s-hat, N = 0..k-1 */
        prf_eta(G + 32, (unsigned char)N++, P->eta1, prf);
        sample_poly_cbd(prf, P->eta1, shat[i]);
        kem_ntt(shat[i]);
    }
    for (i = 0; i < k; i++) { /* e-hat, N = k..2k-1 (eta1 per Alg 13) */
        prf_eta(G + 32, (unsigned char)N++, P->eta1, prf);
        sample_poly_cbd(prf, P->eta1, ehat[i]);
        kem_ntt(ehat[i]);
    }

    for (i = 0; i < k; i++) { /* t-hat[i] = sum_j A[i][j]*shat[j] + ehat[i] */
        memcpy(t, ehat[i], sizeof t);
        for (j = 0; j < k; j++) {
            kem_multiply_ntts(A[i][j], shat[j], prod);
            for (c = 0; c < KEM_N; c++)
                t[c] = addq(t[c], prod[c]);
        }
        byte_encode_d(t, 12, ek + 384 * i);
    }
    memcpy(ek + 384 * k, G, 32); /* rho appended to ek */

    for (i = 0; i < k; i++)
        byte_encode_d(shat[i], 12, dk + 384 * i);
}

/* K-PKE.Encrypt(ekPKE, m, r) -> c = c1 || c2 (Algorithm 14). Single noise
 * counter N: y at 0..k-1 (eta1), e1 at k..2k-1 (eta2), e2 at 2k (eta2). */
static void kpke_encrypt(const MlKemParams *P,
                         const unsigned char ek[static 384 * 4 + 32],
                         const unsigned char m[32], const unsigned char r[32],
                         unsigned char c[static 32 * 12 * 4])
{
    int k = P->k, i, j, cnt, N = 0;
    unsigned char prf[64 * 3];
    uint16_t A[4][4][KEM_N], tvec[4][KEM_N], yhat[4][KEM_N];
    uint16_t e1[4][KEM_N], e2[KEM_N], acc[KEM_N], prod[KEM_N], w[KEM_N];

    kem_init_tables();

    for (i = 0; i < k; i++) /* t-hat from ek */
        byte_decode_d(ek + 384 * i, 12, tvec[i]);

    kem_expand_a(ek + 384 * k, k, A); /* rho seed re-expands A */

    for (i = 0; i < k; i++) { /* y-hat, N = 0..k-1, eta1 */
        prf_eta(r, (unsigned char)N++, P->eta1, prf);
        sample_poly_cbd(prf, P->eta1, w);
        kem_ntt(w);
        memcpy(yhat[i], w, sizeof w);
    }
    for (i = 0; i < k; i++) { /* e1, N = k..2k-1, eta2 */
        prf_eta(r, (unsigned char)N++, P->eta2, prf);
        sample_poly_cbd(prf, P->eta2, e1[i]);
    }
    prf_eta(r, (unsigned char)N, P->eta2, prf); /* e2, N = 2k */
    sample_poly_cbd(prf, P->eta2, e2);

    /* u = NTT^-1(A^T . yhat) + e1; c1 = ByteEncode_du(Compress_du(u)).
     * e1 lives in the standard domain, so it is added AFTER the inverse
     * NTT, never mixed into the NTT-domain accumulator before it. */
    for (i = 0; i < k; i++) {
        memset(acc, 0, sizeof acc);
        for (j = 0; j < k; j++) {
            kem_multiply_ntts(A[j][i], yhat[j], prod); /* A^T: row i of A^T
                                                         * is column i of A */
            for (cnt = 0; cnt < KEM_N; cnt++)
                acc[cnt] = addq(acc[cnt], prod[cnt]);
        }
        kem_intt(acc);
        for (cnt = 0; cnt < KEM_N; cnt++)
            acc[cnt] = addq(acc[cnt], e1[i][cnt]);
        for (cnt = 0; cnt < KEM_N; cnt++)
            acc[cnt] = compress_d(acc[cnt], P->du);
        byte_encode_d(acc, P->du, c + 32 * P->du * i);
    }

    /* v = NTT^-1(t^T . yhat) + e2 + mu; c2 = ByteEncode_dv(...) */
    memset(acc, 0, sizeof acc);
    for (j = 0; j < k; j++) {
        kem_multiply_ntts(tvec[j], yhat[j], prod);
        for (cnt = 0; cnt < KEM_N; cnt++)
            acc[cnt] = addq(acc[cnt], prod[cnt]);
    }
    kem_intt(acc);
    for (cnt = 0; cnt < KEM_N; cnt++) {
        uint16_t bit = (uint16_t)((m[cnt >> 3] >> (cnt & 7)) & 1u);
        acc[cnt] = addq(addq(acc[cnt], e2[cnt]), decompress_d(bit, 1));
    }
    for (cnt = 0; cnt < KEM_N; cnt++)
        acc[cnt] = compress_d(acc[cnt], P->dv);
    byte_encode_d(acc, P->dv, c + 32 * P->du * k);
}

/* K-PKE.Decrypt(dkPKE, c) -> m (Algorithm 15). dkPKE holds s-hat (NTT
 * domain); w = v' - NTT^-1(s^T . NTT(u')); m = ByteEncode1(Compress1(w)). */
static void kpke_decrypt(const MlKemParams *P,
                         const unsigned char dk[static 384 * 4],
                         const unsigned char c[static 32 * 12 * 4],
                         unsigned char m[32])
{
    int k = P->k, i, j, cnt;
    uint16_t shat[4][KEM_N], uh[4][KEM_N];
    uint16_t acc[KEM_N], prod[KEM_N], vp[KEM_N];

    kem_init_tables();

    for (i = 0; i < k; i++) /* s-hat (d=12 decode reduces mod q) */
        byte_decode_d(dk + 384 * i, 12, shat[i]);

    for (i = 0; i < k; i++) { /* u' = Decompress_du(ByteDecode_du(c1)), then NTT */
        uint16_t up[KEM_N];
        byte_decode_d(c + 32 * P->du * i, P->du, up);
        for (cnt = 0; cnt < KEM_N; cnt++)
            up[cnt] = decompress_d(up[cnt], P->du);
        kem_ntt(up);
        memcpy(uh[i], up, sizeof up);
    }

    /* acc = sum_j s-hat[j] * uh[j] in T_q, then one INTT */
    memset(acc, 0, sizeof acc);
    for (j = 0; j < k; j++) {
        kem_multiply_ntts(shat[j], uh[j], prod);
        for (cnt = 0; cnt < KEM_N; cnt++)
            acc[cnt] = addq(acc[cnt], prod[cnt]);
    }
    kem_intt(acc);

    /* v' = Decompress_dv(ByteDecode_dv(c2)) */
    byte_decode_d(c + 32 * P->du * k, P->dv, vp);
    for (cnt = 0; cnt < KEM_N; cnt++)
        vp[cnt] = decompress_d(vp[cnt], P->dv);

    /* w = v' - acc; m = ByteEncode1(Compress1(w)) */
    for (cnt = 0; cnt < KEM_N; cnt++)
        acc[cnt] = compress_d(subq(vp[cnt], acc[cnt]), 1);
    byte_encode_d(acc, 1, m);
}

/* ------------------------------------------------------------------ */
/* ML-KEM internal algorithms (FIPS 203 Algorithms 16-18)               */
/* ------------------------------------------------------------------ */

/* Constant-time equality over n bytes (returns 1 when equal). */
static int ct_equal(const unsigned char *a, const unsigned char *b, size_t n)
{
    unsigned char d = 0;
    size_t i;
    for (i = 0; i < n; i++)
        d |= (unsigned char)(a[i] ^ b[i]);
    return d == 0;
}

/* ML-KEM.KeyGen_internal(d, z) (Algorithm 16):
 * dk = dkPKE || ek || H(ek) || z. */
static void mlkem_keygen_internal(const MlKemParams *P,
                                  const unsigned char d[32],
                                  const unsigned char z[32],
                                  unsigned char ek[], unsigned char dk[])
{
    int k = P->k;

    kpke_keygen(P, d, ek, dk); /* ek = ekPKE; dk[0:384k] = dkPKE */
    memcpy(dk + 384 * k, ek, (size_t)384 * k + 32);
    h_sha3_256(ek, (size_t)384 * k + 32, dk + 768 * k + 32);
    memcpy(dk + 768 * k + 64, z, 32);
}

/* ML-KEM.Encaps_internal(ek, m) (Algorithm 17):
 * (K, r) <- G(m || H(ek)); ct = K-PKE.Encrypt(ek, m, r). */
static void mlkem_encaps_internal(const MlKemParams *P,
                                  const unsigned char ek[], const unsigned char m[32],
                                  unsigned char ct[], unsigned char K[32])
{
    int k = P->k;
    unsigned char h[32], gin[64], G[64];

    h_sha3_256(ek, (size_t)384 * k + 32, h);
    memcpy(gin, m, 32);
    memcpy(gin + 32, h, 32);
    h_sha3_512(gin, 64, G); /* K = G[0:32], r = G[32:64] */
    kpke_encrypt(P, ek, m, G + 32, ct);
    memcpy(K, G, 32);
}

/* ML-KEM.Decaps_internal(dk, ct) (Algorithm 18): implicit rejection.
 * K = J(z || ct) is always computed; the c != c' flag selects between it
 * and K' branchlessly, so the secret flag never influences control flow. */
static void mlkem_decaps_internal(const MlKemParams *P,
                                  const unsigned char ct[], unsigned char ss[32],
                                  const unsigned char dk[])
{
    int k = P->k, i;
    size_t ctlen = (size_t)32 * (size_t)(P->du * k + P->dv);
    const unsigned char *ekPKE = dk + 384 * k;
    const unsigned char *h = dk + 768 * k + 32;
    const unsigned char *z = dk + 768 * k + 64;
    unsigned char mp[32], gin[64], G[64], ct2[1568];
    uint32_t mask;

    /* K <- J(z || ct) = SHAKE256(z || ct, 32): the implicit-rejection key */
    {
        Keccak ctx;
        keccak_init(&ctx, 136, 0x1F);
        keccak_update(&ctx, z, 32);
        keccak_update(&ctx, ct, ctlen);
        keccak_final(&ctx, ss, 32);
    }

    kpke_decrypt(P, dk, ct, mp); /* m' */
    memcpy(gin, mp, 32);
    memcpy(gin + 32, h, 32);
    h_sha3_512(gin, 64, G); /* (K', r') <- G(m' || h) */
    kpke_encrypt(P, ekPKE, mp, G + 32, ct2); /* re-encrypt with r' */

    mask = 0u - (uint32_t)(ct_equal(ct, ct2, ctlen) ? 1 : 0);
    for (i = 0; i < 32; i++)
        ss[i] = (unsigned char)((G[i] & (unsigned char)mask) |
                                (ss[i] & (unsigned char)~mask));
}

/* §7.2 encapsulation key check: ek[0:384k] must be in canonical form,
 * i.e. ByteEncode12(ByteDecode12(ek)) == ek (every 12-bit segment < q). */
static int mlkem_ek_valid(const MlKemParams *P, const unsigned char ek[])
{
    int k = P->k, i;
    uint16_t f[KEM_N];
    unsigned char re[384 * 4];

    for (i = 0; i < k; i++) {
        byte_decode_d(ek + 384 * i, 12, f);
        byte_encode_d(f, 12, re + 384 * i);
    }
    return ct_equal(ek, re, (size_t)384 * k);
}

/* §7.3 decapsulation key check: H(ekPKE) must match the h field in dk. */
static int mlkem_dk_valid(const MlKemParams *P, const unsigned char dk[])
{
    int k = P->k;
    unsigned char h[32];

    h_sha3_256(dk + 384 * k, (size_t)384 * k + 32, h);
    return ct_equal(h, dk + 768 * k + 32, 32);
}

/* ------------------------------------------------------------------ */
/* Public API (FIPS 203 Algorithms 19-21, §7.2/§7.3 checks)            */
/* ------------------------------------------------------------------ */

int mf_mlkem512_keypair(unsigned char ek[static MF_MLKEM512_ECBYTES],
                         unsigned char dk[static MF_MLKEM512_DCBYTES],
                         const unsigned char d[static MF_MLKEM512_SEEDBYTES],
                         const unsigned char z[static MF_MLKEM512_SEEDBYTES])
{
    mlkem_keygen_internal(&kP512, d, z, ek, dk);
    return 0;
}

int mf_mlkem768_keypair(unsigned char ek[static MF_MLKEM768_ECBYTES],
                         unsigned char dk[static MF_MLKEM768_DCBYTES],
                         const unsigned char d[static MF_MLKEM768_SEEDBYTES],
                         const unsigned char z[static MF_MLKEM768_SEEDBYTES])
{
    mlkem_keygen_internal(&kP768, d, z, ek, dk);
    return 0;
}

int mf_mlkem1024_keypair(unsigned char ek[static MF_MLKEM1024_ECBYTES],
                          unsigned char dk[static MF_MLKEM1024_DCBYTES],
                          const unsigned char d[static MF_MLKEM1024_SEEDBYTES],
                          const unsigned char z[static MF_MLKEM1024_SEEDBYTES])
{
    mlkem_keygen_internal(&kP1024, d, z, ek, dk);
    return 0;
}

int mf_mlkem512_encaps(const unsigned char ek[static MF_MLKEM512_ECBYTES],
                        const unsigned char m[static MF_MLKEM512_SEEDBYTES],
                        unsigned char ct[static MF_MLKEM512_CTBYTES],
                        unsigned char ss[static MF_MLKEM512_SHAREDBYTES])
{
    mlkem_encaps_internal(&kP512, ek, m, ct, ss);
    return 0;
}

int mf_mlkem768_encaps(const unsigned char ek[static MF_MLKEM768_ECBYTES],
                        const unsigned char m[static MF_MLKEM768_SEEDBYTES],
                        unsigned char ct[static MF_MLKEM768_CTBYTES],
                        unsigned char ss[static MF_MLKEM768_SHAREDBYTES])
{
    mlkem_encaps_internal(&kP768, ek, m, ct, ss);
    return 0;
}

int mf_mlkem1024_encaps(const unsigned char ek[static MF_MLKEM1024_ECBYTES],
                         const unsigned char m[static MF_MLKEM1024_SEEDBYTES],
                         unsigned char ct[static MF_MLKEM1024_CTBYTES],
                         unsigned char ss[static MF_MLKEM1024_SHAREDBYTES])
{
    mlkem_encaps_internal(&kP1024, ek, m, ct, ss);
    return 0;
}

int mf_mlkem512_decaps(unsigned char ss[static MF_MLKEM512_SHAREDBYTES],
                        const unsigned char ct[static MF_MLKEM512_CTBYTES],
                        const unsigned char dk[static MF_MLKEM512_DCBYTES])
{
    mlkem_decaps_internal(&kP512, ct, ss, dk);
    return 0;
}

int mf_mlkem768_decaps(unsigned char ss[static MF_MLKEM768_SHAREDBYTES],
                        const unsigned char ct[static MF_MLKEM768_CTBYTES],
                        const unsigned char dk[static MF_MLKEM768_DCBYTES])
{
    mlkem_decaps_internal(&kP768, ct, ss, dk);
    return 0;
}

int mf_mlkem1024_decaps(unsigned char ss[static MF_MLKEM1024_SHAREDBYTES],
                         const unsigned char ct[static MF_MLKEM1024_CTBYTES],
                         const unsigned char dk[static MF_MLKEM1024_DCBYTES])
{
    mlkem_decaps_internal(&kP1024, ct, ss, dk);
    return 0;
}

int mf_mlkem512_ek_valid(const unsigned char ek[static MF_MLKEM512_ECBYTES])
{
    return mlkem_ek_valid(&kP512, ek);
}

int mf_mlkem768_ek_valid(const unsigned char ek[static MF_MLKEM768_ECBYTES])
{
    return mlkem_ek_valid(&kP768, ek);
}

int mf_mlkem1024_ek_valid(const unsigned char ek[static MF_MLKEM1024_ECBYTES])
{
    return mlkem_ek_valid(&kP1024, ek);
}

int mf_mlkem512_dk_valid(const unsigned char dk[static MF_MLKEM512_DCBYTES])
{
    return mlkem_dk_valid(&kP512, dk);
}

int mf_mlkem768_dk_valid(const unsigned char dk[static MF_MLKEM768_DCBYTES])
{
    return mlkem_dk_valid(&kP768, dk);
}

int mf_mlkem1024_dk_valid(const unsigned char dk[static MF_MLKEM1024_DCBYTES])
{
    return mlkem_dk_valid(&kP1024, dk);
}