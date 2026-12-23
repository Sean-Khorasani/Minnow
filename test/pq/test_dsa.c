/* Known-answer test for the ML-DSA primitives in src/crypto/dsa_ml.c,
 * driven by the reduced NIST ACVP vector subset in vectors_mldsa.h.
 *
 * Build & run: make test-dsa   (also invoked by test/run_tests.sh)
 *
 * Coverage per parameter set (44/65/87):
 *   - keypair KAT:   seed -> (pk, sk)         [FIPS 204 Alg. 6]
 *   - sign KAT:      4 vectors (external pure, external pre-hash, internal
 *                    raw, and a hedged vector with non-zero rnd)
 *                    [FIPS 204 Alg. 7]
 *   - verify KAT:    6 vectors (valid + invalid for external pure,
 *                    external pre-hash, internal raw) [FIPS 204 Alg. 8]
 *   - round-trip:    every KAT signature also verifies; wrong pk/sig
 *                    lengths are rejected
 *   - M' formatting: mf_mldsa_fmt_mp framing and ctxlen limit
 */
#include <stdio.h>
#include <string.h>

#include "dsa_ml.h"
#include "vectors_mldsa.h"

static int checks, fails;

static void cmp(const char *what, int ps, const void *a, const void *b, size_t n)
{
    checks++;
    if (memcmp(a, b, n) != 0) {
        fails++;
        printf("FAIL %s ps=%d\n", what, ps);
    }
}

static void cmpflag(const char *what, int ps, int got, int want)
{
    checks++;
    if ((got != 0) != (want != 0)) {
        fails++;
        printf("FAIL %s ps=%d want=%d got=%d\n", what, ps, want, got);
    }
}

#define RUN_PS(TAG, PS) do {                                                 \
    unsigned char pk[MF_MLDSA##TAG##_PKBYTES];                               \
    unsigned char sk[MF_MLDSA##TAG##_SKBYTES];                               \
    unsigned char sig[MF_MLDSA##TAG##_SIGBYTES];                             \
    int v;                                                                   \
                                                                             \
    for (v = 0; v < 2; v++) { /* keypair KAT */                              \
        mf_mldsa##TAG##_keypair(pk, sk, mldsa##TAG##_kg_seed[v]);            \
        cmp("keygen-pk", PS, pk, mldsa##TAG##_kg_pk[v], sizeof pk);          \
        cmp("keygen-sk", PS, sk, mldsa##TAG##_kg_sk[v], sizeof sk);          \
    }                                                                        \
    for (v = 0; v < 4; v++) { /* sign KAT + round-trip verify */             \
        const unsigned char *mp = mldsa##TAG##_sg_mp[v];                     \
        size_t mplen = mldsa##TAG##_sg_mplen[v];                             \
        mf_mldsa##TAG##_sign(sig, mldsa##TAG##_sg_sk[v], mp, mplen,         \
                             mldsa##TAG##_sg_rnd[v]);                        \
        cmp("sign", PS, sig, mldsa##TAG##_sg_sig[v], sizeof sig);           \
        cmpflag("sign-verify", PS,                                          \
                mf_mldsa##TAG##_verify(mldsa##TAG##_sg_pk[v], sizeof pk,    \
                    mp, mplen, sig, sizeof sig), 1);                        \
        cmpflag("verify-wrong-pk", PS,                                      \
                mf_mldsa##TAG##_verify(mldsa##TAG##_sg_pk[(v + 1) & 3],     \
                    sizeof pk, mp, mplen, sig, sizeof sig), 0);             \
    }                                                                        \
    for (v = 0; v < 6; v++) { /* verify KAT */                              \
        const unsigned char *mp = mldsa##TAG##_sv_mp[v];                     \
        size_t mplen = mldsa##TAG##_sv_mplen[v];                             \
        cmpflag("verify", PS,                                               \
                mf_mldsa##TAG##_verify(mldsa##TAG##_sv_pk[v], sizeof pk,    \
                    mp, mplen, mldsa##TAG##_sv_sig[v], sizeof sig),         \
                mldsa##TAG##_sv_expect[v]);                                 \
    }                                                                        \
    /* runtime length checks (§6.3) */                                       \
    cmpflag("verify-short-pk", PS,                                          \
            mf_mldsa##TAG##_verify(mldsa##TAG##_sv_pk[0],                   \
                sizeof pk - 1, mldsa##TAG##_sv_mp[0],                        \
                mldsa##TAG##_sv_mplen[0], mldsa##TAG##_sv_sig[0],           \
                sizeof sig), 0);                                             \
    cmpflag("verify-short-sig", PS,                                         \
            mf_mldsa##TAG##_verify(mldsa##TAG##_sv_pk[0], sizeof pk,        \
                mldsa##TAG##_sv_mp[0], mldsa##TAG##_sv_mplen[0],            \
                mldsa##TAG##_sv_sig[0], sizeof sig - 1), 0);                \
    cmpflag("verify-long-sig", PS,                                          \
            mf_mldsa##TAG##_verify(mldsa##TAG##_sv_pk[0], sizeof pk,        \
                mldsa##TAG##_sv_mp[0], mldsa##TAG##_sv_mplen[0],            \
                mldsa##TAG##_sv_sig[0], sizeof sig + 1), 0);                \
} while (0)

int main(void)
{
    /* M' = 0x00 || |ctx| || ctx || M framing (parameter-set independent) */
    unsigned char dst[300], ctx[256], msg[5] = {1, 2, 3, 4, 5};
    memset(ctx, 0xA5, sizeof ctx);
    checks++;
    if (mf_mldsa_fmt_mp(dst, 2 + 3 + 5, ctx, 3, msg, 5) != 0 ||
        dst[0] != 0 || dst[1] != 3 || memcmp(dst + 2, ctx, 3) != 0 ||
        memcmp(dst + 5, msg, 5) != 0) {
        fails++;
        printf("FAIL fmt_mp framing\n");
    }
    cmpflag("fmt_mp ctx255", 0,
            mf_mldsa_fmt_mp(dst, 2 + 255 + 5, ctx, 255, msg, 5), 0);
    cmpflag("fmt_mp ctx256", 0,
            mf_mldsa_fmt_mp(dst, 2 + 256 + 5, ctx, 256, msg, 5), -1);
    cmpflag("fmt_mp dstlen", 0,
            mf_mldsa_fmt_mp(dst, 9, ctx, 3, msg, 5), -1);

    RUN_PS(44, 44);
    RUN_PS(65, 65);
    RUN_PS(87, 87);

    printf("test-dsa: %d checks, %d failures\n", checks, fails);
    return fails ? 1 : 0;
}
