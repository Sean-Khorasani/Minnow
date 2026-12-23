/* Known-answer test for the ML-KEM primitives in src/crypto/kem_ml.c,
 * driven by the reduced NIST ACVP vector subset in vectors_mlkem.h.
 *
 * Build & run: make test-pq   (also invoked by test/run_tests.sh)
 *
 * Coverage per parameter set (512/768/1024):
 *   - keypair KAT:      (d, z) -> (ek, dk)          [FIPS 203 Alg. 19]
 *   - encaps KAT:        (ek, m) -> (ct, ss)          [Alg. 17/20]
 *   - decaps KAT:        valid ct -> ss; invalid ct -> implicit rejection
 *                                                          [Alg. 18/21]
 *   - dk_valid/ek_valid: FIPS 203 §7.2/§7.3 input checks
 */
#include <stdio.h>
#include <string.h>

#include "kem_ml.h"
#include "vectors_mlkem.h"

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

/* TAG is the parameter-set number (512/768/1024); it pastes into both the
 * vector array names (pqTAG_*) and the API function names
 * (mf_mlkemTAG_*). */
#define RUN_PS(TAG, PS) do {                                                 \
    unsigned char ek[MF_MLKEM##TAG##_ECBYTES];                                  \
    unsigned char dk[MF_MLKEM##TAG##_DCBYTES];                                   \
    unsigned char ct[MF_MLKEM##TAG##_CTBYTES];                                    \
    unsigned char ss[MF_MLKEM##TAG##_SHAREDBYTES];                                   \
    int v;                                                                         \
                                                                                       \
    for (v = 0; v < 2; v++) { /* keypair KAT */                                        \
        mf_mlkem##TAG##_keypair(ek, dk, pq##TAG##_kg_d[v], pq##TAG##_kg_z[v]);          \
        cmp("keygen-ek", PS, ek, pq##TAG##_kg_ek[v], sizeof ek);                        \
        cmp("keygen-dk", PS, dk, pq##TAG##_kg_dk[v], sizeof dk);                        \
    }                                                                                       \
    for (v = 0; v < 2; v++) { /* encaps KAT */                                               \
        mf_mlkem##TAG##_encaps(pq##TAG##_enc_ek[v], pq##TAG##_enc_m[v], ct, ss);           \
        cmp("encap-ct", PS, ct, pq##TAG##_enc_ct[v], sizeof ct);                          \
        cmp("encap-ss", PS, ss, pq##TAG##_enc_k[v], sizeof ss);                          \
    }                                                                                       \
    for (v = 0; v < 2; v++) { /* decaps KAT: v0 valid, v1 implicit rejection */            \
        mf_mlkem##TAG##_decaps(ss, pq##TAG##_dec_ct[v], pq##TAG##_dec_dk[v]);            \
        cmp("decap-ss", PS, ss, pq##TAG##_dec_k[v], sizeof ss);                          \
    }                                                                                       \
    for (v = 0; v < 2; v++) { /* §7.2/§7.3 input checks */                                   \
        cmpflag("dk-valid", PS, mf_mlkem##TAG##_dk_valid(pq##TAG##_dkc[v]),              \
                pq##TAG##_dkc_expect[v]);                                                   \
        cmpflag("ek-valid", PS, mf_mlkem##TAG##_ek_valid(pq##TAG##_ekc[v]),              \
                pq##TAG##_ekc_expect[v]);                                                   \
    }                                                                                       \
} while (0)

int main(void)
{
    RUN_PS(512, 512);
    RUN_PS(768, 768);
    RUN_PS(1024, 1024);

    printf("test-pq: %d checks, %d failures\n", checks, fails);
    return fails ? 1 : 0;
}