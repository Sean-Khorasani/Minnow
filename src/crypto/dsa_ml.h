#ifndef MF_DSA_ML_H
#define MF_DSA_ML_H

#include <stddef.h>
#include <stdint.h>

/* ML-DSA (FIPS 204) digital signatures: transport-free, parameterized by the
 * 44/65/87 sets. Used for dual-cert PQ TLS authentication; QUIC (Phase 6)
 * reuses these too.
 *
 * As in kem_ml.h, randomness is caller-supplied so the primitives stay
 * transport-free and KAT-deterministic against the NIST ACVP vectors:
 *
 *   keypair(pk, sk, xi)              FIPS 204 Algorithm 6 (KeyGen_internal).
 *                                    xi is a 32-byte seed; the external
 *                                    ML-DSA.KeyGen just fills xi from a CSPRNG
 *                                    and calls this. Deterministic.
 *   sign(sig, sk, mp, rnd)           Algorithm 7 (Sign_internal). sk is the
 *                                    encoded private key, mp is the formatted
 *                                    message M' (build with mf_mldsa_fmt_mp),
 *                                    rnd is exactly 32 bytes of per-signature
 *                                    randomness: 32 zero bytes for the
 *                                    deterministic variant (FIPS 204 §3.4),
 *                                    32 fresh CSPRNG bytes for the hedged
 *                                    variant. Returns 0; key/signature lengths
 *                                    are enforced by the API types (verify()
 *                                    does the runtime length checks of §6.3).
 *   verify(pk, mp, sig, siglen)      Algorithm 8 (Verify_internal). Returns 1
 *                                    iff valid; 0 for invalid inputs including
 *                                    wrong pk/sig lengths (§6.3 requires
 *                                    rejecting any other length).
 *
 * mf_mldsa_fmt_mp() builds M' = 0x00 || |ctx| || ctx || M (ML-DSA.Sign,
 * Algorithm 2 step 10). ctx must be <= 255 bytes and dstlen must be exactly
 * 2 + ctxlen + mplen; anything else returns -1. The framing is
 * parameter-set independent.
 *
 * Sizes are from FIPS 204 Table 2 and cross-checked against the ACVP vectors.
 */

#define MF_MLDSA_MAXCTX 255

#define MF_MLDSA44_PKBYTES  1312
#define MF_MLDSA44_SKBYTES  2560
#define MF_MLDSA44_SIGBYTES 2420
#define MF_MLDSA65_PKBYTES  1952
#define MF_MLDSA65_SKBYTES  4032
#define MF_MLDSA65_SIGBYTES 3309
#define MF_MLDSA87_PKBYTES  2592
#define MF_MLDSA87_SKBYTES  4896
#define MF_MLDSA87_SIGBYTES 4627

int mf_mldsa_fmt_mp(unsigned char *dst, size_t dstlen,
                     const unsigned char *ctx, size_t ctxlen,
                     const unsigned char *mp, size_t mplen);

int mf_mldsa44_keypair(unsigned char pk[static MF_MLDSA44_PKBYTES],
                        unsigned char sk[static MF_MLDSA44_SKBYTES],
                        const unsigned char xi[static 32]);
int mf_mldsa44_sign(unsigned char sig[static MF_MLDSA44_SIGBYTES],
                     const unsigned char sk[static MF_MLDSA44_SKBYTES],
                     const unsigned char *mp, size_t mplen,
                     const unsigned char rnd[static 32]);
int mf_mldsa44_verify(const unsigned char *pk, size_t pklen,
                      const unsigned char *mp, size_t mplen,
                      const unsigned char *sig, size_t siglen);

int mf_mldsa65_keypair(unsigned char pk[static MF_MLDSA65_PKBYTES],
                        unsigned char sk[static MF_MLDSA65_SKBYTES],
                        const unsigned char xi[static 32]);
int mf_mldsa65_sign(unsigned char sig[static MF_MLDSA65_SIGBYTES],
                     const unsigned char sk[static MF_MLDSA65_SKBYTES],
                     const unsigned char *mp, size_t mplen,
                     const unsigned char rnd[static 32]);
int mf_mldsa65_verify(const unsigned char *pk, size_t pklen,
                      const unsigned char *mp, size_t mplen,
                      const unsigned char *sig, size_t siglen);

int mf_mldsa87_keypair(unsigned char pk[static MF_MLDSA87_PKBYTES],
                        unsigned char sk[static MF_MLDSA87_SKBYTES],
                        const unsigned char xi[static 32]);
int mf_mldsa87_sign(unsigned char sig[static MF_MLDSA87_SIGBYTES],
                     const unsigned char sk[static MF_MLDSA87_SKBYTES],
                     const unsigned char *mp, size_t mplen,
                     const unsigned char rnd[static 32]);
int mf_mldsa87_verify(const unsigned char *pk, size_t pklen,
                      const unsigned char *mp, size_t mplen,
                      const unsigned char *sig, size_t siglen);

#endif /* MF_DSA_ML_H */