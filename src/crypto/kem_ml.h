#ifndef MF_KEM_ML_H
#define MF_KEM_ML_H

#include <stddef.h>
#include <stdint.h>

/* ML-KEM (FIPS 203) key encapsulation: transport-free, parameterized by the
 * 512/768/1024 sets. Both TLS backends use these for the RFC 10024 hybrid
 * groups and the draft raw ML-KEM groups; QUIC (Phase 6) reuses them too.
 *
 * Randomness is caller-supplied (d/z/m come from the web server CSPRNG),
 * which keeps the primitives transport-free and fully deterministic for KAT
 * against the NIST ACVP vectors:
 *
 *   keypair(ek, dk, d, z)  FIPS 203 Algorithm 19; d and z are 32 bytes
 *   encaps(ek, m, ct, ss)  Algorithm 20 with caller randomness m (Encaps_
 *                          internal semantics, Algorithm 17)
 *   decaps(ss, ct, dk)     Algorithm 21: never fails; invalid ct/dk go
 *                          through implicit rejection (Algorithm 18),
 *                          constant-time throughout.
 *
 * The FIPS 203 §7.2/§7.3 input checks are exposed as *_ek_valid /
 * *_dk_valid (return 1 when the input is valid, 0 otherwise). RFC 10024
 * requires the TLS server to run the ek check on the client's key_share.
 * The ciphertext type check is a length check, guaranteed at compile time
 * by the static array sizes below.
 *
 * All functions return 0 (no failure mode: nothing internal calls an RNG).
 * Sizes match FIPS 203 Table 3 exactly. */

#define MF_MLKEM512_SEEDBYTES       32
#define MF_MLKEM512_ECBYTES         800     /* enc key 384k+32, k=2 */
#define MF_MLKEM512_DCBYTES         1632    /* dec key 768k+96, k=2 */
#define MF_MLKEM512_CTBYTES         768     /* ciphertext 32(du*k+dv), k=2 */
#define MF_MLKEM512_SHAREDBYTES     32

#define MF_MLKEM768_SEEDBYTES       32
#define MF_MLKEM768_ECBYTES         1184    /* enc key 384k+32, k=3 */
#define MF_MLKEM768_DCBYTES         2400    /* dec key 768k+96, k=3 */
#define MF_MLKEM768_CTBYTES         1088    /* ciphertext 32(du*k+dv), k=3 */
#define MF_MLKEM768_SHAREDBYTES     32

#define MF_MLKEM1024_SEEDBYTES      32
#define MF_MLKEM1024_ECBYTES        1568    /* enc key 384k+32, k=4 */
#define MF_MLKEM1024_DCBYTES        3168    /* dec key 768k+96, k=4 */
#define MF_MLKEM1024_CTBYTES        1568    /* ciphertext 32(du*k+dv), k=4 */
#define MF_MLKEM1024_SHAREDBYTES    32

/* IANA TLS NamedGroup wire code points for the ML-KEM groups: RFC 10024
 * hybrids plus draft-ietf-tls-mlkem raw ML-KEM groups. Shared by both TLS
 * backends; the crypto primitives above stay transport-free. */
#define MF_TLS_GROUP_MLKEM512            0x0200
#define MF_TLS_GROUP_MLKEM768            0x0201
#define MF_TLS_GROUP_MLKEM1024           0x0202
#define MF_TLS_GROUP_SECP256R1MLKEM768   0x11EB
#define MF_TLS_GROUP_X25519MLKEM768      0x11EC
#define MF_TLS_GROUP_SECP384R1MLKEM1024  0x11ED

/* ML-KEM-512 */
int mf_mlkem512_keypair(unsigned char ek[static MF_MLKEM512_ECBYTES],
                         unsigned char dk[static MF_MLKEM512_DCBYTES],
                         const unsigned char d[static MF_MLKEM512_SEEDBYTES],
                         const unsigned char z[static MF_MLKEM512_SEEDBYTES]);
int mf_mlkem512_encaps(const unsigned char ek[static MF_MLKEM512_ECBYTES],
                        const unsigned char m[static MF_MLKEM512_SEEDBYTES],
                        unsigned char ct[static MF_MLKEM512_CTBYTES],
                        unsigned char ss[static MF_MLKEM512_SHAREDBYTES]);
int mf_mlkem512_decaps(unsigned char ss[static MF_MLKEM512_SHAREDBYTES],
                        const unsigned char ct[static MF_MLKEM512_CTBYTES],
                        const unsigned char dk[static MF_MLKEM512_DCBYTES]);
int mf_mlkem512_ek_valid(const unsigned char ek[static MF_MLKEM512_ECBYTES]);
int mf_mlkem512_dk_valid(const unsigned char dk[static MF_MLKEM512_DCBYTES]);

/* ML-KEM-768 */
int mf_mlkem768_keypair(unsigned char ek[static MF_MLKEM768_ECBYTES],
                         unsigned char dk[static MF_MLKEM768_DCBYTES],
                         const unsigned char d[static MF_MLKEM768_SEEDBYTES],
                         const unsigned char z[static MF_MLKEM768_SEEDBYTES]);
int mf_mlkem768_encaps(const unsigned char ek[static MF_MLKEM768_ECBYTES],
                        const unsigned char m[static MF_MLKEM768_SEEDBYTES],
                        unsigned char ct[static MF_MLKEM768_CTBYTES],
                        unsigned char ss[static MF_MLKEM768_SHAREDBYTES]);
int mf_mlkem768_decaps(unsigned char ss[static MF_MLKEM768_SHAREDBYTES],
                        const unsigned char ct[static MF_MLKEM768_CTBYTES],
                        const unsigned char dk[static MF_MLKEM768_DCBYTES]);
int mf_mlkem768_ek_valid(const unsigned char ek[static MF_MLKEM768_ECBYTES]);
int mf_mlkem768_dk_valid(const unsigned char dk[static MF_MLKEM768_DCBYTES]);

/* ML-KEM-1024 */
int mf_mlkem1024_keypair(unsigned char ek[static MF_MLKEM1024_ECBYTES],
                          unsigned char dk[static MF_MLKEM1024_DCBYTES],
                          const unsigned char d[static MF_MLKEM1024_SEEDBYTES],
                          const unsigned char z[static MF_MLKEM1024_SEEDBYTES]);
int mf_mlkem1024_encaps(const unsigned char ek[static MF_MLKEM1024_ECBYTES],
                         const unsigned char m[static MF_MLKEM1024_SEEDBYTES],
                         unsigned char ct[static MF_MLKEM1024_CTBYTES],
                         unsigned char ss[static MF_MLKEM1024_SHAREDBYTES]);
int mf_mlkem1024_decaps(unsigned char ss[static MF_MLKEM1024_SHAREDBYTES],
                         const unsigned char ct[static MF_MLKEM1024_CTBYTES],
                         const unsigned char dk[static MF_MLKEM1024_DCBYTES]);
int mf_mlkem1024_ek_valid(const unsigned char ek[static MF_MLKEM1024_ECBYTES]);
int mf_mlkem1024_dk_valid(const unsigned char dk[static MF_MLKEM1024_DCBYTES]);

#endif /* MF_KEM_ML_H */