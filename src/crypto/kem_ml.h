#ifndef MF_KEM_ML_H
#define MF_KEM_ML_H

#include <stddef.h>
#include <stdint.h>

/* ML-KEM (FIPS 203) key encapsulation: transport-free, parameterized by the
 * 512/768/1024 sets. Both TLS backends use these for the RFC 10024 hybrid
 * groups and the draft raw ML-KEM groups; QUIC (Phase 6) reuses them too.
 *
 * Conventions:
 *   - All key/ciphertext buffers are caller-provided fixed sizes.
 *   - Decapsulation never fails: invalid ciphertexts and bad private keys go
 *     through the spec's implicit rejection (constant-time throughout).
 *   - Sizes below match FIPS 203 Table 3 exactly. */

#define MF_MLKEM512_SEEDBYTES       32
#define MF_MLKEM512_ECBYTES         800     /* enc key 384k+32, k=2 */
#define MF_MLKEM512_DCBYTES         1632    /* dec key 384k, k=2 */
#define MF_MLKEM512_CTBYTES         768     /* ciphertext 320+32, k=2 */
#define MF_MLKEM512_SHAREDBYTES     32

#define MF_MLKEM768_SEEDBYTES       32
#define MF_MLKEM768_ECBYTES         1184    /* enc key 384k+32, k=3 */
#define MF_MLKEM768_DCBYTES         2400    /* dec key 384k, k=3 */
#define MF_MLKEM768_CTBYTES         1088    /* ciphertext 448+32, k=3 */
#define MF_MLKEM768_SHAREDBYTES     32

#define MF_MLKEM1024_SEEDBYTES      32
#define MF_MLKEM1024_ECBYTES        1568    /* enc key 384k+32, k=4 */
#define MF_MLKEM1024_DCBYTES        3168    /* dec key 384k, k=4 */
#define MF_MLKEM1024_CTBYTES        1568    /* ciphertext 640+32, k=4 */
#define MF_MLKEM1024_SHAREDBYTES     32

/* ML-KEM-512 */
int mf_mlkem512_keypair(unsigned char ek[static MF_MLKEM512_ECBYTES],
                         unsigned char dk[static MF_MLKEM512_DCBYTES],
                         const unsigned char seed[static MF_MLKEM512_SEEDBYTES]);
int mf_mlkem512_encaps(const unsigned char ek[static MF_MLKEM512_ECBYTES],
                        unsigned char ct[static MF_MLKEM512_CTBYTES],
                        unsigned char ss[static MF_MLKEM512_SHAREDBYTES]);
int mf_mlkem512_decaps(unsigned char ss[static MF_MLKEM512_SHAREDBYTES],
                        const unsigned char ct[static MF_MLKEM512_CTBYTES],
                        const unsigned char dk[static MF_MLKEM512_DCBYTES]);

/* ML-KEM-768 */
int mf_mlkem768_keypair(unsigned char ek[static MF_MLKEM768_ECBYTES],
                         unsigned char dk[static MF_MLKEM768_DCBYTES],
                         const unsigned char seed[static MF_MLKEM768_SEEDBYTES]);
int mf_mlkem768_encaps(const unsigned char ek[static MF_MLKEM768_ECBYTES],
                        unsigned char ct[static MF_MLKEM768_CTBYTES],
                        unsigned char ss[static MF_MLKEM768_SHAREDBYTES]);
int mf_mlkem768_decaps(unsigned char ss[static MF_MLKEM768_SHAREDBYTES],
                        const unsigned char ct[static MF_MLKEM768_CTBYTES],
                        const unsigned char dk[static MF_MLKEM768_DCBYTES]);

/* ML-KEM-1024 */
int mf_mlkem1024_keypair(unsigned char ek[static MF_MLKEM1024_ECBYTES],
                          unsigned char dk[static MF_MLKEM1024_DCBYTES],
                          const unsigned char seed[static MF_MLKEM1024_SEEDBYTES]);
int mf_mlkem1024_encaps(const unsigned char ek[static MF_MLKEM1024_ECBYTES],
                         unsigned char ct[static MF_MLKEM1024_CTBYTES],
                         unsigned char ss[static MF_MLKEM1024_SHAREDBYTES]);
int mf_mlkem1024_decaps(unsigned char ss[static MF_MLKEM1024_SHAREDBYTES],
                         const unsigned char ct[static MF_MLKEM1024_CTBYTES],
                         const unsigned char dk[static MF_MLKEM1024_DCBYTES]);

#endif /* MF_KEM_ML_H */