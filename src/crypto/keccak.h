#ifndef MF_KECCAK_H
#define MF_KECCAK_H

#include <stddef.h>
#include <stdint.h>

/* Keccak-f[1600] sponge: SHA3-256/512 and SHAKE128/256 (FIPS 202).
 *
 * The post-quantum primitives in src/crypto/ (ML-KEM, ML-DSA) need these;
 * the vendored Mbed TLS 3.6.5 has SHA3 but no SHAKE, and the OpenSSL build
 * would otherwise drag EVP into the primitive layer. One self-contained
 * implementation keeps both backends byte-identical and unit-testable.
 *
 * Tables (round constants, rho offsets, pi permutation) follow the public
 * domain Keccak reference; correctness is pinned by test/crypto_kat.c
 * against NIST ACVP vectors and the system SHA3.
 */

typedef struct {
    uint64_t st[25];          /* Keccak state; lane i holds bytes 8i..8i+7 */
    unsigned char buf[168];   /* absorb buffer (max rate: SHAKE128 = 168) */
    size_t used;              /* bytes buffered in buf */
    size_t rate;              /* bytes per permutation (136/72/168/104) */
    unsigned char dsbyte;     /* domain padding byte (0x06 SHA3, 0x1F SHAKE) */
    size_t sq;                /* squeeze cursor: bytes drawn from current block */
} Keccak;

void keccak_init(Keccak *ctx, size_t rate, unsigned char dsbyte);
void keccak_update(Keccak *ctx, const void *data, size_t len);
/* Squeeze `outlen` bytes of (XOF) output. For SHA3 call with the fixed
 * digest size (32/64); for SHAKE any length. */
void keccak_final(Keccak *ctx, unsigned char *out, size_t outlen);

/* Streaming XOF interface for sampling loops that need unbounded output
 * (e.g., ML-KEM SampleNTT rejection): keccak_pad() applies the domain
 * padding and finalizes the absorb; keccak_squeeze() then draws output
 * bytes from the sponge on demand, any number of times — the stream is
 * continuous across calls (a squeeze cursor tracks position, permuting
 * whenever a rate-block boundary is crossed). After keccak_pad() only
 * squeeze — do not update again. */
void keccak_pad(Keccak *ctx);
void keccak_squeeze(Keccak *ctx, unsigned char *out, size_t outlen);

void sha3_256(const void *in, size_t len, unsigned char out[32]);
void sha3_512(const void *in, size_t len, unsigned char out[64]);
void shake128(const void *in, size_t len, unsigned char *out, size_t outlen);
void shake256(const void *in, size_t len, unsigned char *out, size_t outlen);

#endif /* MF_KECCAK_H */