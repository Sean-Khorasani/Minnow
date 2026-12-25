#ifndef MF_QUIC_TLS_H
#define MF_QUIC_TLS_H

/* Backend-agnostic QUIC crypto (RFC 9001) for src/quic.c.
 *
 * QUIC packet protection needs HKDF-Extract/Expand-Label, AEAD seal/open,
 * and header-protection mask generation. These are implemented per backend
 * in quic_tls_mbedtls.c / quic_tls_openssl.c so src/quic.c stays backend-
 * neutral (no mbedTLS/OpenSSL headers outside src/tls/).
 */

#include "common.h"

#include <stddef.h>
#include <stdint.h>

/* Hash algorithms */
#define QUIC_HASH_SHA256  0
#define QUIC_HASH_SHA384  1

/* AEAD algorithms */
#define QUIC_AEAD_AES128GCM          0
#define QUIC_AEAD_AES256GCM          1
#define QUIC_AEAD_CHACHA20POLY1305   2

/* Header protection algorithms */
#define QUIC_HP_AES     0   /* AES-ECB (key length determines 128/256) */
#define QUIC_HP_CHACHA20 1

/* HKDF-Extract (RFC 5869). Returns 0 on success, -1 on failure. */
int quic_tls_hkdf_extract(int hash, const void *ikm, size_t ikm_len,
                          const void *salt, size_t salt_len,
                          unsigned char *prk, size_t *prk_len);

/* HKDF-Expand-Label (RFC 8446 §7.1). Returns 0 on success, -1 on failure. */
int quic_tls_hkdf_expand_label(int hash, const unsigned char *secret, size_t secret_len,
                               const char *label, const unsigned char *context, size_t context_len,
                               unsigned char *out, size_t out_len);

/* AEAD seal: plaintext -> ciphertext + tag (tag appended to ciphertext).
 * Returns 0 on success, -1 on failure. ct_len is set to pt_len + tag_len. */
int quic_tls_aead_seal(int aead, const unsigned char *key, size_t key_len,
                       const unsigned char *iv, size_t iv_len,
                       const unsigned char *aad, size_t aad_len,
                       const unsigned char *plaintext, size_t pt_len,
                       unsigned char *ciphertext, size_t *ct_len);

/* AEAD open: ciphertext+tag -> plaintext. Returns 0 on success, -1 on failure. */
int quic_tls_aead_open(int aead, const unsigned char *key, size_t key_len,
                       const unsigned char *iv, size_t iv_len,
                       const unsigned char *aad, size_t aad_len,
                       const unsigned char *ciphertext, size_t ct_len,
                       unsigned char *plaintext, size_t *pt_len);

/* Header protection mask generation. Returns 0 on success, -1 on failure. */
int quic_tls_hp_mask(int hp, const unsigned char *hp_key, size_t hp_key_len,
                     const unsigned char *sample, size_t sample_len,
                     unsigned char *mask, size_t mask_len);

#endif /* MF_QUIC_TLS_H */
