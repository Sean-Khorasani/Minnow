#include "quic_tls.h"

#include "tls_api.h"

#include <mbedtls/gcm.h>
#include <mbedtls/md.h>
#include <mbedtls/aes.h>
#include <mbedtls/chachapoly.h>
#include <mbedtls/chacha20.h>

#include <string.h>

static int hash_digest(int hash, const mbedtls_md_info_t **md_out) {
    if (hash == QUIC_HASH_SHA256) {
        *md_out = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    } else if (hash == QUIC_HASH_SHA384) {
        *md_out = mbedtls_md_info_from_type(MBEDTLS_MD_SHA384);
    } else {
        return -1;
    }
    return 0;
}

int quic_tls_hkdf_extract(int hash, const void *ikm, size_t ikm_len,
                          const void *salt, size_t salt_len,
                          unsigned char *prk, size_t *prk_len) {
    const mbedtls_md_info_t *md;
    if (hash_digest(hash, &md) != 0) return -1;
    size_t md_size = mbedtls_md_get_size(md);
    if (*prk_len < md_size) return -1;
    /* HKDF-Extract: PRK = HMAC-Hash(salt, IKM) */
    if (mbedtls_md_hmac(md, salt, salt_len, ikm, ikm_len, prk) != 0) return -1;
    *prk_len = md_size;
    return 0;
}

int quic_tls_hkdf_expand_label(int hash, const unsigned char *secret, size_t secret_len,
                               const char *label, const unsigned char *context, size_t context_len,
                               unsigned char *out, size_t out_len) {
    /* Build HkdfLabel */
    unsigned char hkdf_label[256 + 10];
    size_t label_full_len = 6 + strlen(label);
    size_t total = 2 + 1 + label_full_len + 1 + context_len;
    size_t off = 0;
    const mbedtls_md_info_t *md;
    if (hash_digest(hash, &md) != 0) return -1;
    if (total > sizeof(hkdf_label)) return -1;

    hkdf_label[off++] = (unsigned char)((out_len >> 8) & 0xff);
    hkdf_label[off++] = (unsigned char)(out_len & 0xff);
    hkdf_label[off++] = (unsigned char)label_full_len;
    memcpy(hkdf_label + off, "tls13 ", 6);
    off += 6;
    memcpy(hkdf_label + off, label, strlen(label));
    off += strlen(label);
    hkdf_label[off++] = (unsigned char)context_len;
    if (context_len > 0) {
        memcpy(hkdf_label + off, context, context_len);
        off += context_len;
    }

    /* HKDF-Expand: T(1) = HMAC(PRK, T(0) || info || 0x01) */
    /* For QUIC, we need only one block (out_len <= hash_size) */
    size_t md_size = mbedtls_md_get_size(md);
    unsigned char T_prev[64];
    size_t T_prev_len = 0;
    size_t done = 0;
    unsigned char counter = 1;

    while (done < out_len) {
        mbedtls_md_context_t hmac_ctx;
        mbedtls_md_init(&hmac_ctx);
        if (mbedtls_md_setup(&hmac_ctx, md, 1) != 0) {
            mbedtls_md_free(&hmac_ctx);
            return -1;
        }
        if (mbedtls_md_hmac_starts(&hmac_ctx, secret, secret_len) != 0) {
            mbedtls_md_free(&hmac_ctx);
            return -1;
        }
        if (T_prev_len > 0) {
            if (mbedtls_md_hmac_update(&hmac_ctx, T_prev, T_prev_len) != 0) {
                mbedtls_md_free(&hmac_ctx);
                return -1;
            }
        }
        if (mbedtls_md_hmac_update(&hmac_ctx, hkdf_label, off) != 0) {
            mbedtls_md_free(&hmac_ctx);
            return -1;
        }
        if (mbedtls_md_hmac_update(&hmac_ctx, &counter, 1) != 0) {
            mbedtls_md_free(&hmac_ctx);
            return -1;
        }
        unsigned char T[64];
        if (mbedtls_md_hmac_finish(&hmac_ctx, T) != 0) {
            mbedtls_md_free(&hmac_ctx);
            return -1;
        }
        mbedtls_md_free(&hmac_ctx);

        size_t chunk = out_len - done;
        if (chunk > md_size) chunk = md_size;
        memcpy(out + done, T, chunk);
        memcpy(T_prev, T, md_size);
        T_prev_len = md_size;
        done += chunk;
        counter++;
    }
    return 0;
}

int quic_tls_aead_seal(int aead, const unsigned char *key, size_t key_len,
                       const unsigned char *iv, size_t iv_len,
                       const unsigned char *aad, size_t aad_len,
                       const unsigned char *plaintext, size_t pt_len,
                       unsigned char *ciphertext, size_t *ct_len) {
    if (aead == QUIC_AEAD_AES128GCM || aead == QUIC_AEAD_AES256GCM) {
        mbedtls_gcm_context gcm;
        size_t tag_len = 16;
        mbedtls_gcm_init(&gcm);
        int cipher = (aead == QUIC_AEAD_AES128GCM) ? MBEDTLS_CIPHER_ID_AES : MBEDTLS_CIPHER_ID_AES;
        if (mbedtls_gcm_setkey(&gcm, cipher, key, (unsigned int)(key_len * 8)) != 0) {
            mbedtls_gcm_free(&gcm);
            return -1;
        }
        if (mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT, pt_len, iv, iv_len,
                                      aad, aad_len, plaintext, ciphertext,
                                      tag_len, ciphertext + pt_len) != 0) {
            mbedtls_gcm_free(&gcm);
            return -1;
        }
        mbedtls_gcm_free(&gcm);
        *ct_len = pt_len + tag_len;
        return 0;
    } else if (aead == QUIC_AEAD_CHACHA20POLY1305) {
        mbedtls_chachapoly_context ctx;
        size_t tag_len = 16;
        mbedtls_chachapoly_init(&ctx);
        if (mbedtls_chachapoly_setkey(&ctx, key) != 0) {
            mbedtls_chachapoly_free(&ctx);
            return -1;
        }
        if (mbedtls_chachapoly_encrypt_and_tag(&ctx, pt_len, iv, aad, aad_len,
                                               plaintext, ciphertext, ciphertext + pt_len) != 0) {
            mbedtls_chachapoly_free(&ctx);
            return -1;
        }
        mbedtls_chachapoly_free(&ctx);
        *ct_len = pt_len + tag_len;
        return 0;
    }
    return -1;
}

int quic_tls_aead_open(int aead, const unsigned char *key, size_t key_len,
                       const unsigned char *iv, size_t iv_len,
                       const unsigned char *aad, size_t aad_len,
                       const unsigned char *ciphertext, size_t ct_len,
                       unsigned char *plaintext, size_t *pt_len) {
    if (ct_len < 16) return -1;
    if (aead == QUIC_AEAD_AES128GCM || aead == QUIC_AEAD_AES256GCM) {
        mbedtls_gcm_context gcm;
        size_t tag_len = 16;
        size_t pt_size = ct_len - tag_len;
        mbedtls_gcm_init(&gcm);
        int cipher = MBEDTLS_CIPHER_ID_AES;
        if (mbedtls_gcm_setkey(&gcm, cipher, key, (unsigned int)(key_len * 8)) != 0) {
            mbedtls_gcm_free(&gcm);
            return -1;
        }
        if (mbedtls_gcm_auth_decrypt(&gcm, pt_size, iv, iv_len, aad, aad_len,
                                     ciphertext + pt_size, tag_len, ciphertext,
                                     plaintext) != 0) {
            mbedtls_gcm_free(&gcm);
            return -1;
        }
        mbedtls_gcm_free(&gcm);
        *pt_len = pt_size;
        return 0;
    } else if (aead == QUIC_AEAD_CHACHA20POLY1305) {
        mbedtls_chachapoly_context ctx;
        size_t tag_len = 16;
        size_t pt_size = ct_len - tag_len;
        mbedtls_chachapoly_init(&ctx);
        if (mbedtls_chachapoly_setkey(&ctx, key) != 0) {
            mbedtls_chachapoly_free(&ctx);
            return -1;
        }
        if (mbedtls_chachapoly_auth_decrypt(&ctx, pt_size, iv, aad, aad_len,
                                            ciphertext + pt_size, ciphertext, plaintext) != 0) {
            mbedtls_chachapoly_free(&ctx);
            return -1;
        }
        mbedtls_chachapoly_free(&ctx);
        *pt_len = pt_size;
        return 0;
    }
    return -1;
}

int quic_tls_hp_mask(int hp, const unsigned char *hp_key, size_t hp_key_len,
                     const unsigned char *sample, size_t sample_len,
                     unsigned char *mask, size_t mask_len) {
    if (mask_len < 5 || sample_len < 16) return -1;
    if (hp == QUIC_HP_AES) {
        mbedtls_aes_context aes;
        unsigned char block[16];
        mbedtls_aes_init(&aes);
        if (mbedtls_aes_setkey_enc(&aes, hp_key, (unsigned int)(hp_key_len * 8)) != 0) {
            mbedtls_aes_free(&aes);
            return -1;
        }
        if (mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_ENCRYPT, sample, block) != 0) {
            mbedtls_aes_free(&aes);
            return -1;
        }
        mbedtls_aes_free(&aes);
        memcpy(mask, block, 5);
        return 0;
    } else if (hp == QUIC_HP_CHACHA20) {
        /* RFC 9001 §5.4.4: counter = sample[0..3] little-endian,
         * nonce = sample[4..15]; encrypt five zero bytes. */
        uint32_t counter;
        uint8_t zeros[5] = {0};
        if (hp_key_len != 32) return -1;
        counter = (uint32_t)sample[0] | ((uint32_t)sample[1] << 8) |
                  ((uint32_t)sample[2] << 16) | ((uint32_t)sample[3] << 24);
        if (mbedtls_chacha20_crypt(hp_key, sample + 4, counter, 5, zeros, mask) != 0)
            return -1;
        return 0;
    }
    return -1;
}
