#include "quic_tls.h"

#include "tls_api.h"

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/sha.h>

#include <string.h>

static int hash_digest(int hash, const EVP_MD **md_out) {
    if (hash == QUIC_HASH_SHA256) {
        *md_out = EVP_sha256();
    } else if (hash == QUIC_HASH_SHA384) {
        *md_out = EVP_sha384();
    } else {
        return -1;
    }
    return 0;
}

int quic_tls_hkdf_extract(int hash, const void *ikm, size_t ikm_len,
                          const void *salt, size_t salt_len,
                          unsigned char *prk, size_t *prk_len) {
    const EVP_MD *md;
    unsigned int len;
    size_t md_size;

    if (hash_digest(hash, &md) != 0) return -1;
    md_size = (size_t)EVP_MD_size(md);
    if (*prk_len < md_size) return -1;

    /* HKDF-Extract: PRK = HMAC-Hash(salt, IKM) */
    HMAC(md, salt, (int)salt_len, ikm, ikm_len, prk, &len);
    *prk_len = md_size;
    return 0;
}

int quic_tls_hkdf_expand_label(int hash, const unsigned char *secret, size_t secret_len,
                               const char *label, const unsigned char *context, size_t context_len,
                               unsigned char *out, size_t out_len) {
    /* Build HkdfLabel: uint16 Length, opaque label<7..255> = "tls13 " + label, opaque context<0..255> */
    unsigned char hkdf_label[256 + 10];
    size_t label_full_len = 6 + strlen(label);
    size_t total = 2 + 1 + label_full_len + 1 + context_len;
    size_t off = 0;
    const EVP_MD *md;
    EVP_KDF *kdf;
    EVP_KDF_CTX *ctx;
    OSSL_PARAM params[5];
    int ok = -1;

    if (hash_digest(hash, &md) != 0) return -1;
    if (total > sizeof(hkdf_label)) return -1;

    /* Length (uint16) */
    hkdf_label[off++] = (unsigned char)((out_len >> 8) & 0xff);
    hkdf_label[off++] = (unsigned char)(out_len & 0xff);
    /* Label length + "tls13 " + label */
    hkdf_label[off++] = (unsigned char)label_full_len;
    memcpy(hkdf_label + off, "tls13 ", 6);
    off += 6;
    memcpy(hkdf_label + off, label, strlen(label));
    off += strlen(label);
    /* Context length + context */
    hkdf_label[off++] = (unsigned char)context_len;
    if (context_len > 0) {
        memcpy(hkdf_label + off, context, context_len);
        off += context_len;
    }

    kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    if (!kdf) return -1;
    ctx = EVP_KDF_CTX_new(kdf);
    if (!ctx) {
        EVP_KDF_free(kdf);
        return -1;
    }

    params[0] = OSSL_PARAM_construct_utf8_string("digest", (char *)EVP_MD_name(md), 0);
    params[1] = OSSL_PARAM_construct_octet_string("key", (void *)secret, secret_len);
    params[2] = OSSL_PARAM_construct_octet_string("info", (void *)hkdf_label, off);
    params[3] = OSSL_PARAM_construct_utf8_string("mode", "EXPAND_ONLY", 0);
    params[4] = OSSL_PARAM_construct_end();

    if (EVP_KDF_derive(ctx, out, out_len, params) <= 0) {
        goto out;
    }
    ok = 0;
out:
    EVP_KDF_CTX_free(ctx);
    EVP_KDF_free(kdf);
    return ok;
}

int quic_tls_aead_seal(int aead, const unsigned char *key, size_t key_len,
                       const unsigned char *iv, size_t iv_len,
                       const unsigned char *aad, size_t aad_len,
                       const unsigned char *plaintext, size_t pt_len,
                       unsigned char *ciphertext, size_t *ct_len) {
    (void)key_len;
    EVP_CIPHER_CTX *ctx;
    const EVP_CIPHER *cipher;
    int out_len = 0, final_len = 0;
    int tag_len = 16;

    if (aead == QUIC_AEAD_AES128GCM) {
        cipher = EVP_aes_128_gcm();
    } else if (aead == QUIC_AEAD_AES256GCM) {
        cipher = EVP_aes_256_gcm();
    } else if (aead == QUIC_AEAD_CHACHA20POLY1305) {
        cipher = EVP_chacha20_poly1305();
    } else {
        return -1;
    }

    ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;

    if (EVP_EncryptInit_ex(ctx, cipher, NULL, NULL, NULL) != 1) goto err;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, (int)iv_len, NULL) != 1) goto err;
    if (EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv) != 1) goto err;

    if (aad && aad_len > 0) {
        if (EVP_EncryptUpdate(ctx, NULL, &out_len, aad, (int)aad_len) != 1) goto err;
    }

    if (EVP_EncryptUpdate(ctx, ciphertext, &out_len, plaintext, (int)pt_len) != 1) goto err;
    *ct_len = (size_t)out_len;

    if (EVP_EncryptFinal_ex(ctx, ciphertext + out_len, &final_len) != 1) goto err;
    *ct_len += (size_t)final_len;

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, tag_len, ciphertext + *ct_len) != 1) goto err;
    *ct_len += (size_t)tag_len;

    EVP_CIPHER_CTX_free(ctx);
    return 0;
err:
    EVP_CIPHER_CTX_free(ctx);
    return -1;
}

int quic_tls_aead_open(int aead, const unsigned char *key, size_t key_len,
                       const unsigned char *iv, size_t iv_len,
                       const unsigned char *aad, size_t aad_len,
                       const unsigned char *ciphertext, size_t ct_len,
                       unsigned char *plaintext, size_t *pt_len) {
    (void)key_len;
    EVP_CIPHER_CTX *ctx;
    const EVP_CIPHER *cipher;
    int out_len = 0, final_len = 0;
    int tag_len = 16;
    size_t pt_size;

    if (ct_len < (size_t)tag_len) return -1;
    pt_size = ct_len - (size_t)tag_len;

    if (aead == QUIC_AEAD_AES128GCM) {
        cipher = EVP_aes_128_gcm();
    } else if (aead == QUIC_AEAD_AES256GCM) {
        cipher = EVP_aes_256_gcm();
    } else if (aead == QUIC_AEAD_CHACHA20POLY1305) {
        cipher = EVP_chacha20_poly1305();
    } else {
        return -1;
    }

    ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;

    if (EVP_DecryptInit_ex(ctx, cipher, NULL, NULL, NULL) != 1) goto err;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, (int)iv_len, NULL) != 1) goto err;
    if (EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv) != 1) goto err;

    if (aad && aad_len > 0) {
        if (EVP_DecryptUpdate(ctx, NULL, &out_len, aad, (int)aad_len) != 1) goto err;
    }

    if (EVP_DecryptUpdate(ctx, plaintext, &out_len, ciphertext, (int)pt_size) != 1) goto err;
    *pt_len = (size_t)out_len;

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, tag_len, (void *)(ciphertext + pt_size)) != 1) goto err;

    if (EVP_DecryptFinal_ex(ctx, plaintext + out_len, &final_len) != 1) goto err;
    *pt_len += (size_t)final_len;

    EVP_CIPHER_CTX_free(ctx);
    return 0;
err:
    EVP_CIPHER_CTX_free(ctx);
    return -1;
}

int quic_tls_hp_mask(int hp, const unsigned char *hp_key, size_t hp_key_len,
                     const unsigned char *sample, size_t sample_len,
                     unsigned char *mask, size_t mask_len) {
    EVP_CIPHER_CTX *ctx;
    const EVP_CIPHER *cipher;
    unsigned char buf[16];
    int out_len = 0;

    if (mask_len < 5 || sample_len < 16) return -1;

    if (hp == QUIC_HP_AES) {
        if (hp_key_len == 16) {
            cipher = EVP_aes_128_ecb();
        } else if (hp_key_len == 32) {
            cipher = EVP_aes_256_ecb();
        } else {
            return -1;
        }
        ctx = EVP_CIPHER_CTX_new();
        if (!ctx) return -1;
        if (EVP_EncryptInit_ex(ctx, cipher, NULL, hp_key, NULL) != 1) {
            EVP_CIPHER_CTX_free(ctx);
            return -1;
        }
        if (EVP_EncryptUpdate(ctx, buf, &out_len, sample, 16) != 1) {
            EVP_CIPHER_CTX_free(ctx);
            return -1;
        }
        EVP_CIPHER_CTX_free(ctx);
        memcpy(mask, buf, 5);
        return 0;
    } else if (hp == QUIC_HP_CHACHA20) {
        /* RFC 9001 §5.4.4: ChaCha20(hp_key, counter=sample[0..3] LE,
         * nonce=sample[4..15]) over 5 zero bytes. EVP_chacha20 takes a 16-byte
         * IV = little-endian 32-bit counter || 96-bit nonce, i.e. the sample. */
        unsigned char zeros[5] = {0}, out5[5];
        int outl = 0;
        if (hp_key_len != 32) return -1;
        ctx = EVP_CIPHER_CTX_new();
        if (!ctx) return -1;
        if (EVP_EncryptInit_ex(ctx, EVP_chacha20(), NULL, hp_key, sample) != 1 ||
            EVP_EncryptUpdate(ctx, out5, &outl, zeros, 5) != 1 || outl != 5) {
            EVP_CIPHER_CTX_free(ctx);
            return -1;
        }
        EVP_CIPHER_CTX_free(ctx);
        memcpy(mask, out5, 5);
        return 0;
    }
    return -1;
}
