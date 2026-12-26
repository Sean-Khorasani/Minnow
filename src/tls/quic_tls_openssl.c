#include "quic_tls.h"

#include "tls_api.h"

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/sha.h>

#include <string.h>

/* Per-thread reusable EVP_CIPHER_CTX objects. QUIC seals/opens and header
 * protection run once per packet on the event-loop thread; allocating and
 * freeing an EVP context for every packet dominated QUIC CPU time. Contexts
 * are re-keyed with EVP_*Init_ex on each call and live for the thread. */
static _Thread_local EVP_CIPHER_CTX *tl_seal_ctx[3];
static _Thread_local EVP_CIPHER_CTX *tl_open_ctx[3];
static _Thread_local unsigned char tl_seal_key[3][32];
static _Thread_local size_t tl_seal_key_len[3];
static _Thread_local int tl_seal_key_ok[3];
static _Thread_local unsigned char tl_open_key[3][32];
static _Thread_local size_t tl_open_key_len[3];
static _Thread_local int tl_open_key_ok[3];
static _Thread_local EVP_CIPHER_CTX *tl_hp_aes128_ctx;
static _Thread_local EVP_CIPHER_CTX *tl_hp_aes256_ctx;
static _Thread_local EVP_CIPHER_CTX *tl_hp_chacha_ctx;
static _Thread_local unsigned char tl_hp_aes128_key[16];
static _Thread_local unsigned char tl_hp_aes256_key[32];
static _Thread_local int tl_hp_aes128_ok;
static _Thread_local int tl_hp_aes256_ok;

static EVP_CIPHER_CTX *tl_ctx_get(EVP_CIPHER_CTX **slot) {
    if (!*slot) *slot = EVP_CIPHER_CTX_new();
    return *slot;
}

static void __attribute__((destructor)) quic_tls_ctx_cleanup(void) {
    int i;
    for (i = 0; i < 3; i++) {
        if (tl_seal_ctx[i]) EVP_CIPHER_CTX_free(tl_seal_ctx[i]);
        if (tl_open_ctx[i]) EVP_CIPHER_CTX_free(tl_open_ctx[i]);
        tl_seal_ctx[i] = NULL;
        tl_open_ctx[i] = NULL;
    }
    if (tl_hp_aes128_ctx) EVP_CIPHER_CTX_free(tl_hp_aes128_ctx);
    if (tl_hp_aes256_ctx) EVP_CIPHER_CTX_free(tl_hp_aes256_ctx);
    if (tl_hp_chacha_ctx) EVP_CIPHER_CTX_free(tl_hp_chacha_ctx);
    tl_hp_aes128_ctx = tl_hp_aes256_ctx = tl_hp_chacha_ctx = NULL;
    tl_hp_aes128_ok = tl_hp_aes256_ok = 0;
    memset(tl_seal_key_ok, 0, sizeof(tl_seal_key_ok));
    memset(tl_open_key_ok, 0, sizeof(tl_open_key_ok));
}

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
    int cidx;

    if (aead == QUIC_AEAD_AES128GCM) {
        cipher = EVP_aes_128_gcm();
        cidx = 0;
    } else if (aead == QUIC_AEAD_AES256GCM) {
        cipher = EVP_aes_256_gcm();
        cidx = 1;
    } else if (aead == QUIC_AEAD_CHACHA20POLY1305) {
        cipher = EVP_chacha20_poly1305();
        cidx = 2;
    } else {
        return -1;
    }

    ctx = tl_ctx_get(&tl_seal_ctx[cidx]);
    if (!ctx) return -1;

    if (tl_seal_key_ok[cidx] && tl_seal_key_len[cidx] == key_len &&
        memcmp(tl_seal_key[cidx], key, key_len) == 0) {
        if (EVP_EncryptInit_ex(ctx, NULL, NULL, NULL, iv) != 1) goto err;
    } else {
        if (EVP_EncryptInit_ex(ctx, cipher, NULL, NULL, NULL) != 1) goto err;
        if (iv_len != 12 &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, (int)iv_len, NULL) != 1)
            goto err;
        if (EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv) != 1) goto err;
        if (key_len <= sizeof(tl_seal_key[cidx])) {
            memcpy(tl_seal_key[cidx], key, key_len);
            tl_seal_key_len[cidx] = key_len;
            tl_seal_key_ok[cidx] = 1;
        }
    }

    if (aad && aad_len > 0) {
        if (EVP_EncryptUpdate(ctx, NULL, &out_len, aad, (int)aad_len) != 1) goto err;
    }

    if (EVP_EncryptUpdate(ctx, ciphertext, &out_len, plaintext, (int)pt_len) != 1) goto err;
    *ct_len = (size_t)out_len;

    if (EVP_EncryptFinal_ex(ctx, ciphertext + out_len, &final_len) != 1)
        goto err;
    *ct_len += (size_t)final_len;

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, tag_len, ciphertext + *ct_len) != 1) goto err;
    *ct_len += (size_t)tag_len;
    return 0;
err:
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
    int cidx;
    size_t pt_size;

    if (ct_len < (size_t)tag_len) return -1;
    pt_size = ct_len - (size_t)tag_len;

    if (aead == QUIC_AEAD_AES128GCM) {
        cipher = EVP_aes_128_gcm();
        cidx = 0;
    } else if (aead == QUIC_AEAD_AES256GCM) {
        cipher = EVP_aes_256_gcm();
        cidx = 1;
    } else if (aead == QUIC_AEAD_CHACHA20POLY1305) {
        cipher = EVP_chacha20_poly1305();
        cidx = 2;
    } else {
        return -1;
    }

    ctx = tl_ctx_get(&tl_open_ctx[cidx]);
    if (!ctx) return -1;

    if (tl_open_key_ok[cidx] && tl_open_key_len[cidx] == key_len &&
        memcmp(tl_open_key[cidx], key, key_len) == 0) {
        if (EVP_DecryptInit_ex(ctx, NULL, NULL, NULL, iv) != 1) goto err;
    } else {
        if (EVP_DecryptInit_ex(ctx, cipher, NULL, NULL, NULL) != 1) goto err;
        if (iv_len != 12 &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, (int)iv_len, NULL) != 1)
            goto err;
        if (EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv) != 1) goto err;
        if (key_len <= sizeof(tl_open_key[cidx])) {
            memcpy(tl_open_key[cidx], key, key_len);
            tl_open_key_len[cidx] = key_len;
            tl_open_key_ok[cidx] = 1;
        }
    }

    if (aad && aad_len > 0) {
        if (EVP_DecryptUpdate(ctx, NULL, &out_len, aad, (int)aad_len) != 1) goto err;
    }

    if (EVP_DecryptUpdate(ctx, plaintext, &out_len, ciphertext, (int)pt_size) != 1) goto err;
    *pt_len = (size_t)out_len;

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, tag_len, (void *)(ciphertext + pt_size)) != 1) goto err;

    if (EVP_DecryptFinal_ex(ctx, plaintext + out_len, &final_len) != 1) goto err;
    *pt_len += (size_t)final_len;
    return 0;
err:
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
        if (hp_key_len == 16) {
            ctx = tl_ctx_get(&tl_hp_aes128_ctx);
            if (!ctx) return -1;
            if (!tl_hp_aes128_ok ||
                memcmp(tl_hp_aes128_key, hp_key, 16) != 0) {
                if (EVP_EncryptInit_ex(ctx, cipher, NULL, hp_key, NULL) != 1)
                    return -1;
                memcpy(tl_hp_aes128_key, hp_key, 16);
                tl_hp_aes128_ok = 1;
            }
        } else {
            ctx = tl_ctx_get(&tl_hp_aes256_ctx);
            if (!ctx) return -1;
            if (!tl_hp_aes256_ok ||
                memcmp(tl_hp_aes256_key, hp_key, 32) != 0) {
                if (EVP_EncryptInit_ex(ctx, cipher, NULL, hp_key, NULL) != 1)
                    return -1;
                memcpy(tl_hp_aes256_key, hp_key, 32);
                tl_hp_aes256_ok = 1;
            }
        }
        if (EVP_EncryptUpdate(ctx, buf, &out_len, sample, 16) != 1)
            return -1;
        memcpy(mask, buf, 5);
        return 0;
    } else if (hp == QUIC_HP_CHACHA20) {
        /* RFC 9001 §5.4.4: ChaCha20(hp_key, counter=sample[0..3] LE,
         * nonce=sample[4..15]) over 5 zero bytes. EVP_chacha20 takes a 16-byte
         * IV = little-endian 32-bit counter || 96-bit nonce, i.e. the sample. */
        unsigned char zeros[5] = {0}, out5[5];
        int outl = 0;
        if (hp_key_len != 32) return -1;
        ctx = tl_ctx_get(&tl_hp_chacha_ctx);
        if (!ctx) return -1;
        if (EVP_EncryptInit_ex(ctx, EVP_chacha20(), NULL, hp_key, sample) != 1 ||
            EVP_EncryptUpdate(ctx, out5, &outl, zeros, 5) != 1 || outl != 5)
            return -1;
        memcpy(mask, out5, 5);
        return 0;
    }
    return -1;
}
