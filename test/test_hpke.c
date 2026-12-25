/* HPKE (RFC 9180) roundtrip tests via OpenSSL >= 4 OSSL_HPKE API, used by
 * test/ech_probe.py alongside the RFC 9849 ECH server probe. */
#include <openssl/hpke.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <stdio.h>
#include <string.h>

static int failures = 0;
static void check(int cond, const char *name) {
    if (cond) printf("HPKE-PASS %s\n", name);
    else { printf("HPKE-FAIL %s\n", name); failures++; }
    fflush(stdout);
}

static int roundtrip(OSSL_HPKE_SUITE suite, const char *label) {
    size_t publen = 128, enclen = 256, ctlen = 512, ptlen = 512, elen = 0, elen2 = 0;
    unsigned char pub[256], enc[256], ct[512], pt[512], info[] = "ech-test";
    unsigned char exp1[32], exp2[32];
    EVP_PKEY *priv = NULL;
    OSSL_HPKE_CTX *s = NULL, *r = NULL;
    const unsigned char msg[] = "hello hpke rfc9180";
    unsigned char ikm[128];
    size_t ikmlen = OSSL_HPKE_get_recommended_ikmelen(suite);
    int ok = 1;
    char name[96];
    if (ikmlen > sizeof(ikm)) ikmlen = sizeof(ikm);
    for (size_t i = 0; i < ikmlen; i++) ikm[i] = (unsigned char)(i + 1);
    if (OSSL_HPKE_suite_check(suite) != 1) return 2; /* unsupported optional */
    if (OSSL_HPKE_keygen(suite, pub, &publen, &priv, ikm, ikmlen,
                         NULL, NULL) != 1) ok = 0;
    s = OSSL_HPKE_CTX_new(OSSL_HPKE_MODE_BASE, suite, OSSL_HPKE_ROLE_SENDER,
                          NULL, NULL);
    r = OSSL_HPKE_CTX_new(OSSL_HPKE_MODE_BASE, suite, OSSL_HPKE_ROLE_RECEIVER,
                          NULL, NULL);
    if (!s || !r || !priv) ok = 0;
    if (ok && OSSL_HPKE_encap(s, enc, &enclen, pub, publen,
                              info, sizeof(info) - 1) != 1) ok = 0;
    if (ok && OSSL_HPKE_decap(r, enc, enclen, priv,
                              info, sizeof(info) - 1) != 1) ok = 0;
    if (ok && OSSL_HPKE_seal(s, ct, &ctlen, (const unsigned char *)"aad", 3,
                             msg, sizeof(msg)) != 1) ok = 0;
    if (ok && OSSL_HPKE_open(r, pt, &ptlen, (const unsigned char *)"aad", 3,
                             ct, ctlen) != 1) ok = 0;
    if (ok && (ptlen != sizeof(msg) || memcmp(pt, msg, sizeof(msg)) != 0))
        ok = 0;
    if (ok) {
        ct[0] ^= 1;
        if (OSSL_HPKE_open(r, pt, &ptlen, (const unsigned char *)"aad", 3,
                           ct, ctlen) == 1) ok = 0;
        ct[0] ^= 1;
    }
    if (ok && OSSL_HPKE_export(s, exp1, sizeof(exp1),
                               (const unsigned char *)"label", 5) != 1) ok = 0;
    if (ok && OSSL_HPKE_export(r, exp2, sizeof(exp2),
                               (const unsigned char *)"label", 5) != 1) ok = 0;
    if (ok && memcmp(exp1, exp2, sizeof(exp1)) != 0) ok = 0;
    /* second message must use advanced sequence/nonce and decrypt cleanly */
    if (ok) {
        unsigned char ct2[512], pt2[512];
        size_t c2 = sizeof(ct2), p2 = sizeof(pt2);
        if (OSSL_HPKE_seal(s, ct2, &c2, NULL, 0, msg, sizeof(msg)) != 1) ok = 0;
        else if (OSSL_HPKE_open(r, pt2, &p2, NULL, 0, ct2, c2) != 1 ||
                 p2 != sizeof(msg) || memcmp(pt2, msg, sizeof(msg)) != 0)
            ok = 0;
    }
    (void)elen; (void)elen2;
    snprintf(name, sizeof(name), "hpke-%s", label);
    check(ok, name);
    OSSL_HPKE_CTX_free(s);
    OSSL_HPKE_CTX_free(r);
    EVP_PKEY_free(priv);
    return ok ? 0 : 1;
}

int main(void) {
    OSSL_HPKE_SUITE s2, x = OSSL_HPKE_SUITE_DEFAULT;
    int ok = 1;
    if (OSSL_HPKE_suite_check(x) != 1) ok = 0;
    if (OSSL_HPKE_str2suite("X25519,hkdf-sha256,aes-128-gcm", &s2) != 1) ok = 0;
    else if (s2.kem_id != OSSL_HPKE_KEM_ID_X25519 ||
             s2.kdf_id != OSSL_HPKE_KDF_ID_HKDF_SHA256 ||
             s2.aead_id != OSSL_HPKE_AEAD_ID_AES_GCM_128) ok = 0;
    if (OSSL_HPKE_str2suite("bogus", &s2) == 1) ok = 0;
    if (OSSL_HPKE_CTX_new(OSSL_HPKE_MODE_BASE, x, OSSL_HPKE_ROLE_SENDER,
                          NULL, NULL) == NULL) ok = 0;
    check(ok, "hpke-suite-api");
    roundtrip(x, "x25519-hkdf256-aes128gcm");
    {
        OSSL_HPKE_SUITE a256 = {
            OSSL_HPKE_KEM_ID_X25519, OSSL_HPKE_KDF_ID_HKDF_SHA256,
            OSSL_HPKE_AEAD_ID_AES_GCM_256 };
        roundtrip(a256, "x25519-hkdf256-aes256gcm");
    }
    {
        OSSL_HPKE_SUITE chacha = {
            OSSL_HPKE_KEM_ID_X25519, OSSL_HPKE_KDF_ID_HKDF_SHA256,
            OSSL_HPKE_AEAD_ID_CHACHA_POLY1305 };
        roundtrip(chacha, "x25519-hkdf256-chacha20poly1305");
    }
    {
        OSSL_HPKE_SUITE p256 = {
            OSSL_HPKE_KEM_ID_P256, OSSL_HPKE_KDF_ID_HKDF_SHA256,
            OSSL_HPKE_AEAD_ID_AES_GCM_128 };
        roundtrip(p256, "p256-hkdf256-aes128gcm");
    }
    if (failures) {
        ERR_print_errors_fp(stderr);
        return 1;
    }
    return 0;
}
