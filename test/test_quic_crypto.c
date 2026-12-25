/* Unit tests for QUIC v1 crypto primitives (RFC 9001).
 *
 * Validates HKDF-Extract/Expand-Label against RFC 9001 Appendix A.1/A.2
 * test vectors, header protection mask against RFC 9001 A.2, and AEAD
 * seal/open round-trips.
 */
#include "quic_tls.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;

static void check(int cond, const char *name) {
    if (cond) {
        printf("UNIT-PASS %s\n", name);
    } else {
        printf("UNIT-FAIL %s\n", name);
        failures++;
    }
}

static void hex2bin(const char *s, unsigned char *out, size_t *n) {
    *n = 0;
    while (*s) {
        if (*s == ' ' || *s == '\n') { s++; continue; }
        sscanf(s, "%2hhx", &out[(*n)++]);
        s += 2;
    }
}

static int bytes_eq(const unsigned char *a, const unsigned char *b, size_t n) {
    return memcmp(a, b, n) == 0;
}

static void test_rfc9001_initial_secrets(void) {
    const char *salt_hex = "38762cf7f55934b34d179ae6a4c80cadccbb7f0a";
    const char *cid_hex = "8394c8f03e515708";
    const char *exp_initial = "7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44";
    const char *exp_cis = "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea";
    const char *exp_ckey = "1f369613dd76d5467730efcbe3b1a22d";
    const char *exp_civ = "fa044b2f42a3fd3b46fb255c";
    const char *exp_chp = "9f50449e04a0e810283a1e9933adedd2";
    const char *exp_sis = "3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b";
    const char *exp_skey = "cf3a5331653c364c88f0f379b6067e37";
    const char *exp_siv = "0ac1493ca1905853b0bba03e";
    const char *exp_shp = "c206b8d9b9f0f37644430b490eeaa314";

    unsigned char salt[20], cid[8], prk[32], secret[32], key[16], iv[12], hp[16], exp[64];
    size_t salt_len = 0, cid_len = 0, prk_len = 32, secret_len = 32, key_len = 16, iv_len = 12, hp_len = 16, elen;
    int ok = 1;

    hex2bin(salt_hex, salt, &salt_len);
    hex2bin(cid_hex, cid, &cid_len);

    if (quic_tls_hkdf_extract(QUIC_HASH_SHA256, cid, cid_len, salt, salt_len, prk, &prk_len) != 0) {
        check(0, "quic-crypto-rfc9001-extract"); return;
    }
    hex2bin(exp_initial, exp, &elen);
    if (!bytes_eq(prk, exp, 32)) { ok = 0; }

    if (quic_tls_hkdf_expand_label(QUIC_HASH_SHA256, prk, prk_len, "client in", NULL, 0, secret, secret_len) != 0) {
        check(0, "quic-crypto-rfc9001-client-in"); return;
    }
    hex2bin(exp_cis, exp, &elen);
    if (!bytes_eq(secret, exp, 32)) { ok = 0; }

    if (quic_tls_hkdf_expand_label(QUIC_HASH_SHA256, secret, secret_len, "quic key", NULL, 0, key, key_len) != 0) {
        check(0, "quic-crypto-rfc9001-client-key"); return;
    }
    hex2bin(exp_ckey, exp, &elen);
    if (!bytes_eq(key, exp, 16)) { ok = 0; }

    if (quic_tls_hkdf_expand_label(QUIC_HASH_SHA256, secret, secret_len, "quic iv", NULL, 0, iv, iv_len) != 0) {
        check(0, "quic-crypto-rfc9001-client-iv"); return;
    }
    hex2bin(exp_civ, exp, &elen);
    if (!bytes_eq(iv, exp, 12)) { ok = 0; }

    if (quic_tls_hkdf_expand_label(QUIC_HASH_SHA256, secret, secret_len, "quic hp", NULL, 0, hp, hp_len) != 0) {
        check(0, "quic-crypto-rfc9001-client-hp"); return;
    }
    hex2bin(exp_chp, exp, &elen);
    if (!bytes_eq(hp, exp, 16)) { ok = 0; }

    unsigned char ssecret[32], skey[16], siv[12], shp[16];
    if (quic_tls_hkdf_expand_label(QUIC_HASH_SHA256, prk, prk_len, "server in", NULL, 0, ssecret, 32) != 0) {
        check(0, "quic-crypto-rfc9001-server-in"); return;
    }
    hex2bin(exp_sis, exp, &elen);
    if (!bytes_eq(ssecret, exp, 32)) { ok = 0; }

    if (quic_tls_hkdf_expand_label(QUIC_HASH_SHA256, ssecret, 32, "quic key", NULL, 0, skey, 16) != 0) {
        check(0, "quic-crypto-rfc9001-server-key"); return;
    }
    hex2bin(exp_skey, exp, &elen);
    if (!bytes_eq(skey, exp, 16)) { ok = 0; }

    if (quic_tls_hkdf_expand_label(QUIC_HASH_SHA256, ssecret, 32, "quic iv", NULL, 0, siv, 12) != 0) {
        check(0, "quic-crypto-rfc9001-server-iv"); return;
    }
    hex2bin(exp_siv, exp, &elen);
    if (!bytes_eq(siv, exp, 12)) { ok = 0; }

    if (quic_tls_hkdf_expand_label(QUIC_HASH_SHA256, ssecret, 32, "quic hp", NULL, 0, shp, 16) != 0) {
        check(0, "quic-crypto-rfc9001-server-hp"); return;
    }
    hex2bin(exp_shp, exp, &elen);
    if (!bytes_eq(shp, exp, 16)) { ok = 0; }

    check(ok, "quic-crypto-rfc9001-initial-secrets");
}

static void test_rfc9001_header_protection(void) {
    unsigned char hp[16], sample[16], mask[5];
    size_t hp_len = 16, sample_len = 16, mask_len = 5;
    int i;
    const char *hp_hex = "9f50449e04a0e810283a1e9933adedd2";
    const char *sample_hex = "d1b1c98dd7689fb8ec11d242b123dc9b";
    
    for (i = 0; i < 16; i++) sscanf(hp_hex + i*2, "%2hhx", &hp[i]);
    for (i = 0; i < 16; i++) sscanf(sample_hex + i*2, "%2hhx", &sample[i]);
    
    if (quic_tls_hp_mask(QUIC_HP_AES, hp, hp_len, sample, sample_len, mask, mask_len) != 0) {
        check(0, "quic-crypto-rfc9001-hp-mask"); return;
    }
    check(memcmp(mask, "\x43\x7b\x9a\xec\x36", 5) == 0, "quic-crypto-rfc9001-hp-mask");
}

static void test_aead_roundtrip(void) {
    unsigned char key[16] = {0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,
                             0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,0x10};
    unsigned char iv[12] = {0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,
                            0x19,0x1a,0x1b,0x1c};
    unsigned char aad[] = "test aad";
    unsigned char pt[] = "hello quic";
    unsigned char ct[64], dec[64];
    size_t ct_len = 0, dec_len = 0;
    int ok = 1;
    
    if (quic_tls_aead_seal(QUIC_AEAD_AES128GCM, key, 16, iv, 12, aad, 8, pt, 10, ct, &ct_len) != 0) {
        check(0, "quic-crypto-aead-seal"); return;
    }
    if (ct_len != 10 + 16) { ok = 0; }
    if (quic_tls_aead_open(QUIC_AEAD_AES128GCM, key, 16, iv, 12, aad, 8, ct, ct_len, dec, &dec_len) != 0) {
        check(0, "quic-crypto-aead-open"); return;
    }
    if (dec_len != 10 || memcmp(dec, pt, 10) != 0) { ok = 0; }
    
    ct[0] ^= 0x01;
    if (quic_tls_aead_open(QUIC_AEAD_AES128GCM, key, 16, iv, 12, aad, 8, ct, ct_len, dec, &dec_len) == 0) {
        ok = 0;
    }
    
    check(ok, "quic-crypto-aead-roundtrip");
}

int main(void) {
    test_rfc9001_initial_secrets();
    test_rfc9001_header_protection();
    test_aead_roundtrip();
    if (failures) {
        fprintf(stderr, "%d QUIC crypto test(s) failed\n", failures);
        return 1;
    }
    return 0;
}