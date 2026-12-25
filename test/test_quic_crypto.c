/* Unit tests for QUIC v1 crypto primitives (RFC 9001).
 *
 * Validates HKDF-Extract/Expand-Label against RFC 9001 Appendix A.1/A.2
 * test vectors, header protection mask against RFC 9001 A.2, AEAD
 * seal/open round-trips, and RFC 9001 Initial key derivation.
 */
#include "quic.h"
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

/* RFC 9001 Appendix A.1: Initial secrets */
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

/* RFC 9001 Appendix A.2: Header protection */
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

/* AEAD round-trip */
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

/* RFC 9001 Initial key derivation via quic.c */
static void test_quic_derive_initial_keys(void) {
    const uint8_t dcid[] = {0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08};
    QuicInitialKeys keys;
    int ok = 1;
    
    if (quic_derive_initial_keys(dcid, 8, &keys) != 0) {
        check(0, "quic-derive-initial-keys"); return;
    }
    
    /* Verify client key matches RFC 9001 A.1 */
    const unsigned char exp_ckey[] = {0x1f,0x36,0x96,0x13,0xdd,0x76,0xd5,0x46,0x77,0x30,0xef,0xcb,0xe3,0xb1,0xa2,0x2d};
    const unsigned char exp_civ[] = {0xfa,0x04,0x4b,0x2f,0x42,0xa3,0xfd,0x3b,0x46,0xfb,0x25,0x5c};
    const unsigned char exp_chp[] = {0x9f,0x50,0x44,0x9e,0x04,0xa0,0xe8,0x10,0x28,0x3a,0x1e,0x99,0x33,0xad,0xed,0xd2};
    const unsigned char exp_skey[] = {0xcf,0x3a,0x53,0x31,0x65,0x3c,0x36,0x4c,0x88,0xf0,0xf3,0x79,0xb6,0x06,0x7e,0x37};
    const unsigned char exp_siv[] = {0x0a,0xc1,0x49,0x3c,0xa1,0x90,0x58,0x53,0xb0,0xbb,0xa0,0x3e};
    const unsigned char exp_shp[] = {0xc2,0x06,0xb8,0xd9,0xb9,0xf0,0xf3,0x76,0x44,0x43,0x0b,0x49,0x0e,0xea,0xa3,0x14};
    
    if (memcmp(keys.client.key, exp_ckey, 16) != 0) ok = 0;
    if (memcmp(keys.client.iv, exp_civ, 12) != 0) ok = 0;
    if (memcmp(keys.client.hp, exp_chp, 16) != 0) ok = 0;
    if (memcmp(keys.server.key, exp_skey, 16) != 0) ok = 0;
    if (memcmp(keys.server.iv, exp_siv, 12) != 0) ok = 0;
    if (memcmp(keys.server.hp, exp_shp, 16) != 0) ok = 0;
    
    check(ok, "quic-derive-initial-keys-rfc9001");
}


/* RFC 9001 Appendix A.4: Retry integrity tag (AES-128-GCM with fixed
 * key/nonce over ODCID || Retry packet without tag). */
static void test_rfc9001_retry_tag(void) {
    static const uint8_t retry_no_tag[] = {
        0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08,
        0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5,
        't', 'o', 'k', 'e', 'n'
    };
    static const uint8_t odcid[8] = {0x83,0x94,0xc8,0xf0,0x3e,0x51,0x57,0x08};
    static const uint8_t key[16] = {
        0xbe,0x0c,0x69,0x0b,0x9f,0x66,0x57,0x5a,
        0x1d,0x76,0x6b,0x54,0xe3,0x68,0xc8,0x4e
    };
    static const uint8_t nonce[12] = {
        0x46,0x15,0x99,0xd3,0x5d,0x63,0x2b,0xf2,0x23,0x98,0x25,0xbb
    };
    static const uint8_t exp_tag[16] = {
        0x04,0xa2,0x65,0xba,0x2e,0xff,0x4d,0x82,0x90,0x58,0xfb,0x3f,0x0f,0x24,0x96,0xba
    };
    uint8_t pseudo[64], out[32];
    size_t plen = 0, olen = 0;
    int ok = 1;

    pseudo[plen++] = (uint8_t)sizeof(odcid);
    memcpy(pseudo + plen, odcid, sizeof(odcid)); plen += sizeof(odcid);
    memcpy(pseudo + plen, retry_no_tag, sizeof(retry_no_tag));
    plen += sizeof(retry_no_tag);
    if (quic_tls_aead_seal(QUIC_AEAD_AES128GCM, key, sizeof(key), nonce, sizeof(nonce),
                           pseudo, plen, (const uint8_t *)"", 0, out, &olen) != 0)
        ok = 0;
    if (olen != 16 || memcmp(out, exp_tag, 16) != 0) ok = 0;
    check(ok, "quic-crypto-rfc9001-retry-tag");
}


static size_t unhex(const char *hex, uint8_t *out, size_t cap) {
    size_t n = 0;
    while (*hex && n < cap) {
        while (*hex == ' ' || *hex == '\n') hex++;
        if (!*hex) break;
        if (!sscanf(hex, "%2hhx", &out[n])) break;
        n++;
        hex += 2;
    }
    return n;
}

/* RFC 9001 A.5 key derivation + ChaCha20 header protection mask. */
static void test_packet_keys_and_chacha_hp(void) {
    static const char *secret_hex =
        "9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b";
    static const char *key_hex =
        "c6d98ff3441c3fe1b2182094f69caa2ed4b716b65488960a7a984979fb23e1c8";
    static const char *iv_hex = "e0459b3474bdd0e44a41c144";
    static const char *hp_hex =
        "25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4";
    static const char *sample_hex = "5e5cd55c41f69080575d7999c25a5bfb";
    uint8_t secret[32], exp_key[32], exp_iv[12], exp_hp[32];
    uint8_t sample[16], mask[5];
    QuicPacketKeys k;
    int ok = 1;

    unhex(secret_hex, secret, sizeof(secret));
    unhex(key_hex, exp_key, 32);
    unhex(iv_hex, exp_iv, 12);
    unhex(hp_hex, exp_hp, 32);
    unhex(sample_hex, sample, 16);

    if (quic_derive_packet_keys(QUIC_HASH_SHA256, QUIC_AEAD_CHACHA20POLY1305,
                                secret, 32, &k) != 0) ok = 0;
    if (k.aead != QUIC_AEAD_CHACHA20POLY1305 || k.hp != QUIC_HP_CHACHA20 ||
        k.key_len != 32 || k.hp_key_len != 32) ok = 0;
    if (memcmp(k.key, exp_key, 32) != 0) ok = 0;
    if (memcmp(k.iv, exp_iv, 12) != 0) ok = 0;
    if (memcmp(k.hp_key, exp_hp, 32) != 0) ok = 0;
    if (quic_tls_hp_mask(QUIC_HP_CHACHA20, exp_hp, 32, sample, 16, mask, 5) != 0)
        ok = 0;
    if (memcmp(mask, "\xae\xfe\xfe\x7d\x03", 5) != 0) ok = 0;
    check(ok, "quic-crypto-packet-keys-chacha-hp");
}

/* RFC 9001 A.5: ChaCha20-Poly1305 short header packet (empty DCID). */
static void test_rfc9001_chacha_short_packet(void) {
    static const char *secret_hex =
        "9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b";
    static const char *hdr_hex = "4200bff4";
    static const char *exp_hex =
        "4cfe4189655e5cd55c41f69080575d7999c25a5bfb";
    uint8_t secret[32], header[8], payload[1] = {0x01}, out[64];
    uint8_t exp[64], buf[64], pt[16];
    size_t hlen, elen, outlen = 0, ptlen = 0, hdr_out = 0;
    uint64_t pn = 0;
    QuicPacketKeys k;
    int ok = 1;

    unhex(secret_hex, secret, sizeof(secret));
    hlen = unhex(hdr_hex, header, sizeof(header));
    elen = unhex(exp_hex, exp, sizeof(exp));
    if (hlen != 4 || elen != 21) ok = 0;
    if (quic_derive_packet_keys(QUIC_HASH_SHA256, QUIC_AEAD_CHACHA20POLY1305,
                                secret, 32, &k) != 0) ok = 0;
    if (quic_packet_protect(&k, 0, 654360564ull, 3, header, hlen, 1,
                            payload, 1, out, sizeof(out), &outlen) != 0)
        ok = 0;
    if (outlen != 21 || memcmp(out, exp, 21) != 0) ok = 0;

    /* Unprotect from a mutable copy: recover pn + protected header + payload */
    memcpy(buf, out, 21);
    if (quic_packet_unprotect(&k, 0, 654360563ull, buf, 21, 1, pt, sizeof(pt),
                              &ptlen, &pn, &hdr_out) != 0) ok = 0;
    if (pn != 654360564ull || ptlen != 1 || pt[0] != 0x01 || hdr_out != 4) ok = 0;
    if (memcmp(buf, header, 4) != 0) ok = 0;
    check(ok, "quic-crypto-rfc9001-chacha-short-packet");
}

/* RFC 9001 A.3: server Initial packet (AES-128-GCM, exact protected bytes). */
static void test_rfc9001_server_initial_packet(void) {
    static const char *key_hex = "cf3a5331653c364c88f0f379b6067e37";
    static const char *iv_hex = "0ac1493ca1905853b0bba03e";
    static const char *hp_hex = "c206b8d9b9f0f37644430b490eeaa314";
    static const char *hdr_hex = "c1000000010008f067a5502a4262b50040750001";
    static const char *payload_hex =
        "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf739"
        "88cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c94"
        "0d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00"
        "020304";
    static const char *exp_hex =
        "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a"
        "5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3"
        "dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84"
        "022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc4"
        "2158407dd074ee";
    uint8_t header[32], payload[256], exp[512];
    uint8_t out[512], buf[512], pt[512];
    size_t hlen, plen, elen, outlen = 0, ptlen = 0, hdr_out = 0;
    uint64_t pn = 0;
    QuicPacketKeys k;
    int ok = 1;

    unhex(key_hex, k.key, 32);
    unhex(iv_hex, k.iv, 12);
    unhex(hp_hex, k.hp_key, 32);
    k.aead = QUIC_AEAD_AES128GCM;
    k.hp = QUIC_HP_AES;
    k.key_len = 16;
    k.hp_key_len = 16;

    hlen = unhex(hdr_hex, header, sizeof(header));
    plen = unhex(payload_hex, payload, sizeof(payload));
    elen = unhex(exp_hex, exp, sizeof(exp));
    if (hlen != 20 || plen != 99 || elen != 135) ok = 0;

    if (quic_packet_protect(&k, 1, 1, 2, header, hlen, 18,
                            payload, plen, out, sizeof(out), &outlen) != 0)
        ok = 0;
    if (outlen != elen || memcmp(out, exp, elen) != 0) ok = 0;

    memcpy(buf, out, outlen);
    if (quic_packet_unprotect(&k, 1, 0, buf, outlen, 18, pt, sizeof(pt),
                              &ptlen, &pn, &hdr_out) != 0) ok = 0;
    if (pn != 1 || ptlen != plen || memcmp(pt, payload, plen) != 0) ok = 0;
    if (hdr_out != hlen || memcmp(buf, header, hlen) != 0) ok = 0;
    check(ok, "quic-crypto-rfc9001-server-initial-packet");
}

/* AES-256-GCM / SHA-384 key derivation + long header roundtrip. */
static void test_aes256_sha384_roundtrip(void) {
    uint8_t secret[48], header[20], payload[20], out[128], buf[128], pt[64];
    size_t outlen = 0, ptlen = 0, hdr_out = 0, i;
    uint64_t pn = 0;
    QuicPacketKeys k;
    int ok = 1;

    for (i = 0; i < sizeof(secret); i++) secret[i] = (uint8_t)(i * 7 + 3);
    memset(header, 0, sizeof(header));
    header[0] = 0xe1; /* long Handshake, pn_len 2 */
    header[1] = 0; header[2] = 0; header[3] = 0; header[4] = 1;
    header[18] = 0x12; header[19] = 0x34; /* pn bytes at pn_offset=18 */
    for (i = 0; i < sizeof(payload); i++) payload[i] = (uint8_t)(i + 1);

    if (quic_derive_packet_keys(QUIC_HASH_SHA384, QUIC_AEAD_AES256GCM,
                                secret, sizeof(secret), &k) != 0) ok = 0;
    if (k.key_len != 32 || k.hp_key_len != 32 || k.hp != QUIC_HP_AES) ok = 0;
    if (quic_packet_protect(&k, 1, 0x1234, 2, header, sizeof(header), 18,
                            payload, sizeof(payload),
                            out, sizeof(out), &outlen) != 0) ok = 0;
    if (outlen != sizeof(header) + sizeof(payload) + 16) ok = 0;
    if (memcmp(out, header, sizeof(header)) == 0) ok = 0; /* protected */
    memcpy(buf, out, outlen);
    if (quic_packet_unprotect(&k, 1, 0, buf, outlen, 18, pt, sizeof(pt),
                              &ptlen, &pn, &hdr_out) != 0) ok = 0;
    if (pn != 0x1234 || ptlen != sizeof(payload) ||
        memcmp(pt, payload, sizeof(payload)) != 0) ok = 0;
    if (memcmp(buf, header, sizeof(header)) != 0) ok = 0;
    check(ok, "quic-crypto-aes256-sha384-roundtrip");
}


/* RFC 9001 §6.1 key update: next secret via HKDF-Expand-Label("quic ku"),
 * updated key/IV, header protection key preserved, packet round-trip. */
static void test_key_update_derivation(void) {
    uint8_t secret[32], next[48], expect[48];
    QuicPacketKeys k0, k1, ref;
    uint8_t hdr[3] = { 0x45, 0x00, 0x07 }; /* short hdr, key phase 1, pn_len 2 */
    uint8_t payload[24], packet[128], plain[128], copy[128];
    size_t outlen = 0, ptlen = 0, hlen = 0, i;
    uint64_t pn = 0;
    int ok = 1;

    for (i = 0; i < sizeof(secret); i++) secret[i] = (uint8_t)(i * 13 + 5);
    for (i = 0; i < sizeof(payload); i++) payload[i] = (uint8_t)(i + 1);
    if (quic_derive_packet_keys(QUIC_HASH_SHA256, QUIC_AEAD_AES128GCM,
                                secret, sizeof(secret), &k0) != 0) ok = 0;
    k1 = k0;
    if (quic_update_packet_keys(QUIC_HASH_SHA256, QUIC_AEAD_AES128GCM,
                                secret, sizeof(secret), next, &k1) != 0)
        ok = 0;
    if (quic_tls_hkdf_expand_label(QUIC_HASH_SHA256, secret, sizeof(secret),
                                   "quic ku", NULL, 0, expect, 32) != 0)
        ok = 0;
    if (memcmp(next, expect, 32) != 0) ok = 0;
    if (memcmp(k0.key, k1.key, 16) == 0 || memcmp(k0.iv, k1.iv, 12) == 0)
        ok = 0;
    if (k1.aead != k0.aead || k1.hp != k0.hp ||
        k1.hp_key_len != k0.hp_key_len ||
        memcmp(k1.hp_key, k0.hp_key, k0.hp_key_len) != 0) ok = 0;
    if (quic_derive_packet_keys(QUIC_HASH_SHA256, QUIC_AEAD_AES128GCM,
                                next, 32, &ref) != 0) ok = 0;
    if (memcmp(ref.key, k1.key, 16) != 0 || memcmp(ref.iv, k1.iv, 12) != 0)
        ok = 0;
    if (quic_packet_protect(&k1, 0, 7, 2, hdr, sizeof(hdr), 1,
                            payload, sizeof(payload), packet, sizeof(packet),
                            &outlen) != 0) ok = 0;
    memcpy(copy, packet, outlen);
    if (quic_packet_unprotect(&k1, 0, 0, copy, outlen, 1, plain, sizeof(plain),
                              &ptlen, &pn, &hlen) != 0) ok = 0;
    if (pn != 7 || ptlen != sizeof(payload) || hlen != sizeof(hdr) ||
        memcmp(plain, payload, sizeof(payload)) != 0) ok = 0;
    /* SHA-384/AES-256-GCM update produces a 48-byte secret and preserves HP. */
    {
        uint8_t s48[48], n48[48];
        QuicPacketKeys q0, q1;
        for (i = 0; i < sizeof(s48); i++) s48[i] = (uint8_t)(i * 3 + 1);
        if (quic_derive_packet_keys(QUIC_HASH_SHA384, QUIC_AEAD_AES256GCM,
                                    s48, sizeof(s48), &q0) != 0) ok = 0;
        q1 = q0;
        if (quic_update_packet_keys(QUIC_HASH_SHA384, QUIC_AEAD_AES256GCM,
                                    s48, sizeof(s48), n48, &q1) != 0)
            ok = 0;
        if (q1.key_len != 32 || memcmp(q0.key, q1.key, 32) == 0 ||
            memcmp(q0.hp_key, q1.hp_key, q0.hp_key_len) != 0) ok = 0;
    }
    check(ok, "quic-crypto-key-update");
}

int main(void) {
    test_rfc9001_initial_secrets();
    test_rfc9001_header_protection();
    test_aead_roundtrip();
    test_rfc9001_retry_tag();
    test_packet_keys_and_chacha_hp();
    test_rfc9001_chacha_short_packet();
    test_rfc9001_server_initial_packet();
    test_aes256_sha384_roundtrip();
    test_quic_derive_initial_keys();
    test_key_update_derivation();
    if (failures) {
        fprintf(stderr, "%d QUIC crypto test(s) failed\n", failures);
        return 1;
    }
    return 0;
}
