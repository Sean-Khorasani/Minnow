# Vendored Mbed TLS 3.6.5 (minimal server profile) - builds libmbed.a.
# See README.md in this directory for provenance and the profile summary.
# Upstream sources stay pristine; patches under patches/ are applied at build
# time to a staged copy under objs/src (which is build output / gitignored).
CC      ?= gcc
CFLAGS  ?= -O2 -Wall -Wextra -Iinclude

LIB_SRCS := library/aes.c \
    library/aesni.c \
    library/asn1parse.c \
    library/asn1write.c \
    library/base64.c \
    library/bignum.c \
    library/bignum_core.c \
    library/chacha20.c \
    library/chachapoly.c \
    library/cipher.c \
    library/cipher_wrap.c \
    library/constant_time.c \
    library/ctr_drbg.c \
    library/dhm.c \
    library/ecdh.c \
    library/ecdsa.c \
    library/ecjpake.c \
    library/ecp.c \
    library/ecp_curves.c \
    library/entropy.c \
    library/entropy_poll.c \
    library/error.c \
    library/gcm.c \
    library/hmac_drbg.c \
    library/md.c \
    library/oid.c \
    library/pem.c \
    library/pk.c \
    library/pk_ecc.c \
    library/pk_wrap.c \
    library/pkparse.c \
    library/platform_util.c \
    library/poly1305.c \
    library/psa_crypto.c \
    library/psa_crypto_aead.c \
    library/psa_crypto_cipher.c \
    library/psa_crypto_client.c \
    library/psa_crypto_driver_wrappers_no_static.c \
    library/psa_crypto_ecp.c \
    library/psa_crypto_ffdh.c \
    library/psa_crypto_hash.c \
    library/psa_crypto_mac.c \
    library/psa_crypto_pake.c \
    library/psa_crypto_rsa.c \
    library/psa_crypto_slot_management.c \
    library/psa_crypto_storage.c \
    library/psa_its_file.c \
    library/psa_util.c \
    library/rsa.c \
    library/rsa_alt_helpers.c \
    library/sha256.c \
    library/sha3.c \
    library/sha512.c \
    library/ssl_cache.c \
    library/ssl_ciphersuites.c \
    library/ssl_msg.c \
    library/ssl_ticket.c \
    library/ssl_tls.c \
    library/ssl_tls12_server.c \
    library/ssl_tls13_generic.c \
    library/ssl_tls13_keys.c \
    library/ssl_tls13_server.c \
    library/version_features.c \
    library/x509.c \
    library/x509_crt.c \
    library/x509_crl.c
SRCS := $(LIB_SRCS) entropy_alt.c
STAGE := objs/src
PATCHES := $(sort $(wildcard patches/*.patch))
STAGE_MARK := $(STAGE)/.patched
OBJS := $(foreach f,$(LIB_SRCS),objs/$(notdir $(f:.c=.o))) objs/entropy_alt.o

all: libmbed.a

libmbed.a: $(OBJS)
	ar rcs $@ $^

$(STAGE_MARK): $(PATCHES) $(wildcard library/*.c library/*.h include/mbedtls/*.h include/psa/*.h)
	rm -rf $(STAGE)
	mkdir -p $(STAGE)
	cp -R include library $(STAGE)/
	for p in $(PATCHES); do patch -p1 -s -d $(STAGE) < $$p || exit 1; done
	touch $@

objs/%.o: $(STAGE_MARK) | objs
	$(CC) $(CFLAGS) -I../../src -c $(STAGE)/library/$*.c -o $@

objs/entropy_alt.o: entropy_alt.c $(STAGE_MARK) | objs
	$(CC) $(CFLAGS) -I../../src -c $< -o $@

objs:
	mkdir -p objs

clean:
	rm -rf objs libmbed.a

.PHONY: all clean
