# Minnow build
#
#   make          build minnow (mbedTLS backend, vendored static)
#   make TLS_BACKEND=openssl   build against system OpenSSL shared libs
#   make TLS_BACKEND=openssl OPENSSL_PREFIX=/path/to/openssl
#                             build against a non-system OpenSSL (e.g. 4.1.1)
#   make test     run the test suite (needs node + python3 + openssl CLI)
#   make run      build and run with minnow.conf
#   make release  build/strip/smoke-test release variants and bundles
#   make clean

CC      ?= gcc
CFLAGS  ?= -O2 -Wall -Wextra -g0
LDFLAGS ?=
PREFIX  ?= /usr/local

TLS_BACKEND ?= mbedtls
OPENSSL_PREFIX ?=
MBEDTLS_DIR := third-party/mbedTLS
TLS_CFLAGS :=
TLS_DEPS   :=
TLS_ID     := $(TLS_BACKEND)
ifeq ($(TLS_BACKEND),openssl)
# OpenSSL (libssl/libcrypto, dynamically linked). By default the system
# libraries are used; set OPENSSL_PREFIX to link a non-system install with an
# rpath (OpenSSL >= 3.5 adds native ML-KEM/ML-DSA; 4.x adds ECH/QUIC).
TLS_SRC   := src/tls/tls_openssl.c src/tls/quic_tls_openssl.c
ifneq ($(strip $(OPENSSL_PREFIX)),)
TLS_CFLAGS := -I$(OPENSSL_PREFIX)/include
TLS_LIBS  := -L$(OPENSSL_PREFIX)/lib -Wl,-rpath,$(OPENSSL_PREFIX)/lib -lssl -lcrypto
TLS_ID    := openssl:$(OPENSSL_PREFIX)
else
TLS_LIBS  := -lssl -lcrypto
endif
else ifeq ($(TLS_BACKEND),mbedtls)
# Vendored Mbed TLS 3.6.5 (minimal server profile): third-party/mbedTLS
MBEDTLS_A   := $(MBEDTLS_DIR)/libmbed.a
CFLAGS      += -I$(MBEDTLS_DIR)/include
TLS_SRC   := src/tls/tls_mbedtls.c src/tls/quic_tls_mbedtls.c
TLS_LIBS  := $(MBEDTLS_A)
TLS_DEPS  := $(MBEDTLS_A)
else
$(error unknown TLS_BACKEND '$(TLS_BACKEND)' (use mbedtls or openssl))
endif

SRCS    := $(wildcard src/*.c) $(wildcard src/crypto/*.c) $(TLS_SRC)
ASMS    := src/header_end_x86_64.S
OBJS    := $(SRCS:.c=.o) src/header_end_x86_64.o
# Compile all primitives for warning coverage, but link only what the selected
# backend uses: mbedTLS's patched glue calls ML-KEM (+Keccak), OpenSSL uses
# its native ML-KEM/ML-DSA. QUIC builds can link the rest from src/crypto/.
ifeq ($(TLS_BACKEND),mbedtls)
CRYPTO_LINK_OBJS := src/crypto/kem_ml.o src/crypto/keccak.o
else
CRYPTO_LINK_OBJS :=
endif
LINK_OBJS := $(filter-out src/crypto/%,$(OBJS)) $(CRYPTO_LINK_OBJS)
TARGET  := minnow
CONF    := minnow.conf

.PHONY: all clean test test-pq test-dsa test-codecs fuzz fuzz-libfuzzer \
        fuzz-afl analyze test-qa bench perf stability bench-matrix compare release run install FORCE

all: $(TARGET)

# Track the selected backend (and OpenSSL prefix) so switching TLS_BACKEND
# always relinks the binary and rebuilds the TLS object if the headers change.
TLS_STAMP := .tls_backend
$(TLS_STAMP): FORCE
	@printf '%s\n' '$(TLS_ID)' | cmp -s - $@ 2>/dev/null || printf '%s\n' '$(TLS_ID)' > $@
FORCE:

$(TARGET): $(OBJS) $(TLS_DEPS) $(TLS_STAMP)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(LINK_OBJS) $(TLS_LIBS) $(LDFLAGS)

MBEDTLS_PATCHES := $(wildcard $(MBEDTLS_DIR)/patches/*.patch)
$(MBEDTLS_A): $(MBEDTLS_DIR)/Makefile $(MBEDTLS_PATCHES) $(MBEDTLS_DIR)/entropy_alt.c $(wildcard $(MBEDTLS_DIR)/library/*.c $(MBEDTLS_DIR)/library/*.h $(MBEDTLS_DIR)/include/mbedtls/*.h)
	$(MAKE) -C $(MBEDTLS_DIR)

src/%.o: src/%.c $(wildcard src/*.h) $(TLS_STAMP)
	$(CC) $(CFLAGS) -Isrc -c $< -o $@

src/tls/%.o: src/tls/%.c src/tls_api.h src/common.h $(TLS_STAMP)
	$(CC) $(CFLAGS) $(TLS_CFLAGS) -Isrc -c $< -o $@

src/header_end_x86_64.o: src/header_end_x86_64.S
	$(CC) $(CFLAGS) -c $< -o $@

run: $(TARGET)
	./$(TARGET) $(CONF)

test: $(TARGET)
	@sh test/run_tests.sh ./$(TARGET) ./$(CONF)

# Fuzz-lite harness (random + seed-mutated parser stress, ASan/UBSan if available).
test/fuzz_lite: test/fuzz_lite.c src/http.c src/hpack.c src/http2.c src/qpack.c src/http3.c src/quic.c src/quic_recovery.c src/gateway.c src/sha256.c src/util.c src/simd.c src/header_end_x86_64.S $(TLS_SRC) $(MBEDTLS_A)
	$(CC) $(CFLAGS) -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer $(TLS_CFLAGS) -Isrc -Isrc/tls -o $@ test/fuzz_lite.c src/http.c src/hpack.c src/http2.c src/qpack.c src/http3.c src/quic.c src/quic_recovery.c src/gateway.c src/sha256.c src/util.c src/simd.c src/header_end_x86_64.S $(filter src/tls/quic_tls_%.c,$(TLS_SRC)) $(TLS_LIBS) -lpthread

fuzz: test/fuzz_lite
	./test/fuzz_lite

# libFuzzer / AFL++ targets (clang's libFuzzer runtime or AFL++ compiler).
FUZZ_CLANG ?= clang
FUZZ_SRCS := test/fuzz_target.c src/http.c src/hpack.c src/http2.c src/qpack.c \
             src/http3.c src/quic.c src/quic_recovery.c src/gateway.c \
             src/sha256.c src/util.c src/simd.c src/header_end_x86_64.S
FUZZ_SECONDS ?= 10
test/fuzz_target: $(FUZZ_SRCS) src/tls/quic_tls.h $(TLS_SRC) $(MBEDTLS_A)
	$(FUZZ_CLANG) -O1 -g -fsanitize=fuzzer,address,undefined \
		-fno-omit-frame-pointer $(TLS_CFLAGS) -I$(MBEDTLS_DIR)/include -Isrc -Isrc/tls \
		-o $@ $(FUZZ_SRCS) $(filter src/tls/quic_tls_%.c,$(TLS_SRC)) \
		$(TLS_LIBS) -lpthread

fuzz-libfuzzer: test/fuzz_target
	@mkdir -p /tmp/minnow-libfuzzer-corpus
	./test/fuzz_target -max_total_time=$(FUZZ_SECONDS) \
		-print_final_stats=1 -artifact_prefix=/tmp/minnow-libfuzzer-corpus/ \
		/tmp/minnow-libfuzzer-corpus

test/fuzz_target_afl: $(FUZZ_SRCS) src/tls/quic_tls.h
	@if ! command -v afl-clang-fast >/dev/null 2>&1; then \
		echo "AFL++ (afl-clang-fast) not installed; install AFL++ or use make fuzz-libfuzzer"; \
		exit 1; \
	fi
	AFL_USE_ASAN=1 afl-clang-fast -O1 -g -DMF_AFL_DRIVER $(TLS_CFLAGS) -I$(MBEDTLS_DIR)/include \
		-Isrc -Isrc/tls -o $@ $(FUZZ_SRCS) \
		$(filter src/tls/quic_tls_%.c,$(TLS_SRC)) $(TLS_LIBS) -lpthread

fuzz-afl: test/fuzz_target_afl
	@echo "AFL target built: ./test/fuzz_target_afl (run with afl-fuzz -i corpus -o out ./test/fuzz_target_afl)"

analyze:
	@sh test/static_analysis.sh

test-qa:
	@sh test/run_qa.sh ./$(TARGET)

bench:
	@python3 test/bench_probe.py ./$(TARGET)

PERF_ARGS ?= --requests 5000
perf:
	@python3 test/perf_suite.py ./$(TARGET) $(PERF_ARGS)

STABILITY_ARGS ?= --seconds 4
stability:
	@python3 test/stability_probe.py ./$(TARGET) $(STABILITY_ARGS)

MATRIX_ARGS ?= --quick
bench-matrix:
	@python3 test/bench_matrix.py ./$(TARGET) $(MATRIX_ARGS)

compare:
	@python3 test/compare_probe.py ./$(TARGET)

release:
	@bash scripts/build_releases.sh

# Standalone RFC 7541 HPACK + RFC 9113 frame codec unit tests (no TLS needed).
test-codecs: test/test_hpack_h2 test/test_qpack test/test_http3 test/test_deflate test/test_simd test/test_memory test/test_uring test/test_gateway test/test_resolver test/test_quic_recovery test/test_quic test/test_quic_crypto
	./test/test_hpack_h2
	./test/test_qpack
	./test/test_http3
	./test/test_deflate
	./test/test_simd
	./test/test_memory
	./test/test_uring
	./test/test_gateway
	./test/test_resolver
	./test/test_quic_recovery
	./test/test_quic
	./test/test_quic_crypto

test/test_hpack_h2: test/test_hpack_h2.c test/hpack_vectors.h src/hpack.c src/hpack.h src/http2.c src/http2.h src/util.c src/util.h
	$(CC) $(CFLAGS) -Isrc -o $@ test/test_hpack_h2.c src/hpack.c src/http2.c src/util.c

test/test_qpack: test/test_qpack.c src/qpack.c src/qpack.h src/hpack.c src/hpack.h src/util.c src/util.h
	$(CC) $(CFLAGS) -Isrc -o $@ test/test_qpack.c src/qpack.c src/hpack.c src/util.c

test/test_http3: test/test_http3.c src/http3.c src/http3.h src/qpack.c src/qpack.h src/hpack.c src/hpack.h src/util.c src/util.h
	$(CC) $(CFLAGS) -Isrc -o $@ test/test_http3.c src/http3.c src/qpack.c src/hpack.c src/util.c

test/test_deflate: test/test_deflate.c src/deflate.c src/deflate.h src/util.c src/util.h
	$(CC) $(CFLAGS) -Isrc -o $@ test/test_deflate.c src/deflate.c src/util.c

test/test_simd: test/test_simd.c src/http.c src/http.h src/util.c src/simd.c src/simd.h src/header_end_x86_64.S
	$(CC) $(CFLAGS) -Isrc -o $@ test/test_simd.c src/http.c src/util.c src/simd.c src/header_end_x86_64.S

test/test_memory: test/test_memory.c src/slab.c src/slab.h src/pool.c src/pool.h src/util.c src/util.h
	$(CC) $(CFLAGS) -Isrc -o $@ test/test_memory.c src/slab.c src/pool.c src/util.c

test/test_uring: test/test_uring.c src/uring.c src/uring.h
	$(CC) $(CFLAGS) -Isrc -o $@ test/test_uring.c src/uring.c

test/test_gateway: test/test_gateway.c src/gateway.c src/gateway.h src/sha256.c src/sha256.h src/util.c src/util.h src/common.h
	$(CC) $(CFLAGS) -Isrc -o $@ test/test_gateway.c src/gateway.c src/sha256.c src/util.c

test/test_resolver: test/test_resolver.c src/resolver.c src/resolver.h src/common.h
	$(CC) $(CFLAGS) -Isrc -o $@ test/test_resolver.c src/resolver.c

test/test_quic_recovery: test/test_quic_recovery.c src/quic_recovery.c src/quic_recovery.h
	$(CC) $(CFLAGS) -Isrc -o $@ test/test_quic_recovery.c src/quic_recovery.c

test/test_quic: test/test_quic.c src/quic.c src/quic.h src/tls/quic_tls.h $(TLS_SRC) $(MBEDTLS_A)
	$(CC) $(CFLAGS) $(TLS_CFLAGS) -Isrc -Isrc/tls -o $@ test/test_quic.c src/quic.c $(filter src/tls/quic_tls_%.c,$(TLS_SRC)) $(TLS_LIBS) $(LDFLAGS)

test/test_quic_crypto: test/test_quic_crypto.c src/quic.c src/quic.h src/tls/quic_tls.h $(TLS_SRC) $(MBEDTLS_A)
	$(CC) $(CFLAGS) $(TLS_CFLAGS) -Isrc -Isrc/tls -o $@ test/test_quic_crypto.c src/quic.c $(filter src/tls/quic_tls_%.c,$(TLS_SRC)) $(TLS_LIBS) $(LDFLAGS)

# ML-KEM known-answer test against the reduced NIST ACVP vector subset.
test-pq: test/pq/test_pq
	./test/pq/test_pq

test/pq/test_pq: test/pq/test_pq.c test/pq/vectors_mlkem.h \
		src/crypto/kem_ml.c src/crypto/kem_ml.h \
		src/crypto/keccak.c src/crypto/keccak.h
	$(CC) $(CFLAGS) -Isrc/crypto -Itest/pq -o $@ \
		test/pq/test_pq.c src/crypto/kem_ml.c src/crypto/keccak.c

# ML-DSA known-answer test against the reduced NIST ACVP vector subset.
test-dsa: test/pq/test_dsa
	./test/pq/test_dsa

test/pq/test_dsa: test/pq/test_dsa.c test/pq/vectors_mldsa.h \
		src/crypto/dsa_ml.c src/crypto/dsa_ml.h \
		src/crypto/keccak.c src/crypto/keccak.h
	$(CC) $(CFLAGS) -Isrc/crypto -Itest/pq -o $@ \
		test/pq/test_dsa.c src/crypto/dsa_ml.c src/crypto/keccak.c

install: $(TARGET)
	install -d $(DESTDIR)$(PREFIX)/bin
	install -m 755 $(TARGET) $(DESTDIR)$(PREFIX)/bin/$(TARGET)
	install -d $(DESTDIR)$(PREFIX)/etc/$(TARGET)
	install -m 644 $(CONF) $(DESTDIR)$(PREFIX)/etc/$(TARGET)/$(CONF)

clean:
	rm -f $(OBJS) src/tls/tls_mbedtls.o src/tls/tls_openssl.o src/header_end_x86_64.o test/pq/test_pq test/pq/test_dsa test/test_hpack_h2 test/test_qpack test/test_http3 test/test_deflate test/test_quic_recovery test/test_quic test/test_quic_crypto test/fuzz_lite test/fuzz_target test/fuzz_target_afl test/test_memory test/test_uring test/test_simd test/test_gateway $(TARGET) $(TLS_STAMP)
	$(MAKE) -C $(MBEDTLS_DIR) clean