# Vendored Mbed TLS 3.6.5 — minimal server profile

Provenance: <https://github.com/Mbed-TLS/mbedtls> tag `mbedtls-3.6.5`
(2026 LTS line), Apache-2.0 (see `LICENSE`). Only `include/` (with our
trimmed `mbedtls/mbedtls_config.h` and trimmed `psa/crypto_config.h`)
and the `library/*.c` files listed in the local `Makefile` are vendored;
the upstream build system, programs, tests, and docs are not included.
HTML docs: <https://mbed-tls.readthedocs.io>.

## Build

    make            # produces libmbed.a in this directory

The top-level `Makefile` builds this automatically (`make` at repo root)
and links `libmbed.a` into `webserver`. To extend the profile, add the
upstream `.c` file(s) to `library/` and to `LIB_SRCS` in this Makefile
(objs are only pulled by the linker when referenced).

The vendored upstream files stay pristine. `patches/*.patch` are applied at
build time to a staged copy under `objs/src/`; the staged `library/*.c` and
headers are what gets compiled (with `-I../../src`, so the patch can call the
transport-free ML-KEM/Keccak primitives in `../../src/crypto/`). Rebuilding
since the staged copy is generated from `include/` + `library/` + the patches
is deterministic; `make clean` removes `objs/` including the staged tree.

## Profile (deliberately narrow)

- **Server-only** (`MBEDTLS_SSL_CLI_C` off; use openssl/curl as clients).
- **TLS 1.2 + TLS 1.3** (`MBEDTLS_SSL_PROTO_TLS1_2/1_3`, ephemeral + PSK
  resumption modes, `MBEDTLS_SSL_SESSION_TICKETS`), SNI, ALPN, EMS.
- TLS 1.2 key exchange: `ECDHE_ECDSA`, `ECDHE_RSA` only — no static RSA,
  no (EC)DHE-only, no PSK-only, no CBC/CCM suites, no SHA1/MD5.
- Curves: X25519, P-256, P-384 (legacy + `PSA_WANT_ECC_*` trimmed to match).
- Signatures: ECDSA (deterministic, RFC 6979), Ed25519 (via PSA,
  `MBEDTLS_USE_PSA_CRYPTO`), RSA PKCS#1 v1.5 + PSS for certificates.
- Ciphers: AES-128/256-GCM (AES-NI via `MBEDTLS_AESNI_C`),
  ChaCha20-Poly1305; hashes SHA-256/384/512; HKDF; CTR_DRBG.
- Entropy: `entropy_alt.c` implements `mbedtls_hardware_poll` with the
  `getrandom(2)` syscall (`MBEDTLS_ENTROPY_HARDWARE_ALT` +
  `MBEDTLS_NO_PLATFORM_ENTROPY`).
- Off by design: debug/error strings, timing, threading and DTLS; PKCS#8
  encryption (keys must be unencrypted PEM/DER files — convert offline with
  `openssl pkcs8 -topk8 -nocrypt`). FS_IO is kept for certificate loading.

Verified profile separately: TLS 1.2 ECDHE-ECDSA/RSA GCM + TLS 1.3
handshakes succeed against curl; CBC suite and TLS 1.2-when-min-is-1.3 are
rejected.

## Known leftovers

`dhm.o`/`sha3.o`/`asn1write.o` are still pulled by small references from
the SSL/PSA layer; harmless (tens of KB). Upstream Mbed TLS 3.6.5 has no
ML-KEM/ML-DSA. The build-time patch `patches/0001-tls13-mlkem.patch` adds
TLS 1.3 hybrid (RFC 10024) and raw ML-KEM (draft-ietf-tls-mlkem) key shares
to `ssl_tls13_{generic,server,keys}.c`, calling `src/crypto/kem_ml.c`;
ML-DSA authentication is still absent and fails closed at startup on this
backend.

## Certificates, keys, revocation (what is on/off and why)

- Cert loading: `MBEDTLS_X509_CRT_PARSE_C` + `MBEDTLS_PK_PARSE_C` +
  `MBEDTLS_ASN1_PARSE_C` are ON — PEM/DER chains (concatenated PEM bundles
  parse into a chain, presented to clients by `mbedtls_ssl_conf_own_cert`)
  and unencrypted EC/RSA/Ed25519 private keys (`mbedtls_pk_parse_key*`).
- Revocation: CRL **parsing** is ON (`MBEDTLS_X509_CRL_PARSE_C`,
  `mbedtls_x509_crl_parse*`, `mbedtls_x509_crt_verify_with_crl`) so
  configured CRLs are loaded and validated fail-closed. The profile also
  defines `MBEDTLS_SSL_STATUS_REQUEST`, but the webserver's mbedTLS backend
  does not implement server-side OCSP stapling: configuring
  `tls_ocsp_staple` fails closed at startup.
- Off by design: cert/CSR *creation* and DER *writing*
  (`*_WRITE_C`, `X509_CREATE_C` — a server never issues certs), PKCS#7
  (TLS sends cert sequences, not PKCS#7 bundles), PKCS#5/PKCS#12
  (encrypted keys unsupported — convert offline with
  `openssl pkcs8 -topk8 -nocrypt`).
