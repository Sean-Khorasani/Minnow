# tls_pq_demo — HTTP→HTTPS redirect + classical & post-quantum TLS on `:8094`/`:8444`

One Minnow process (`workers 2`) serves a plaintext HTTP redirect listener on
`127.0.0.1:8094` and an HTTPS SNI listener on `127.0.0.1:8444`:

```
HTTP  :8094  --301-->  https://127.0.0.1:8444
HTTPS :8444 (one tls_listen socket, SNI-selected certificates)
```

| SNI host | Certificate | Minimum TLS | Config |
|---|---|---|---|
| `ecdsa.local` (default in `webserver.conf`) | ECDSA P-256 | 1.2 | both |
| `ec384.local` | ECDSA P-384 | 1.3 | both |
| `rsa.local` | RSA-2048 | 1.2 | both |
| `rsa3072.local` | RSA-3072 | 1.3 | both; per-site JSON logging |
| `mldsa44.local` (default in `webserver-pq.conf`, plus SNI `localhost`) | ECDSA P-256 + ML-DSA-44 dual cert | 1.2 | `webserver-pq.conf` |
| `mldsa65.local` | ECDSA P-384 + ML-DSA-65 dual cert | 1.2 | `webserver-pq.conf` |
| `mldsa87.local` | RSA-3072 + ML-DSA-87 dual cert | 1.2 | `webserver-pq.conf` |

`localhost` is also an SNI alias of `ecdsa.local` in `webserver.conf` and
of `mldsa44.local` in `webserver-pq.conf`. In `webserver-pq.conf`,
`mldsa44.local` is `default_server`, so a browser URL with an IP and no SNI
(`https://127.0.0.1:8444/`) hits the ML-DSA-44 dual-certificate vhost rather
than the pure-ECDSA `ecdsa.local` vhost.

TLS 1.3 key exchange includes the RFC 10024 hybrids (`X25519MLKEM768`
preferred, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`), draft raw ML-KEM
groups (`MLKEM768`, `MLKEM512`, `MLKEM1024`) and the classical groups on
capable backends (vendored mbedTLS for ML-KEM; OpenSSL ≥ 3.5 for both
ML-KEM and ML-DSA dual-certificate authentication). Sites with
`tls_min_version 1.3` complete no HTTP request over TLS 1.2; `tls_min_version
1.2` sites accept both.

`gen-certs.sh` generates all self-signed certificates/keys into `certs/`
(git-ignored) on first run; `start.sh` calls it automatically. ML-DSA
material requires an OpenSSL ≥ 3.5 CLI (`PQ_OPENSSL` overrides the search;
`$HOME/.local/bin/openssl` is tried automatically) and a webserver built with
`TLS_BACKEND=openssl` against an OpenSSL ≥ 3.5 prefix.

## Run

From the repository root (after `make`, or let the script build):

```sh
# classical config: works with the default mbedTLS build or OpenSSL
sh examples/tls_pq_demo/start.sh

# PQ dual-certificate config: needs an OpenSSL >= 3.5 build
make clean && make TLS_BACKEND=openssl OPENSSL_PREFIX=$HOME/.local/openssl-4.1.1
sh examples/tls_pq_demo/start.sh pq
```

The script frees ports 8094/8444, starts the server detached with
`setsid nohup`, waits until HTTPS answers, and prints the commands below.
Logs go to `/tmp/minnow/tls_pq_demo.log`; the admin socket is
`/tmp/minnow-tls-pq-admin.sock`. Stop with:

```sh
fuser -k 8094/tcp 8444/tcp
```

## Check the redirect and SNI matrix

```sh
# HTTP -> HTTPS redirect
curl -s -D - -o /dev/null http://127.0.0.1:8094/
# HTTP/1.1 301 Moved Permanently
# Location: https://127.0.0.1:8444

# HTTPS page per SNI vhost (self-signed -> -k or --cacert certs/<name>.crt)
for h in ecdsa ec384 rsa rsa3072; do
  printf '%s -> ' "$h.local"
  curl -s --cacert examples/tls_pq_demo/certs/$h.crt \
       --resolve "$h.local:8444:127.0.0.1" "https://$h.local:8444/" |
       grep -o '<title>[^<]*'
done
```

With `webserver-pq.conf` (`sh examples/tls_pq_demo/start.sh pq`) the same
works for `mldsa44.local`, `mldsa65.local` and `mldsa87.local`.

Inspect the presented certificate and negotiated group directly. Use an
OpenSSL >= 3.5 CLI for the PQ `-groups`/`-sigalgs` examples. With a user-local
prefix such as `$HOME/.local/openssl-4.1.1`, set `LD_LIBRARY_PATH` to its
`lib/` directory (and `OPENSSL_CONF=/dev/null` for relocatable builds), or
use `$HOME/.local/bin/openssl` when that wrapper exists. Below `OSSL` is the
client binary:

```sh
export LD_LIBRARY_PATH="$HOME/.local/openssl-4.1.1/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export OPENSSL_CONF=/dev/null
OSSL="$HOME/.local/openssl-4.1.1/bin/openssl"

# ecdsa.local presents ECDSA P-256
"$OSSL" s_client -connect 127.0.0.1:8444 -servername ecdsa.local -tls1_3 \
    </dev/null | "$OSSL" x509 -noout -subject -text | grep -E 'Public Key Algorithm|ASN1 OID'

# ML-DSA dual-certificate selection (OpenSSL >= 3.5 build + pq config):
# -sigalgs mldsa44 picks the ML-DSA-44 certificate
"$OSSL" s_client -connect 127.0.0.1:8444 -servername mldsa44.local -tls1_3 \
    -sigalgs mldsa44 </dev/null | grep -E 'Peer signature type|New, TLS'
# -sigalgs ecdsa_secp256r1_sha256 falls back to the classical ECDSA cert
"$OSSL" s_client -connect 127.0.0.1:8444 -servername mldsa44.local -tls1_3 \
    -sigalgs ecdsa_secp256r1_sha256 </dev/null | grep -E 'Peer signature type|New, TLS'

# hybrid/raw ML-KEM key-exchange groups
"$OSSL" s_client -connect 127.0.0.1:8444 -servername ecdsa.local -tls1_3 \
    -groups X25519MLKEM768 </dev/null | grep 'Negotiated TLS1.3 group'
"$OSSL" s_client -connect 127.0.0.1:8444 -servername ecdsa.local -tls1_3 \
    -groups MLKEM768 </dev/null | grep 'Negotiated TLS1.3 group'

# per-site TLS 1.2 floor: ec384.local refuses HTTP over TLS 1.2,
# ecdsa.local still serves it
curl -skf --tls-max 1.2 --resolve ec384.local:8444:127.0.0.1 \
    https://ec384.local:8444/ || echo 'ec384.local rejects TLS 1.2'
curl -skf --tls-max 1.2 --resolve ecdsa.local:8444:127.0.0.1 \
    https://ecdsa.local:8444/ | grep -o '<title>[^<]*'
```

Or run the automated probe (curl + OpenSSL CLI; uses an OpenSSL ≥ 3.5 CLI
for the ML-KEM/ML-DSA checks when available):

```sh
sh examples/tls_pq_demo/probe.sh             # classical config
sh examples/tls_pq_demo/probe.sh pq          # + ML-DSA dual certs & all groups
```

## Logging: config and runtime

Both configs set `log_level info` and `log_format common` globally.
`rsa3072.local` overrides `log_format json` per site, so requests to it emit
one JSON object per line while other vhosts emit `common` request lines
(client IP, local timestamp, request, status, bytes, actual
`Referer`/`User-Agent`, trailing `req_id=`, no `-` placeholder columns):

    127.0.0.1 [24/Dec/2026:13:09:12 -0700] "GET /favicon.ico HTTP/1.1" 404 9 "https://127.0.0.1:8444/" "Mozilla/5.0 ..." req_id=00066366c6c86ec7

Absent headers (e.g. no `Referer` on a direct address-bar visit) are `""`,
not `"-"`:

    127.0.0.1 [24/Dec/2026:13:09:12 -0700] "GET / HTTP/1.1" 200 1639 "" "Mozilla/5.0 ..." req_id=00066366c6c86e

```sh
tail -f /tmp/minnow/tls_pq_demo.log
```

Change logging in the config by editing `log_level`/`log_format` globally or
inside a `server { }` block and restarting (or reload the same config with
the runtime CLI). **Always target this demo's admin socket**: it uses
`admin_listen /tmp/minnow-tls-pq-admin.sock`, not the default
`/tmp/mfws-admin-<uid>.sock`. Running `./webserver log_level debug` without
`--admin` or `MFWS_ADMIN` can fail with `Connection refused` on a stale
default socket file:

```sh
./webserver --admin /tmp/minnow-tls-pq-admin.sock status rsa3072.local | grep -E 'log_|root='
```

Runtime logging changes are shared across both workers through the control
block and override per-site config for request logs until the server is
restarted:

```sh
./webserver --admin /tmp/minnow-tls-pq-admin.sock log_level          # current runtime level
./webserver --admin /tmp/minnow-tls-pq-admin.sock log_level debug    # enable verbose request logging
./webserver --admin /tmp/minnow-tls-pq-admin.sock log_level silent   # silence request logs
./webserver --admin /tmp/minnow-tls-pq-admin.sock log_level info     # restore info request logs
./webserver --admin /tmp/minnow-tls-pq-admin.sock log_format         # current runtime format
./webserver --admin /tmp/minnow-tls-pq-admin.sock log_format json    # all vhosts log JSON
./webserver --admin /tmp/minnow-tls-pq-admin.sock log_format common  # all vhosts log common format
./webserver --admin /tmp/minnow-tls-pq-admin.sock ping               # PONG

# Equivalent via environment (must be exported or set on the same command):
export MFWS_ADMIN=/tmp/minnow-tls-pq-admin.sock
./webserver log_level debug
```

Reloading a changed config applies per-site `log_level`/`log_format`, root
and redirect changes immediately without dropping traffic (global
workers/max_connections/admin, listener set, cache/timing and TLS policy
must stay unchanged):

```sh
./webserver --admin /tmp/minnow-tls-pq-admin.sock reload "$PWD/examples/tls_pq_demo/webserver-pq.conf"   # PQ config
# (in classical mode reload webserver.conf instead; site count/listeners must match)
```

## Viewing an ML-DSA certificate in a browser

`start.sh pq` enables ML-DSA key/certificate support on the server and puts
`mldsa44.local` on `default_server` (also aliased to `localhost`). Seeing an
ML-DSA certificate in a browser additionally requires the browser to offer
ML-DSA in its TLS `signature_algorithms` extension:

- **Dual certificates negotiate by client capability.** A client that does
  not advertise `mldsa44`/`mldsa65`/`mldsa87` receives the classical
  fallback certificate (ECDSA P-256, ECDSA P-384, or RSA-3072) on purpose.
  Its TLS 1.3 key exchange can still be post-quantum (`X25519MLKEM768` or
  another ML-KEM group); check **Key exchange / group** in the browser's
  security details separately from the **certificate public key**.
- **Firefox 162 release:** ships with `security.tls.enable_mldsa` set to
  `false` (ML-DSA in TLS was enabled by default in Firefox 162 **Nightly**
  only, and on all channels starting with Firefox 164). To enable it on
  Firefox 162+:
  1. Open `about:config` and accept the warning.
  2. Search for `security.tls.enable_mldsa` and toggle it to `true`.
  3. Fully quit and restart Firefox (not just reload the tab).
  4. Open `https://localhost:8444/` or `https://127.0.0.1:8444/` in a new
     private window, bypass the self-signed warning, and inspect the
     certificate: subject `CN=mldsa44.local`, public key algorithm
     `ML-DSA-44`. (`localhost` is in the SAN list.)
- **Other parameter sets in a browser:** add the hostnames to your hosts
  file (`127.0.0.1 mldsa65.local mldsa87.local` in `/etc/hosts` on Linux, or
  `C:\Windows\System32\drivers\etc\hosts` for a Windows browser), then visit
  `https://mldsa65.local:8444/` or `https://mldsa87.local:8444/`. A
  classical-only `ecdsa.local` vhost is still reachable via
  `https://ecdsa.local:8444/`.

To verify the exact ML-DSA certificate and signature algorithm independent
of any browser settings, use an OpenSSL ≥ 3.5 CLI. Below,
`LD_LIBRARY_PATH` points the user-local OpenSSL binary at its `lib/` and
`OPENSSL_CONF=/dev/null` suppresses missing-config warnings:

```sh
export LD_LIBRARY_PATH="$HOME/.local/openssl-4.1.1/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export OPENSSL_CONF=/dev/null
OSSL="$HOME/.local/openssl-4.1.1/bin/openssl"

# No SNI (exactly what https://127.0.0.1:8444/ sends): default mldsa44.local
"$OSSL" s_client -connect 127.0.0.1:8444 -tls1_3 \
    -sigalgs mldsa44 </dev/null 2>/dev/null |
    "$OSSL" x509 -noout -subject -text | grep -E 'subject=|Public Key Algorithm'
# -> subject=CN=mldsa44.local, Public Key Algorithm: ML-DSA-44

# Classical-only sigalgs on the same endpoint get the ECDSA fallback:
"$OSSL" s_client -connect 127.0.0.1:8444 -tls1_3 \
    -sigalgs ecdsa_secp256r1_sha256 </dev/null 2>&1 | grep 'Peer signature type'
# -> Peer signature type: ecdsa_secp256r1_sha256

# All three parameter sets on their SNI vhosts:
for pair in 'mldsa44.local mldsa44' 'mldsa65.local mldsa65' 'mldsa87.local mldsa87'; do
    set -- $pair
    "$OSSL" s_client -connect 127.0.0.1:8444 \
        -servername "$1" -tls1_3 -sigalgs "$2" </dev/null 2>/dev/null |
        "$OSSL" x509 -noout -subject -text | grep 'Public Key Algorithm'
done

# Hybrid key exchange with a classical certificate (both can coexist):
"$OSSL" s_client -connect 127.0.0.1:8444 \
    -servername ecdsa.local -tls1_3 -groups X25519MLKEM768 </dev/null 2>&1 |
    grep -E 'Peer signature type|Negotiated TLS1.3 group'
```

## Backends

- **Vendored mbedTLS 3.6.5** (`make`): classical certs on all four SNI
  vhosts, hybrid + raw ML-KEM groups via the patched mbedTLS build; PQ
  certificate auth (`tls_cert_pq`/`tls_key_pq`) fails closed at startup with
  `pq_auth=0`, so use `webserver.conf` or `start.sh` without `pq`.
- **OpenSSL 3.0.13** (`make TLS_BACKEND=openssl`): classical certs only (no
  PQ groups/auth); PQ config fails closed.
- **OpenSSL ≥ 3.5** (tested 4.1.1, `OPENSSL_PREFIX=$HOME/.local/openssl-4.1.1`):
  classical + ML-KEM groups + ML-DSA dual-cert authentication, so both
  `webserver.conf` and `webserver-pq.conf` (`start.sh pq`) run; the probe
  passes all checks including the no-SNI/default and `localhost` ML-DSA-44
  selection, all three ML-DSA parameter sets and six ML-KEM groups.

See the main [README](../../README.md#post-quantum-tls) for the capability
matrix, fail-closed rules and TLS directives.


## TLS certificate compression (RFC 8879, zlib-enabled OpenSSL builds)

When `webserver` is linked against an OpenSSL ≥ 4.0 built with `zlib` or
`zlib-dynamic` (`./webserver --tls-features` prints `cert_compression_zlib=1`),
`start.sh` writes a runtime config under `/tmp/minnow/` that adds
`tls_cert_compression 1` to every TLS vhost above without modifying the tracked
`.conf` files. All `probe.sh` checks (38/38) continue to pass because clients
that do not advertise `compress_certificate` (or use OpenSSL 3.0) receive normal
uncompressed certificates. On non-zlib or mbedTLS builds `start.sh` uses the
original `.conf` unchanged. Verify compressed handshake messages with a matching
`zlib`-enabled `openssl` client:

```sh
$HOME/.local/openssl-4.1.1-zlib/bin/openssl s_client \
    -connect 127.0.0.1:8444 -servername mldsa65.local -tls1_3 -msg \
    -sigalgs mldsa65 </dev/null 2>&1 | grep CompressedCertificate
# (run with LD_LIBRARY_PATH=$HOME/.local/openssl-4.1.1-zlib/lib)
```
