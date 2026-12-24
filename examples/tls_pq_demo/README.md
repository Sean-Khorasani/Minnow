# tls_pq_demo — HTTP→HTTPS redirect + classical & post-quantum TLS on `:8094`/`:8444`

One Minnow process (`workers 2`) serves a plaintext HTTP redirect listener on
`127.0.0.1:8094` and an HTTPS SNI listener on `127.0.0.1:8444`:

```
HTTP  :8094  --301-->  https://127.0.0.1:8444
HTTPS :8444 (one tls_listen socket, SNI-selected certificates)
```

| SNI host | Certificate | Minimum TLS | Config |
|---|---|---|---|
| `ecdsa.local` (default) | ECDSA P-256 | 1.2 | `webserver.conf` |
| `ec384.local` | ECDSA P-384 | 1.3 | `webserver.conf` |
| `rsa.local` | RSA-2048 | 1.2 | `webserver.conf` |
| `rsa3072.local` | RSA-3072 | 1.3 | `webserver.conf`; per-site JSON logging |
| `mldsa44.local` | ECDSA P-256 + ML-DSA-44 dual cert | 1.2 | `webserver-pq.conf` |
| `mldsa65.local` | ECDSA P-384 + ML-DSA-65 dual cert | 1.2 | `webserver-pq.conf` |
| `mldsa87.local` | RSA-3072 + ML-DSA-87 dual cert | 1.2 | `webserver-pq.conf` |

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
OpenSSL >= 3.5 CLI for the PQ `-groups`/`-sigalgs` examples (for example
prepend `$HOME/.local/openssl-4.1.1/bin` to `PATH`; relocatable builds also
need `OPENSSL_CONF=/dev/null`):

```sh
# ecdsa.local presents ECDSA P-256
openssl s_client -connect 127.0.0.1:8444 -servername ecdsa.local -tls1_3 \
    </dev/null | openssl x509 -noout -subject -text | grep -E 'Public Key Algorithm|ASN1 OID'

# ML-DSA dual-certificate selection (OpenSSL >= 3.5 build + pq config):
# -sigalgs mldsa44 picks the ML-DSA-44 certificate
openssl s_client -connect 127.0.0.1:8444 -servername mldsa44.local -tls1_3 \
    -sigalgs mldsa44 </dev/null | grep -E 'Peer signature type|New, TLS'
# -sigalgs ecdsa_secp256r1_sha256 falls back to the classical ECDSA cert
openssl s_client -connect 127.0.0.1:8444 -servername mldsa44.local -tls1_3 \
    -sigalgs ecdsa_secp256r1_sha256 </dev/null | grep -E 'Peer signature type|New, TLS'

# hybrid/raw ML-KEM key-exchange groups
openssl s_client -connect 127.0.0.1:8444 -servername ecdsa.local -tls1_3 \
    -groups X25519MLKEM768 </dev/null | grep 'Negotiated TLS1.3 group'
openssl s_client -connect 127.0.0.1:8444 -servername ecdsa.local -tls1_3 \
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
one JSON object per line while other vhosts emit Combined Log Format
(client IP, actual `Referer`/`User-Agent`, trailing `req_id=`):

```sh
tail -f /tmp/minnow/tls_pq_demo.log
```

Change logging in the config by editing `log_level`/`log_format` globally or
inside a `server { }` block and restarting (or reload the same config with
the runtime CLI); `./webserver status <site>` shows the resolved per-site
`log_level=` / `log_format=` values:

```sh
export MFWS_ADMIN=/tmp/minnow-tls-pq-admin.sock
./webserver status rsa3072.local | grep -E 'log_|root='
```

Runtime logging changes are shared across both workers through the control
block and override per-site config for request logs until the server is
restarted:

```sh
./webserver log_level                 # current runtime level (info)
./webserver log_level silent          # silence request logs on all workers
./webserver log_level info            # restore request logs
./webserver log_format                # current runtime format (common)
./webserver log_format json           # all vhosts log JSON (overrides per-site)
./webserver log_format common         # all vhosts log CLF (overrides per-site)
./webserver ping                      # PONG
```

Reloading a changed config applies per-site `log_level`/`log_format`, root
and redirect changes immediately without dropping traffic (global
workers/max_connections/admin, listener set, cache/timing and TLS policy
must stay unchanged):

```sh
./webserver reload "$PWD/examples/tls_pq_demo/webserver.conf"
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
  passes all checks including all three ML-DSA parameter sets and six ML-KEM
  groups.

See the main [README](../../README.md#post-quantum-tls) for the capability
matrix, fail-closed rules and TLS directives.
