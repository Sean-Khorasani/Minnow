# tls_demo — HTTPS + SNI on `:8443`

A single `Minnow` process serving a static site over HTTPS
with two SNI virtual hosts listening on `127.0.0.1:8443`:

| Host | Certificate | Minimum version | Notes |
|---|---|---|---|
| `alpha.local` | ECDSA P-256 (self-signed) | TLS 1.2 | `default_server`; unknown/no SNI gets this cert |
| `beta.local` | RSA-2048 (self-signed) | TLS 1.3 | per-site `tls_min_version 1.3` |

`gen-certs.sh` creates the self-signed certs in `certs/` (valid 825 days) on
first run; `start.sh` generates the certs if needed, frees port `8443`, starts
the server detached with `setsid nohup`, and waits until HTTPS answers with a
verified certificate. The config uses paths relative to its own directory
(`certs/alpha.crt`, `site`).

## Run

```sh
sh examples/tls_demo/start.sh
```

The launcher prints two curl commands; try them from the repository root:

```sh
curl --cacert examples/tls_demo/certs/alpha.crt \
     --resolve alpha.local:8443:127.0.0.1 https://alpha.local:8443/
curl --cacert examples/tls_demo/certs/beta.crt \
     --resolve beta.local:8443:127.0.0.1 https://beta.local:8443/
```

Check protocol/cipher/SNI with the OpenSSL CLI:

```sh
# TLS 1.3 AES-256-GCM on alpha.local (ECDSA cert)
openssl s_client -connect 127.0.0.1:8443 -servername alpha.local \
    -CAfile examples/tls_demo/certs/alpha.crt </dev/null

# TLS 1.2 works on alpha.local, but beta.local enforces 1.3 (connection closed)
echo | openssl s_client -connect 127.0.0.1:8443 -servername alpha.local -tls1_2
echo | openssl s_client -connect 127.0.0.1:8443 -servername beta.local  -tls1_2

# ALPN: http/1.1 is selected; h2 alone gets a no_application_protocol alert
echo | openssl s_client -connect 127.0.0.1:8443 -servername alpha.local -alpn http/1.1
echo | openssl s_client -connect 127.0.0.1:8443 -servername alpha.local -alpn h2
```

Stop it by port: `fuser -k 8443/tcp`. Logs are in
`/tmp/minnow/tls_demo.log`.

## Backends

The config works identically with either build-time TLS backend:

```sh
make                        # vendored mbedTLS 3.6.5 (default, static)
make TLS_BACKEND=openssl    # system OpenSSL shared libs
```

Capabilities differ by backend and are reported in the startup line
(`pq_kex=`, `pq_auth=`): OpenSSL ≥ 3.5 adds native hybrid/raw ML-KEM groups
and ML-DSA dual-certificate selection, while the vendored mbedTLS 3.6.5 build
negotiates ML-KEM groups but fails closed on `tls_cert_pq`/`tls_key_pq`.
OCSP stapling is supported only on OpenSSL. See the main
[README](../../README.md#https--tls) and
[Post-quantum TLS](../../README.md#post-quantum-tls) for every TLS directive,
defaults, fail-closed rules, the capability matrix and supported features.
