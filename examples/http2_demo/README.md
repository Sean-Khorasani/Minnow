# http2_demo — HTTP/2 multiplexing over cleartext (`h2c`) and TLS ALPN (`h2`)

Shows Minnow's HTTP/2 implementation (`http2 1`, RFC 9113 + RFC 7541 HPACK)
on a single small server:

- `http://127.0.0.1:8096/` — serves HTTP/2 via prior-knowledge preface
  (`http2_prior_knowledge 1`, RFC 9113 §3.3) or HTTP/1.1 `Upgrade: h2c`
  (compatibility with clients like curl `--http2`), and plain HTTP/1.1.
- `https://localhost:8446/` (also `https://127.0.0.1:8446/`) — TLS 1.2/1.3 with
  ALPN `h2,http/1.1`: clients negotiating `h2` get HTTP/2; clients using
  HTTP/1.1 continue over HTTP/1.1 on the same port.

All generated certificates, runtime config and the copied site root live
under `/tmp/minnow/http2_demo/` — nothing generated is written into the repo.

## Run

From the repository root (built with any supported backend — vendored
mbedTLS or OpenSSL):

```sh
sh examples/http2_demo/start.sh
```

In a browser open `https://localhost:8446/` (accept the self-signed
certificate warning). The badge at the top shows the protocol negotiated
(`h2` in browsers supporting HTTP/2). The buttons compare 12 parallel vs 12
sequential `fetch()` batches on the live connection.

## Verify from the shell

```sh
# Cleartext HTTP/2 prior knowledge -> 200 and http_version=2
curl --http2-prior-knowledge -w 'version=%{http_version} code=%{http_code}\n' -o /dev/null http://127.0.0.1:8096/

# curl --http2 cleartext (sends Upgrade: h2c then switches stream 1 to HTTP/2)
curl --http2 -w 'version=%{http_version} code=%{http_code}\n' -o /dev/null http://127.0.0.1:8096/

# TLS ALPN h2
curl -k --http2 -w 'version=%{http_version} code=%{http_code}\n' -o /dev/null https://127.0.0.1:8446/

# HTTP/1.1 on the same TLS port still works
curl -k --http1.1 -w 'version=%{http_version} code=%{http_code}\n' -o /dev/null https://127.0.0.1:8446/

# Byte ranges and ETag conditional requests work over HTTP/1.1 and HTTP/2
curl -s -D - -H 'Range: bytes=0-1023' -o /dev/null http://127.0.0.1:8096/big.bin | grep -iE 'HTTP/|Content-Range'
curl -sk --http2 -H 'Range: bytes=1024-2047' -o part.bin -w 'code=%{http_code} bytes=%{size_download}\n' https://127.0.0.1:8446/big.bin

# Inspect ALPN directly with OpenSSL
openssl s_client -connect 127.0.0.1:8446 -alpn h2,http/1.1 </dev/null 2>/dev/null | grep 'ALPN protocol'
```

Requests log with `HTTP/2` in the protocol position and include real status,
body bytes and headers (`Referer`, `User-Agent`).

## Logging: config and runtime

Edit `log_level` / `log_format` in `/tmp/minnow/http2_demo/webserver.conf`
(or inside a `server { }` block) and restart, or change at runtime via the
admin socket:

```sh
./webserver --admin /tmp/minnow-h2-demo-admin.sock log_level debug
./webserver --admin /tmp/minnow-h2-demo-admin.sock log_format json
./webserver --admin /tmp/minnow-h2-demo-admin.sock log_level
```

## Config knobs shown

```conf
http2 1                       # enable HTTP/2 on this site
http2_prior_knowledge 1       # enable h2c prior-knowledge preface detection
http2_max_streams 128         # peer-initiated concurrent stream cap (SETTINGS)
tls_alpn h2,http/1.1          # requires http2 1 (validated fail-closed)
```

## Stop

```sh
fuser -k 8096/tcp 8446/tcp
```
