# Minnow — microservices gateway demo

ONE config, ONE webserver process:

- **127.0.0.1:8095** — plaintext HTTP; every request is answered with a
  `301` redirect to the HTTPS listener (`redirect https://...`).
- **127.0.0.1:8445** — HTTPS with two name-based vhosts on the same
  `tls_listen` socket (SNI routing):
  - `stable.local` → `stable/` (production microservice)
  - `canary.local` → `canary/` (canary deployment slot)

This example shows the "microservices architecture" and "API gateway
configuration" reading of the project: one HTTPS front door, name-based
(vhost/API-gateway style) selection between the microservice vhosts,
plus a canary deployment slot. The PQ cert lines are shown commented
(they require an OpenSSL 4.x backend; see `examples/tls_pq_demo/`).

Run from the repository root (after `make`):

    setsid nohup ./webserver examples/microservices_gateway/webserver.conf > /tmp/mg.log 2>&1 </dev/null &

Then:
- `curl -s -D - http://127.0.0.1:8095/` → `301` with `Location: https://127.0.0.1:8445`
- `curl -sk --resolve stable.local:8445:127.0.0.1 https://stable.local:8445/`
- `curl -sk --resolve canary.local:8445:127.0.0.1 https://canary.local:8445/`
