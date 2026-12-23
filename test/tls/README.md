# TLS test fixtures

Self-signed/CA-signed fixtures used by `test/tls_probe.py` and the TLS section
of `test/run_tests.sh` (committed so the suite is deterministic and does not
depend on generating CA/CRL/OCSP material at test time; valid to 2036).

| File | Purpose |
|---|---|
| `alpha.crt` / `alpha.key` | ECDSA P-256 cert+key, CN/SAN `alpha.local` (default site) |
| `beta.crt` / `beta.key` | RSA-2048 cert+key, CN/SAN `beta.local` (per-site TLS 1.3) |
| `wild.crt` / `wild.key` | RSA-2048 cert+key, CN/SAN `*.local` (SNI wildcard) |
| `enc.key` | `alpha.key` encrypted with AES-256 (passphrase `mfws-test`); must fail closed |
| `good.crl` | Valid, empty, self-signed CRL for `CN=mfws Test CA` (loads cleanly) |
| `bad.crl` | Garbage bytes; must fail closed |
| `ocsp-ca.crt` / `ocsp-ca.key` | Test CA (`CN=mfws OCSP Test CA`) issuing the OCSP leaf + signing the OCSP response |
| `ocsp.crt` / `ocsp.key` | ECDSA P-256 leaf cert+key signed by `ocsp-ca` (CN/SAN `alpha.local`); used for OCSP stapling (OpenSSL 4.x refuses to staple self-signed certs) |
| `ocsp.resp` | Real DER OCSP "good" response for `ocsp.crt`, signed by `ocsp-ca` |
| `pq.crt` / `pq.key` | ML-DSA-65 self-signed cert+key, CN/SAN `alpha.local` (OpenSSL 3.5+ backend dual-cert auth) |
| `pq2.key` | Second ML-DSA-65 private key (mismatched with `pq.crt`; startup must fail closed) |
| `pq-enc.key` | `pq.key` encrypted with AES-256 (passphrase `mfws-test`); startup must fail closed |

## Regenerating

```sh
cd test/tls
openssl ecparam -name prime256v1 -genkey -noout -out alpha.key
openssl req -x509 -new -key alpha.key -out alpha.crt -days 3650 \
    -subj "/CN=alpha.local" -addext "subjectAltName=DNS:alpha.local"
openssl genrsa -out beta.key 2048
openssl req -x509 -new -key beta.key -out beta.crt -days 3650 \
    -subj "/CN=beta.local" -addext "subjectAltName=DNS:beta.local"
openssl genrsa -out wild.key 2048
openssl req -x509 -new -key wild.key -out wild.crt -days 3650 \
    -subj "/CN=*.local" -addext "subjectAltName=DNS:*.local"
openssl pkey -in alpha.key -aes256 -passout pass:mfws-test -out enc.key
printf 'not a crl\n' > bad.crl

# CRL signed by a throwaway CA (only the DER/PEM structure matters for load).
mkdir -p /tmp/tlsca && cd /tmp/tlsca && : > index.txt && printf '1000\n' > crlnumber
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt \
    -days 3650 -subj "/CN=mfws Test CA"
cat > ca.cnf <<'EOF'
[ca]
default_ca = CA_default
[CA_default]
dir = .
database = $dir/index.txt
crlnumber = $dir/crlnumber
certificate = $dir/ca.crt
private_key = $dir/ca.key
default_md = sha256
default_crl_days = 3650
EOF
openssl ca -config ca.cnf -gencrl -out "$OLDPWD/good.crl"

# OCSP: CA-signed leaf + OCSP response signed by that CA.
# (OpenSSL 4.x intentionally does not staple a self-signed leaf cert.)
cd "$OLDPWD"
openssl req -x509 -newkey rsa:2048 -nodes -keyout ocsp-ca.key \
    -out ocsp-ca.crt -sha256 -days 3650 -subj "/CN=mfws OCSP Test CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign"
openssl ecparam -name prime256v1 -genkey -noout -out ocsp.key
openssl req -new -key ocsp.key -out ocsp.csr -subj "/CN=alpha.local"
printf 'subjectAltName=DNS:alpha.local\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n' > leaf.ext
openssl x509 -req -in ocsp.csr -CA ocsp-ca.crt -CAkey ocsp-ca.key \
    -set_serial 0x1001 -days 3650 -sha256 -extfile leaf.ext -out ocsp.crt
EXP=$(date -u -d '+3650 days' +%y%m%d%H%M%SZ)
printf 'V\t%s\t\t1001\tunknown\t/CN=alpha.local\n' "$EXP" > /tmp/oidx.txt
openssl ocsp -issuer ocsp-ca.crt -cert ocsp.crt -reqout /tmp/oreq.der -no_nonce
openssl ocsp -index /tmp/oidx.txt -CA ocsp-ca.crt -rsigner ocsp-ca.crt \
    -rkey ocsp-ca.key -reqin /tmp/oreq.der -respout ocsp.resp -ndays 3650
rm -f ocsp.csr leaf.ext

# ML-DSA-65 dual-cert fixtures (need OpenSSL 3.5+ CLI).
openssl genpkey -algorithm ML-DSA-65 -out pq.key
openssl req -x509 -new -key pq.key -out pq.crt -days 3650 \
    -subj "/CN=alpha.local" -addext "subjectAltName=DNS:alpha.local"
openssl genpkey -algorithm ML-DSA-65 -out pq2.key
openssl pkey -in pq.key -aes256 -passout pass:mfws-test -out pq-enc.key
```
