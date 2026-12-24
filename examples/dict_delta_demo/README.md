# dict_delta_demo — RFC 9842 Compression Dictionary Transport (`dcz` / `dcb`)

Demonstrates version-upgrade delta compression between a cached JavaScript
bundle (`v1`, used as the dictionary) and a new release (`v2`):

1. Client fetches `GET /dict/app-v1.js` (or discovers it via the `Link` header
   on `/app/app-v2.js`). Minnow serves it with:
   - `Use-As-Dictionary: match="/app/*.js", id="demo-bundle-v1"`
   - `Cache-Control: public, max-age=31536000` (fresh per RFC 9842 §2.2.1 / §3)
2. Later the client requests `GET /app/app-v2.js` with:
   - `Accept-Encoding: dcz, gzip` (or `dcb`)
   - `Available-Dictionary: :<base64(SHA-256(v1))>:` (Structured Field Byte Sequence)
   - `Dictionary-ID: "demo-bundle-v1"` (echoed because `id` was advertised)
3. Minnow matches `<file>.dcz` / `<file>.dcb` on disk, checks that:
   - the target URL matches the rule's `match` glob,
   - `Dictionary-ID` equals `demo-bundle-v1`,
   - the sidecar's fixed magic and embedded 32-byte SHA-256 equal the client's
     `Available-Dictionary` digest.
   Only then does Minnow stream the sidecar with `Content-Encoding: dcz` (or `dcb`),
   the original `Content-Type: text/javascript; charset=utf-8`, and
   `Vary: Accept-Encoding, Available-Dictionary, Dictionary-ID`.

If any check fails (unknown hash, missing/mismatched `Dictionary-ID`, q-value `0`,
malformed header, no matching URL rule) Minnow **never** sends a mismatched delta:
it falls back to another negotiated coding or identity (or `406` if the client
forbids `identity`). `Dictionary-ID` alone is never trusted without the
`Available-Dictionary` hash match (RFC 9842 §2.1.3).

On this sample's ~25 KB bundle, the `dcz` delta is typically **~130 bytes**
(< 1% of the full bundle), decompressed locally by the client with its stored `v1`
copy back into byte-identical `v2`.

## Run

Build Minnow first (`make` with any supported backend — serving dictionary
sidecars has no TLS backend or external library requirement):

```sh
sh examples/dict_delta_demo/start.sh
python3 examples/dict_delta_demo/probe.py
```

`start.sh` writes everything (dictionary, `app-v2.js`, `.dcz` and `.dcb` sidecars,
config and logs) under `/tmp/minnow/dict_delta_demo/`.

## Generating sidecars for your own bundles

Use `make_sidecars.py` offline during deployment:

```sh
python3 examples/dict_delta_demo/make_sidecars.py old-release/app.js new-release/app.js
# writes new-release/app.js.dcz (always, via libzstd) and .dcb (if libbrotlienc present)
```

Sidecar formats on disk are the exact RFC 9842 wire payloads (36-byte `\xffDCB`
header or 40-byte Zstandard skippable header `5e 2a 4d 18 20 00 00 00` with the
32-byte SHA-256 of the raw dictionary, followed by the compressed stream). Minnow
serves them byte-for-byte and does not link `libzstd` or `libbrotli` into the
`webserver` binary. For `dcz` you can also compress with Zstandard's
`zstd --patch-from=<dict> <target> -o body.zst` and prepend the 40-byte header.

## Config directive

```conf
use_as_dictionary <dict_url_path> <match_pattern> [id]
# e.g.:
use_as_dictionary /dict/app-v1.js /app/*.js demo-bundle-v1
```

- `<dict_url_path>`: same-origin URL pathname of the dictionary resource itself
  (receives `Use-As-Dictionary` and a fresh `Cache-Control` header when
  `cache_max_age` is not set). Up to 4 rules per site.
- `<match_pattern>`: same-origin URL pathname glob pattern (supports `*`
  wildcards, no regular expressions per RFC 9842 §2.1.1 — regex metacharacters
  fail startup with a line-numbered error). Matching targets get
  `Link: <<dict_url_path>>; rel="compression-dictionary"` and
  `Vary: ... Available-Dictionary` headers and become eligible for `dcb`/`dcz`
  negotiation.
- Optional `id`: emitted in `Use-As-Dictionary` and required as an identical
  Structured Field `Dictionary-ID` request header when serving `dcb`/`dcz` on
  matching targets.

`Available-Dictionary` (`dcb`/`dcz`) participates in normal `Accept-Encoding`
q-value ranking alongside `zstd`, `br`, `gzip` and `identity`; equal `q` breaks
ties in server order `dcb` > `dcz` > `zstd` > `br` > `gzip`.

## Stop

```sh
fuser -k 8098/tcp
```
