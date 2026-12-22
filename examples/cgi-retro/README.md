# CGI Retro Bulletin Board

A deliberately 1996-style guestbook/bulletin board written as a single-binary
C CGI/1.1 program and served through `fcgiwrap`, with the C webserver as the
front door. It exercises classic CGI offloading (environment variables,
request bodies, headers) while poking fun at Web 1.0 design.

```
browser ──► Minnow :8082
              └── fastcgi / ──► fcgiwrap 127.0.0.1:9003
                                  └── exec cgi-retro (C, CGI/1.1)
```

## Features

- Raw CGI/1.1 front controller in C (`main.c`) using `read(2)` / `write(2)`
  directly, emitting `Status:` and `Content-Type:` CGI headers.
- HTML 3.2 presentation: marquee, blink, bevel tables, badges, fake hit
  counter and a guestbook form.
- Endpoints: `/` home + hit counter, `/board` list/sign guestbook, `/counter`
  file-backed hit count, `/env` full CGI environment dump, `/time` server
  clock; unknown paths return a retro `404`.
- Data files live in `/tmp/cgi-retro-data` by default; override with the
  `MF_DATA_DIR` environment variable.

## Run

Requirements: the C server built from the repo root (`make`), `cc`,
`fcgiwrap` and `curl`.

```sh
# from the repository root
sh examples/cgi-retro/start-backend.sh   # compiles cgi-retro + starts fcgiwrap :9003
sh examples/cgi-retro/start-frontend.sh  # C webserver on :8082
# open http://127.0.0.1:8082/
```

The backend script compiles `cgi-retro` from `main.c` whenever the binary is
missing or older than the source (the binary is generated in this folder and
git-ignored). Both scripts are idempotent and only replace their own port.
Logs: `/tmp/minnow/cgi-retro-*.log`.

`webserver.conf` routes `/` to `127.0.0.1:9003` (fcgiwrap) with the relative
script name `cgi-retro`, which the C server resolves against this folder.

## Files

```
cgi-retro/
├── main.c             # single-file CGI/1.1 front controller in C
├── public/robots.txt
├── webserver.conf     # C front door (:8082, fastcgi / -> :9003)
├── start-backend.sh   # compile + start fcgiwrap
├── start-frontend.sh  # start C front door
└── README.md
```
