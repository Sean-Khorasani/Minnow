# PHP Guestbook

A classic PHP 8.3 guestbook served through php-fpm / FastCGI, with a static
landing page and the C webserver as front door.

```
browser ──► Minnow :8081
              ├── /             static public/index.html
              └── /guestbook/*  fastcgi ──► php-fpm 127.0.0.1:9001
                                                └── public/index.php
```

## Features

- Server-rendered PHP page with cookie sessions (`guestbook_sid`).
- Post/Redirect/Get: signing the guestbook `POST`s to `/guestbook/sign` and
  redirects `302` back to `/guestbook/`.
- JSON API at `/guestbook/api`, server environment dump at `/guestbook/env`.
- Entries persist in `data/entries.json` with XSS-escaped HTML output and
  UTF-8 content preserved (including emoji); optional small avatar uploads.
- Exercises the C server's FastCGI client, including POST bodies, multipart
  uploads, header framing and multiple response chunks.

## Endpoints

| Method | Path | Purpose |
|---|---|---|
| GET | `/` | static landing page linking to the guestbook |
| GET | `/guestbook/` | rendered guestbook HTML |
| POST | `/guestbook/sign` | add an entry (PRG redirect) |
| POST | `/guestbook/upload` | add an entry with an avatar |
| GET | `/guestbook/api` | JSON snapshot of entries |
| GET | `/guestbook/env` | CGI/FastCGI environment dump |
| GET | `/guestbook/avatar?file=...` | serve an uploaded avatar |

## Run

Requirements: the C server built from the repo root (`make`), `php-fpm8.3`
(or set `PHP_FPM` to another php-fpm binary) and `curl`.

```sh
# from the repository root
sh examples/php-guestbook/start-backend.sh   # php-fpm on 127.0.0.1:9001
sh examples/php-guestbook/start-frontend.sh  # C webserver on :8081
# open http://127.0.0.1:8081/guestbook/
```

Start the backend before the frontend so linked pages answer immediately.
Both scripts are idempotent and only replace their own port. Logs:
`/tmp/minnow/`. PHP sessions are stored in
`/tmp/minnow/php-sessions`.

`webserver.conf` matches `/guestbook` longest-prefix and passes the relative
FastCGI script path `public/index.php`; the C server resolves it against the
config file's directory, so the example folder is relocatable. Note: php-fpm
rejects SCRIPT_FILENAME values that still contain `..` components ("Primary
script unknown" → its own "File not found."), so the C server collapses
`.`/`..` path components at config-parse time before the script path reaches
any FastCGI backend (suite regression check included).

## Files

```
php-guestbook/
├── public/index.html     # static landing page
├── public/index.php      # front controller (page, sign/upload, API, env, avatar)
├── data/                 # runtime storage for entries.json, avatars (git-ignored)
├── php-fpm.conf          # php-fpm pool (127.0.0.1:9001, unprivileged)
├── webserver.conf        # C front door (:8081, fastcgi /guestbook -> :9001)
├── start-backend.sh      # start php-fpm
├── start-frontend.sh     # start C front door
└── README.md
```
