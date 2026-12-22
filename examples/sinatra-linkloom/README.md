# Linkloom — Sinatra + SQLite Link Shortener

A **Ruby 3.2 + Sinatra 4** link shortener with a **SQLite** ledger behind it.
Every `/r/<slug>` redirect records a visit row (timestamp, referer source,
user agent) in one `BEGIN IMMEDIATE` transaction. `Minnow` is
the front door on `:8087`: it serves the static dashboard and proxies both
`/api/*` and `/r/*` to the Ruby app on `127.0.0.1:4003`.

```
browser ──► Minnow :8087
              ├── /, /style.css, /app.js  → public/ (RAM cache)
              ├── /api/*                  → Sinatra (WEBrick) 127.0.0.1:4003
              └── /r/<slug>               → 302 + click/visit recorded
```

This is the fifth distinct backend stack in the examples set: Node (webui,
ws-chat, sse-dashboard), PHP-FPM/FastCGI (php-guestbook), C CGI via fcgiwrap
(cgi-retro), Python/FastAPI (fastapi-inventory) and now Ruby/Sinatra.

## Features

- **Sinatra 4.2** on WEBrick, hand-pinned gems (`sinatra`, `rackup`,
  `webrick`, `sqlite3`) installed into `/tmp/minnow/gems` on
  first run — nothing touches system gems.
- **SQLite schema** with `PRAGMA foreign_keys = ON`, unique slugs
  (`COLLATE NOCASE`), `CHECK` constraints and a `visits` audit table
  (`ON DELETE CASCADE`), seeded with four demo links and their click history.
- **JSON API** with proper status codes: `201` create (+ `Location`), `204`
  delete, `302` redirect, `404` missing link, `409` slug conflict, `422`
  validation, `400` malformed JSON.
- **Redirect + analytics**: `/r/<slug>` increments the click counter and
  appends a visit with its referer host as the source; stats include a
  7-day daily series, top links and a live visit feed.
- **Dashboard** in plain HTML/CSS/JS (no framework, no build step): hero
  shorten form with optional custom slug, stat cards, CSS bar chart, link
  list with copy/edit/delete dialogs and search (`/` to focus).

## API

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/health` | Backend + database status |
| `GET` | `/api/stats` | Totals, 7-day series, top links |
| `GET` | `/api/links?q=` | Search by title / slug / URL |
| `POST` | `/api/links` | Shorten (`{url, slug?, title?}` → `201`) |
| `PATCH` | `/api/links/{id}` | Update url / title / slug |
| `DELETE` | `/api/links/{id}` | Delete link + visits (`204`) |
| `GET` | `/api/links/{id}/visits` | Visit history for one link |
| `GET` | `/api/visits?limit=` | Global visit feed |
| `GET` | `/r/:slug` | 302 redirect + click tracking |

## Run

Requirements: Ruby 3.2, `curl`, and the C server built from the repo root
(`make`). Network access is needed once to install the pinned gems.

```sh
# from the repository root
sh examples/sinatra-linkloom/start-backend.sh   # Sinatra + SQLite on :4003
sh examples/sinatra-linkloom/start-frontend.sh  # C server front door on :8087
# open http://127.0.0.1:8087/
```

- Gems are installed into `/tmp/minnow/gems` on first run
  (override with `LINKLOOM_GEMDIR`). The SQLite database is created and
  seeded at `data/links.db` (override with `LINKLOOM_DB`).
- Logs: `/tmp/minnow/sinatra-linkloom-backend.log` and
  `sinatra-linkloom-frontend.log`.

Stop the example:

```sh
fuser -k 8087/tcp 4003/tcp
```

## Files

```
sinatra-linkloom/
├── app.rb                 # Sinatra app: schema, seed data, JSON API, /r/:slug
├── webserver.conf         # C server :8087, proxy /api + /r/ → 127.0.0.1:4003
├── start-backend.sh       # WEBrick/Sinatra on 127.0.0.1:4003 (gems auto-installed)
├── start-frontend.sh      # C webserver on :8087
├── public/
│   ├── index.html         # Linkloom dashboard
│   ├── style.css          # dark violet/rose design system
│   └── app.js             # API client, rendering, dialogs
├── data/                  # links.db created at runtime
└── README.md
```
