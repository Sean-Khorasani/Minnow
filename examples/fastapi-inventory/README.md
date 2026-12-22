# Parts Bin — FastAPI + SQLite Inventory

A real database-backed REST app on **Python 3.12 + FastAPI + Uvicorn** with
SQLite persistence, Pydantic validation and transactional stock adjustments.
`Minnow` is the front door on `:8086`: it serves the static
dashboard and reverse-proxies `/api/*` to Uvicorn on `127.0.0.1:4002`.

```
browser ──► Minnow :8086
              ├── /, /style.css, /app.js  → public/ (RAM cache)
              └── /api/*                  → FastAPI + Uvicorn 127.0.0.1:4002
                                               └── SQLite data/inventory.db
```

## Features

- **SQLite schema** with `PRAGMA foreign_keys = ON`, `CHECK` constraints, a
  unique SKU index and a `movements` audit table (`ON DELETE CASCADE`).
- **REST API** with Pydantic v2 request models and clean status codes
  (`201` create, `204` delete, `404` missing item, `409` duplicate SKU or
  over-removal, `422` validation errors).
- **Transactional adjustments** (`BEGIN IMMEDIATE`) that atomically update
  stock and append an audit movement.
- **Dashboard** in plain HTML/CSS/JS: live stats, search, category filter,
  low-stock toggle, add/edit modal, quick-delta stock adjustment dialog and
  delete confirmation. No frontend build step.

## API

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/health` | Backend + database status |
| `GET` | `/api/items?q=&category=&low_stock=true` | Search / filter items |
| `GET` | `/api/stats` | Totals, value, low-stock count, per-category breakdown |
| `GET` | `/api/movements?limit=10` | Latest stock audit entries |
| `POST` | `/api/items` | Create item (`201`) |
| `PUT` | `/api/items/{id}` | Update fields; quantity change logs a movement |
| `POST` | `/api/items/{id}/adjust` | Apply `{ "delta": -3, "reason": "used" }` transactionally |
| `DELETE` | `/api/items/{id}` | Delete item and its movements (`204`) |

## Run

Requirements: Python 3.12 with `venv`, `curl`, and the C server built from the
repo root (`make`). Network access is needed once to populate the virtualenv.

```sh
# from the repository root
sh examples/fastapi-inventory/start-backend.sh   # Uvicorn + FastAPI on :4002
sh examples/fastapi-inventory/start-frontend.sh  # C server front door on :8086
# open http://127.0.0.1:8086/
```

- `start-backend.sh` creates `/tmp/minnow/venv-fastapi` on
  first run and installs `requirements.txt` (`fastapi`, `uvicorn`). Override
  with `FASTAPI_VENV=/path/to/venv` to reuse an existing environment.
- The SQLite database is created and seeded with 10 electronics parts on
  first start at `data/inventory.db`; override with `INVENTORY_DB=/path`.
- Logs: `/tmp/minnow/fastapi-inventory-backend.log` and
  `fastapi-inventory-frontend.log`.

Stop the example:

```sh
fuser -k 8086/tcp 4002/tcp
```

## Files

```
fastapi-inventory/
├── app.py                 # FastAPI app, SQLite schema, seed data, REST routes
├── requirements.txt       # fastapi, uvicorn (pinned)
├── webserver.conf         # C server :8086, proxy /api → 127.0.0.1:4002
├── start-backend.sh       # Uvicorn on 127.0.0.1:4002 (venv auto-created)
├── start-frontend.sh      # C webserver on :8086
├── public/
│   ├── index.html         # Parts Bin dashboard
│   ├── style.css          # dark glass/teal design system
│   └── app.js             # API client, rendering, dialogs
├── data/                  # inventory.db created at runtime (git-ignored)
└── README.md
```
