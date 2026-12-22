# Minimal Chat — LLM web UI sample

A modern chat web application for
[Minnow](../../README.md): a React 19 + Tailwind CSS v4
frontend, a zero-dependency Node.js backend, and the C webserver as the front
door (static hosting + reverse proxy + SSE streaming).

```
browser ──► Minnow :8080
              ├── serves frontend/dist (static, cached, sendfile)
              └── proxy /api ──► node server/server.js :3999
                                   ├── reads ~/.config/opencode/opencode.json
                                   └── streams chat completions (SSE) from the LLM
```

## Stack

| Layer     | Choice                               | Why |
|-----------|--------------------------------------|-----|
| Frontend  | React 19, Tailwind CSS v4, Vite 6    | modern component UI, tiny production bundle |
| Markdown  | marked + DOMPurify                   | GitHub-flavoured Markdown, XSS-safe |
| Backend   | Node.js built-ins only (`node:http`) | zero dependencies, tiny memory footprint |
| Front door| Minnow                               | static serving + `/api` proxy with live SSE passthrough |

## Features

- **Providers/models from your opencode config** — the backend reads
  `~/.config/opencode/opencode.json` (JSONC-tolerant) and the UI lists every
  provider/model defined there. API keys are never stored by the app; the
  configured provider's `baseURL` is used directly (local Ollama-style servers
  need no key).
- **True token streaming** — the C webserver detects `text/event-stream`
  responses and passes them through live with backpressure, so tokens render
  as the model produces them.
- **Reasoning display** — models that emit `reasoning` deltas get a
  collapsible reasoning section above the answer.
- Dark glass UI, Markdown/GFM rendering, auto-scroll, Esc to stop generation.

## Run

Requirements: the C server built from the repo root (`make`), Node.js 18+,
and an LLM reachable through `~/.config/opencode/opencode.json` for chat
responses. npm is needed only to rebuild the frontend.

```sh
# from the repository root
sh examples/webui/start-backend.sh   # Node API on 127.0.0.1:3999
sh examples/webui/start-frontend.sh  # C webserver on :8080
# open http://127.0.0.1:8080/
```

Both scripts are idempotent and only replace their own port. Logs:
`/tmp/minnow/webui-backend.log` and
`/tmp/minnow/webui-frontend.log`.

The built UI is included in `frontend/dist`, so no `npm install` is needed to
serve the sample. `frontend/node_modules` is intentionally not shipped. To
change the UI source and rebuild:

```sh
cd examples/webui/frontend
npm ci --no-audit --no-fund
npm run build
```

If `frontend/dist/index.html` is missing, `start-frontend.sh` runs those two
npm commands automatically.

## Configuration

- **LLM providers/models**: edit `~/.config/opencode/opencode.json`; the UI
  picks up changes on the next page load (the backend re-reads it per
  request). Override the path with `OPENCODE_CONFIG` or pass it as the second
  argument to `server/server.js`.
- **Ports**: `webserver.conf` (`listen` for the front door, `proxy /api`
  address) and the backend port argument in `start-backend.sh` (`3999`).
- **Frontend dev server** (optional): `npm run dev` in `frontend/` serves
  Vite on `:5173` and proxies `/api` to `127.0.0.1:3999`.
- `server/server.js` also serves `frontend/dist` itself, so it can run
  standalone without the C front door if desired.

## Files

```
webui/
├── frontend/
│   ├── src/App.jsx          # state, SSE streaming parser, model picker
│   ├── src/components/      # Message (markdown + reasoning), Composer
│   ├── src/lib/markdown.js  # marked + DOMPurify setup
│   ├── dist/                # prebuilt assets served by the C webserver
│   ├── package.json / package-lock.json
│   └── vite.config.js       # dev proxy /api -> :3999
├── server/server.js         # zero-dep Node backend: config reader + chat proxy
├── webserver.conf           # front-door config: static root + /api proxy
├── start-backend.sh         # start backend on :3999
├── start-frontend.sh        # start C front door on :8080
└── README.md
```
