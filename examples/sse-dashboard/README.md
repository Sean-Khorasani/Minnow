# SSE Live Dashboard

A live metrics dashboard fed by Server-Sent Events. The C proxy strips
Node's chunked transfer framing and streams event bytes straight to the
browser, with backpressure and an idle-updated deadline.

```
browser ──► Minnow :8084
              ├── /*        static public/ (dashboard UI)
              ├── /events   proxy ──► Node SSE stream
              └── /api/*    proxy ──► Node JSON API  (127.0.0.1:4001)
```

## Features

- **4 Hz simulated metrics** (CPU, memory, RPS, p95 latency, connected
  clients) broadcast to every `/events` subscriber, plus snapshot/log events.
- **Streaming passthrough**: responses with `Content-Type: text/event-stream`
  are de-chunked and forwarded live with `Connection: close`; normal JSON
  paths on the same backend keep `Content-Length` buffering.
- **Stress mode**: `/events?burst=N` blasts N SSE frames as fast as possible,
  exercising write backpressure; the dashboard's stress button opens a second
  `EventSource` to `/events?burst=1500` and reports elapsed time and rate.
- **UI**: glass dashboard with stat cards/trends, canvas charts, live log
  feed, connection pill and stress-test progress bar.
- Survives abrupt client disconnects mid-burst (covered by the regression
  suite's disconnect storm).

## Endpoints

| Path | Response |
|---|---|
| `GET /events` | `text/event-stream`: snapshot, logs, then 4 Hz `metrics` events |
| `GET /events?burst=N` | N fast `burst` SSE frames, then normal streaming (1–2000) |
| `GET /api/state` | JSON snapshot of series, logs and counters |
| `GET /api/health` | JSON health/status |

## Run

Requirements: the C server built from the repo root (`make`), Node.js 18+
and `curl`.

```sh
# from the repository root
sh examples/sse-dashboard/start-backend.sh   # Node SSE + JSON backend :4001
sh examples/sse-dashboard/start-frontend.sh  # C webserver on :8084
# open http://127.0.0.1:8084/
```

Both scripts are idempotent and only replace their own port. Logs:
`/tmp/minnow/sse-dashboard-*.log`.

Quick check of live streaming through the proxy:

```sh
curl -sN --max-time 1 http://127.0.0.1:8084/events
```

## Files

```
sse-dashboard/
├── public/             # index.html, style.css, app.js (canvas charts, logs)
├── server.js           # zero-dep Node SSE + JSON backend
├── webserver.conf      # C front door (:8084, proxy /events + /api -> :4001)
├── start-backend.sh    # start Node backend on :4001
├── start-frontend.sh   # start C front door on :8084
└── README.md
```
