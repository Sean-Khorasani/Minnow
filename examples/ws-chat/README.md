# WebSocket Chat

A modern dark-glass chat app with rooms, presence, reactions and renaming —
and a hand-rolled WebSocket backend with **zero npm dependencies**.

```
browser ──► Minnow :8083
              ├── /*  static public/ (chat UI)
              └── /ws RFC 6455 handshake + opaque frame tunnel
                        │  MFWS/1 <target> <client-ip>\n preamble
                        ▼
                 node server.js 127.0.0.1:4000  (raw TCP, raw frames)
```

## Features

- **Server-terminated handshake**: the C server validates the RFC 6455
  upgrade and computes `Sec-WebSocket-Accept` (hand-written SHA-1 + base64),
  then tunnels bytes to the backend. It only sends `101 Switching Protocols`
  after the backend connection is confirmed (connect failure -> `502`).
- **Raw Node frame codec** (`server.js`, `node:net` only): masked client
  frames, unmasked server frames, 7/16/64-bit lengths, fragmented-frame
  reassembly, ping/pong, close frames, and a 25 msg/s flood guard.
- **Chat protocol**: multiple rooms (`lobby`, `build`, `offtopic`, ...), last
  60 messages of history, live presence, typing indicators, emoji reactions,
  rename (`setname`, which also rewrites the user's history names), 64 KiB
  message cap.
- **UI**: responsive dark-glass interface with channel list, join modal,
  message bubbles, reactions, composer, toasts and reduced-motion support.

## Run

Requirements: the C server built from the repo root (`make`), Node.js 18+
and `curl`.

```sh
# from the repository root
sh examples/ws-chat/start-backend.sh   # raw WebSocket frame server on :4000
sh examples/ws-chat/start-frontend.sh  # C webserver on :8083
# open http://127.0.0.1:8083/
```

Both scripts are idempotent and only replace their own port. Logs:
`/tmp/minnow/ws-chat-*.log`.

## Wire contract

- Front-door config: `ws /ws 127.0.0.1:4000` in `webserver.conf`.
- A plain HTTP request to `/ws` gets `426 Upgrade Required` advertising
  `Upgrade: websocket` and `Sec-WebSocket-Version: 13`; an invalid key gets
  `400`.
- After validating the upgrade, the C server opens a TCP connection to the
  backend and writes one line: `MFWS/1 /ws?room=lobby 127.0.0.1\n`. From then
  on the TCP stream carries raw WebSocket frames in both directions.
- The backend owns all frame semantics; the C tunnel moves bytes opaquely
  with 1 MiB pending buffers for backpressure.

## Files

```
ws-chat/
├── public/             # index.html, style.css, app.js (no external deps)
├── server.js           # zero-dep raw RFC 6455 frame server + chat rooms
├── webserver.conf      # C front door (:8083, ws /ws -> 127.0.0.1:4000)
├── start-backend.sh    # start Node backend on :4000
├── start-frontend.sh   # start C front door on :8083
└── README.md
```
