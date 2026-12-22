# Static Showcase Gallery

Seven self-contained, zero-dependency showcase pages served statically by
`Minnow` — no backend process, no external fonts, scripts or
images. Each page demonstrates a different advanced browser technology.

```
browser ──► Minnow :8085
              └── public/*  static files (RAM cache + ETag + Cache-Control)
```

## Pages

| URL | Page | Technology |
|---|---|---|
| `/` | Gallery hub | CSS-only mini previews and responsive card grid |
| `/canvas-game.html` | Neon Breakout | HTML5 Canvas 2D arcade game: paddle physics, power-ups, particles, levels, WebAudio blips, `localStorage` high score |
| `/webgl.html` | Shader Tunnel | Raw WebGL 1.0 / GLSL ES 1.00 polar tunnel shader, palettes, speed/drift/pause controls, adaptive resolution, FPS readout |
| `/webaudio.html` | Pulse Synth | Web Audio API synthesizer: 128-step lookahead sequencer, transport/BPM, waveform/filter controls, 13-key keyboard, compressor + analyser visualizer |
| `/svg-smil.html` | SMIL Orrery | Declarative SVG SMIL animation: planets on `animateMotion` / `mpath` orbits, moons, comet, pulsing sun, twinkling stars; pause/resume timeline controls |
| `/wasm-lab.html` | Wasm Lab | Freestanding C Mandelbrot kernel (827 bytes) compiled with `clang --target=wasm32` + `wasm-ld`, instantiated in a Web Worker via `instantiateStreaming`; framebuffer transferred as an ArrayBuffer, palette LUT blit on the page |
| `/pwa-vault.html` | Vault PWA | Offline-first encrypted notes vault: Service Worker shell cache, IndexedDB ciphertext store, PBKDF2 → AES-GCM Web Crypto, four shadow-DOM custom elements as the page framework |
| `/retro-1996.html` | Retro 1996 Homepage | Intentionally dated HTML 3.2 / Web 1.0 page: marquee, blink, bevel tables, badges, `localStorage` hit counter and a JS guestbook |

All pages share `public/assets/gallery.css` and keep their page-specific CSS
and JavaScript inline. They respect `prefers-reduced-motion` and work without
any build step or package install.

## Run

Requirement: the C server built from the repo root (`make`) and `curl`.
This static site has no backend, so it has a single script:

```sh
# from the repository root
sh examples/static-gallery/start.sh
# open http://127.0.0.1:8085/
```

The script is idempotent, only replaces port 8085, and logs to
`/tmp/minnow/static-gallery.log`. Files are served with ETag /
`If-None-Match` revalidation and `Cache-Control: public, max-age=300`.

## Files

```
static-gallery/
├── public/
│   ├── index.html         # gallery hub
│   ├── canvas-game.html   # Neon Breakout
│   ├── webgl.html         # Shader Tunnel
│   ├── webaudio.html      # Pulse Synth
│   ├── svg-smil.html      # SMIL Orrery
│   ├── wasm-lab.html       # Wasm Lab (Mandelbrot in a worker)
│   ├── pwa-vault.html      # Vault PWA (offline encrypted notes)
│   ├── retro-1996.html    # Retro 1996 Homepage
│   ├── sw.js               # service worker (vault app-shell cache)
│   ├── manifest.webmanifest # PWA manifest
│   └── assets/             # gallery.css, mandel.wasm, pwa icons, worker
├── wasm/                  # mandel.c + build.sh (clang --target=wasm32)
├── icons/make-icons.js    # dependency-free PNG icon generator
├── webserver.conf         # C server config (:8085, static root public/)
├── start.sh               # start C server on :8085
└── README.md
```
