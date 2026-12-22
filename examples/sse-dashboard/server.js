#!/usr/bin/env node
/* sse-dashboard backend — a deliberately chatty Server-Sent Events source.
 *
 * The C proxy detects `Content-Type: text/event-stream`, de-chunks Node's
 * chunked framing and streams event bytes straight to the client socket with
 * backpressure. This backend gives it something to chew on: a global 4 Hz
 * metrics simulation broadcast to every subscriber, log events, plus an
 * optional ?burst=N stress stream that respects `drain`.
 */
"use strict";

const http = require("node:http");

const PORT = Number(process.argv[2] || 4001);
const HOST = "127.0.0.1";
const TICK_MS = 250;
const SERIES_MAX = 180;
const startedAt = Date.now();

const subscribers = new Set();
const series = [];
let totalEvents = 0;
let totalSubscribes = 0;
let burstRequests = 0;
let tickCount = 0;

let cpu = 34.0;
let mem = 57.0;
let rps = 480;
let latency = 23.0;

const LOG_LINES = [
  ["info", "GET /api/state 200 · 0.6ms"],
  ["info", "SSE subscriber attached · text/event-stream"],
  ["info", "epoll_wait woke 7 connections"],
  ["info", "cache hit · /style.css · 8.1 KiB from RAM"],
  ["info", "sendfile range complete · 0 bytes pending"],
  ["info", "metrics tick broadcast to subscribers"],
  ["warn", "slow SSE consumer · stream backpressure engaged"],
  ["info", "de-chunked event frame · 214 bytes flushed"],
  ["info", "header scan · SSE2 CRLFCRLF at offset 312"],
  ["info", "writev flush · client socket writable"],
  ["warn", "event loop lag 11ms · above 10ms soft mark"],
  ["info", "SSE subscriber detached · fd closed"],
  ["info", "reverse proxy stream · Connection: close"],
  ["info", "client ping · pong latency 0.4ms"],
];
let logIndex = 0;

const clamp = (v, lo, hi) => Math.min(hi, Math.max(lo, v));
const round1 = (v) => Math.round(v * 10) / 10;

function simulate() {
  const now = Date.now();
  const t = now / 1000;
  tickCount++;
  const spike = Math.sin(t / 19) > 0.972 ? 1 : 0;

  const cpuTarget = 39 + 14 * Math.sin(t / 12) + 6 * Math.sin(t / 3.4) + spike * 22;
  cpu = clamp(cpu + (cpuTarget - cpu) * 0.16 + (Math.random() - 0.5) * 4.5, 5, 97);

  const memTarget = 60 + 9 * Math.sin(t / 23) + spike * 4;
  mem = clamp(mem + (memTarget - mem) * 0.06 + (Math.random() - 0.5) * 0.7, 38, 90);

  const rpsTarget = 520 + 170 * Math.sin(t / 9) + 65 * Math.sin(t / 2.2) - spike * 60;
  rps = clamp(rps + (rpsTarget - rps) * 0.28 + (Math.random() - 0.5) * 38, 110, 1200);

  const latTarget = 20 + 9 * Math.sin(t / 7) + spike * 46;
  latency = clamp(latency + (latTarget - latency) * 0.22 + (Math.random() - 0.5) * 3, 6, 150);

  const sample = {
    ts: now,
    cpu: round1(cpu),
    mem: round1(mem),
    rps: Math.round(rps),
    latency: round1(latency),
    p95: round1(latency * 1.85 + 2 + Math.random() * 4),
    clients: subscribers.size,
  };
  series.push(sample);
  if (series.length > SERIES_MAX) series.shift();

  broadcast("metrics", sample);
  if (tickCount % 4 === 0) {
    const line = LOG_LINES[logIndex++ % LOG_LINES.length];
    broadcast("log", {
      ts: now,
      level: line[0],
      msg: line[1],
      events: totalEvents,
    });
  }
}

function frame(event, data) {
  return `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
}

function writeRaw(sub, text) {
  if (sub.closed) return true;
  totalEvents++;
  sub.sent++;
  try {
    return sub.res.write(text);
  } catch {
    cleanup(sub);
    return true;
  }
}

function sendFrame(sub, text) {
  if (sub.closed) return false;
  // Slow consumers: skip non-critical broadcast frames instead of growing.
  if (sub.res.writableLength > 512 * 1024) {
    sub.dropped++;
    return true;
  }
  return writeRaw(sub, text);
}

function broadcast(event, data) {
  if (!subscribers.size) return;
  const text = frame(event, data);
  for (const sub of subscribers) sendFrame(sub, text);
}

function cleanup(sub) {
  if (sub.closed) return;
  sub.closed = true;
  subscribers.delete(sub);
  clearInterval(sub.pinger);
}

function sendBurst(sub, total) {
  let i = 0;
  const started = Date.now();
  let draining = false;
  const chunkFrame = (from, count) => {
    let out = "";
    for (let j = 0; j < count; j++) {
      out += `event: burst\ndata: {"i":${from + j},"v":${Math.round(Math.random() * 10000) / 100}}\n\n`;
    }
    return out;
  };
  const pump = () => {
    if (sub.closed) return;
    while (i < total) {
      const take = Math.min(25, total - i);
      const ok = writeRaw(sub, chunkFrame(i, take));
      if (sub.closed) return;
      i += take;
      if (!ok) {
        draining = true;
        sub.res.once("drain", () => {
          draining = false;
          pump();
        });
        return;
      }
    }
    if (!draining) {
      writeRaw(sub, frame("burst-done", { count: total, ms: Date.now() - started }));
    }
  };
  pump();
}

function handleEvents(req, res, url) {
  const burstParam = Number(url.searchParams.get("burst") || 0);
  const burst = Number.isFinite(burstParam)
    ? Math.max(0, Math.min(10000, Math.floor(burstParam)))
    : 0;

  res.writeHead(200, {
    "Content-Type": "text/event-stream; charset=utf-8",
    "Cache-Control": "no-cache, no-transform",
    Connection: "keep-alive",
    "X-Accel-Buffering": "no",
  });
  if (res.socket) res.socket.setNoDelay(true);

  const sub = { res, sent: 0, dropped: 0, closed: false, pinger: null };
  totalSubscribes++;
  if (burst) burstRequests++;

  sub.closed = false;
  const snapshot = {
    current: series.length ? series[series.length - 1] : null,
    series: series.slice(-120),
    totals: {
      events: totalEvents,
      subscribes: totalSubscribes,
      bursts: burstRequests,
      uptime: Math.floor((Date.now() - startedAt) / 1000),
      tickMs: TICK_MS,
    },
  };
  res.write("retry: 1500\n\n");
  res.write(frame("snapshot", snapshot));
  subscribers.add(sub);

  sub.pinger = setInterval(() => {
    // SSE comment keeps idle proxies honest; C proxy treats it as stream bytes.
    if (!sub.closed) res.write(`: keep-alive ${Date.now()}\n\n`);
  }, 15000);

  if (burst) sendBurst(sub, burst);

  res.on("close", () => cleanup(sub));
  res.on("error", () => cleanup(sub));
  req.on("error", () => cleanup(sub));
}

function json(res, status, data) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(body),
    "Cache-Control": "no-store",
  });
  res.end(body);
}

const server = http.createServer((req, res) => {
  let url;
  try {
    url = new URL(req.url, "http://localhost");
  } catch {
    json(res, 400, { error: "bad request" });
    return;
  }
  if (req.method !== "GET" && req.method !== "HEAD") {
    json(res, 405, { error: "method not allowed" });
    return;
  }
  if (url.pathname === "/events") {
    handleEvents(req, res, url);
    return;
  }
  if (url.pathname === "/api/state") {
    json(res, 200, {
      current: series.length ? series[series.length - 1] : null,
      series: series.slice(-120),
      totals: {
        events: totalEvents,
        subscribes: totalSubscribes,
        bursts: burstRequests,
        active: subscribers.size,
        uptime: Math.floor((Date.now() - startedAt) / 1000),
        tickMs: TICK_MS,
      },
    });
    return;
  }
  if (url.pathname === "/api/health") {
    json(res, 200, {
      ok: true,
      uptime: Math.floor((Date.now() - startedAt) / 1000),
      subscribers: subscribers.size,
      events: totalEvents,
    });
    return;
  }
  json(res, 404, { error: "not found" });
});

setInterval(simulate, TICK_MS);

server.on("error", (err) => {
  console.error(`sse-dashboard backend error: ${err.message}`);
  process.exit(1);
});

server.listen(PORT, HOST, () => {
  console.log(`sse-dashboard backend listening on ${HOST}:${PORT}`);
});

function shutdown() {
  for (const sub of subscribers) {
    try {
      sub.res.end();
    } catch {
      /* ignore */
    }
    cleanup(sub);
  }
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 300).unref();
}
process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
