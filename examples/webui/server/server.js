/*
 * Sample LLM chat backend for the Minnow demo.
 *
 * Zero dependencies (node:http only). It:
 *   - reads the opencode config file (~/.config/opencode/opencode.json,
 *     override with OPENCODE_CONFIG or argv[2]) and exposes the providers
 *     and models defined there,
 *   - proxies chat completions to the configured LLM server, streaming
 *     the SSE token feed straight through to the browser,
 *   - serves the built frontend (../frontend/dist) so it can also run
 *     standalone without the C webserver in front.
 *
 * Run:  node server.js [port] [path-to-opencode.json]
 */
"use strict";

const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");

const PORT = Number(process.argv[2] || process.env.PORT || 3999);
const CONFIG_PATH =
  process.argv[3] ||
  process.env.OPENCODE_CONFIG ||
  path.join(process.env.HOME || process.env.USERPROFILE || ".",
            ".config", "opencode", "opencode.json");
const DIST = path.join(__dirname, "..", "frontend", "dist");

/* ---------- opencode config loading ---------- */

/* opencode accepts JSONC; strip // and /* *\/ comments and trailing commas
 * so plain JSON.parse can cope. Strings are respected while scanning. */
function stripJsonc(text) {
  let out = "";
  let i = 0;
  const n = text.length;
  let inStr = false;
  while (i < n) {
    const c = text[i];
    if (inStr) {
      out += c;
      if (c === "\\") { out += text[i + 1] || ""; i += 2; continue; }
      if (c === '"') inStr = false;
      i++;
      continue;
    }
    if (c === '"') { out += c; inStr = true; i++; continue; }
    if (c === "}" || c === "]") {
      /* JSONC compat: drop a trailing comma before a closing bracket. */
      let j = out.length;
      while (j > 0 && /\s/.test(out[j - 1])) j--;
      if (j > 0 && out[j - 1] === ",") out = out.slice(0, j - 1);
      out += c;
      i++;
      continue;
    }
    if (c === "/" && text[i + 1] === "/") {
      while (i < n && text[i] !== "\n") i++;
      continue;
    }
    if (c === "/" && text[i + 1] === "*") {
      i += 2;
      while (i < n && !(text[i] === "*" && text[i + 1] === "/")) i++;
      i += 2;
      continue;
    }
    out += c;
    i++;
  }
  return out;
}

function loadConfig() {
  try {
    const raw = fs.readFileSync(CONFIG_PATH, "utf8");
    const cfg = JSON.parse(stripJsonc(raw));
    const providers = [];
    for (const [id, p] of Object.entries(cfg.provider || {})) {
      const models = Object.entries((p.models) || {}).map(([mid, m]) => ({
        id: mid,
        name: (m && m.name) || mid,
        context: (m && m.limit && m.limit.context) || 0,
        output: (m && m.limit && m.limit.output) || 0,
      }));
      providers.push({
        id,
        name: (p && p.name) || id,
        baseURL: ((p && p.options && p.options.baseURL) || "").replace(/\/+$/, ""),
        models,
      });
    }
    return { ok: true, providers, path: CONFIG_PATH };
  } catch (err) {
    return { ok: false, error: String(err.message || err), path: CONFIG_PATH, providers: [] };
  }
}

/* ---------- tiny static file server for the built frontend ---------- */

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".woff2": "font/woff2",
};

function serveStatic(req, res, urlPath) {
  let file;
  try {
    file = path.normalize(path.join(DIST, decodeURIComponent(urlPath)));
  } catch {
    file = "";
  }
  if (!file.startsWith(DIST)) {
    res.writeHead(403).end("forbidden");
    return;
  }
  fs.readFile(file, (err, data) => {
    if (err) {
      /* SPA fallback: unknown paths get index.html */
      if (path.extname(urlPath)) {
        res.writeHead(404, { "Content-Type": "text/plain" }).end("not found");
        return;
      }
      fs.readFile(path.join(DIST, "index.html"), (err2, html) => {
        if (err2) {
          res.writeHead(404, { "Content-Type": "text/plain" }).end("not found");
          return;
        }
        res.writeHead(200, {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-cache",
        }).end(html);
      });
      return;
    }
    res.writeHead(200, {
      "Content-Type": MIME[path.extname(file)] || "application/octet-stream",
      "Cache-Control": "no-cache",
    }).end(data);
  });
}

/* ---------- chat streaming proxy ---------- */

function readBody(req, limit, cb) {
  let size = 0;
  const chunks = [];
  req.on("data", (c) => {
    size += c.length;
    if (size > limit) {
      req.destroy();
      return;
    }
    chunks.push(c);
  });
  req.on("end", () => cb(Buffer.concat(chunks)));
  req.on("error", () => req.destroy());
}

function handleChat(req, res) {
  const state = loadConfig();
  readBody(req, 8 * 1024 * 1024, (body) => {
    let payload;
    try {
      payload = JSON.parse(body.toString("utf8"));
    } catch {
      res.writeHead(400, { "Content-Type": "application/json" })
         .end(JSON.stringify({ error: "invalid JSON body" }));
      return;
    }
    const provider = state.providers.find((p) => p.id === payload.provider);
    if (!provider) {
      res.writeHead(400, { "Content-Type": "application/json" })
         .end(JSON.stringify({ error: "unknown provider: " + payload.provider }));
      return;
    }
    if (!provider.baseURL) {
      res.writeHead(502, { "Content-Type": "application/json" })
         .end(JSON.stringify({ error: "provider has no baseURL in opencode config" }));
      return;
    }

    const upstreamUrl = provider.baseURL + "/chat/completions";
    const upstreamReq = http.request(
      upstreamUrl,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "text/event-stream",
          Authorization: "Bearer " + (payload.apiKey || "ollama"),
        },
      },
      (up) => {
        res.writeHead(up.statusCode, {
          "Content-Type": up.headers["content-type"] || "text/event-stream",
          "Cache-Control": "no-cache",
          "Connection": "keep-alive",
          "X-Accel-Buffering": "no",
          "Access-Control-Allow-Origin": "*",
        });
        /* Stream the token feed through verbatim: zero copying overhead,
         * the browser sees live tokens as the model produces them. */
        up.on("data", (c) => { if (!res.writableEnded) res.write(c); });
        up.on("end", () => res.end());
        up.on("error", () => { if (!res.writableEnded) res.end(); });
      }
    );
    upstreamReq.on("error", (err) => {
      if (!res.headersSent) {
        res.writeHead(502, { "Content-Type": "application/json" });
      }
      if (!res.writableEnded) {
        res.end(JSON.stringify({ error: "upstream error: " + err.message }));
      }
    });
    upstreamReq.end(JSON.stringify({ ...payload, stream: true }));
    /* Client gone? Node fires IncomingMessage "close" as soon as the body is
     * consumed, so detect the abort on the response instead: it closes early
     * (writableEnded false) only when the client disconnected. */
    res.on("close", () => {
      if (!res.writableEnded) upstreamReq.destroy();
    });
  });
}

/* ---------- router ---------- */

const server = http.createServer((req, res) => {
  const url = new URL(req.url, "http://x");
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");

  if (req.method === "OPTIONS") {
    res.writeHead(204).end();
    return;
  }
  if (url.pathname === "/api/health") {
    res.writeHead(200, { "Content-Type": "application/json" })
       .end(JSON.stringify({ ok: true }));
    return;
  }
  if (url.pathname === "/api/config") {
    const state = loadConfig();
    res.writeHead(200, { "Content-Type": "application/json" })
       .end(JSON.stringify({
         ok: state.ok,
         path: state.path,
         error: state.error || null,
         providers: state.providers,
       }));
    return;
  }
  if (url.pathname === "/api/chat" && req.method === "POST") {
    handleChat(req, res);
    return;
  }
  if (url.pathname.startsWith("/api/")) {
    res.writeHead(404, { "Content-Type": "application/json" })
       .end(JSON.stringify({ error: "no such API route" }));
    return;
  }
  if (req.method === "GET" || req.method === "HEAD") {
    serveStatic(req, res, url.pathname === "/" ? "/index.html" : url.pathname);
    return;
  }
  res.writeHead(405).end("method not allowed");
});

server.listen(PORT, "127.0.0.1", () => {
  const state = loadConfig();
  console.log(`chat backend listening on http://127.0.0.1:${PORT}`);
  console.log(`opencode config: ${state.path} (${state.ok ? state.providers.length + " provider(s)" : "LOAD FAILED: " + state.error})`);
  for (const p of state.providers)
    console.log(`  provider ${p.id}: ${p.models.length} model(s) via ${p.baseURL || "(no baseURL)"}`);
});