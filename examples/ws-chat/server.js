#!/usr/bin/env node
/* ws-chat backend — raw RFC 6455 frame server, zero npm dependencies.
 *
 * Minnow terminates the HTTP upgrade and sends this server
 * one preamble line:  MFWS/1 <target> <client>\n
 * After that the connection carries WebSocket frames only. Clients are
 * masked (RFC 6455); server frames are unmasked. Rooms/history live in RAM.
 */
"use strict";

const net = require("node:net");

const PORT = Number(process.argv[2] || 4000);
const HOST = "127.0.0.1";
const MAX_MSG = 64 * 1024;
const MAX_BUF = 256 * 1024;
const HISTORY_LIMIT = 60;
const EMOJI = new Set(["🔥", "❤️", "😂", "👍", "🎉", "👀"]);

const rooms = new Map(); // room -> { clients: Set<Client>, history: [] }
let nextId = 1;

function getRoom(name) {
  let room = rooms.get(name);
  if (!room) {
    room = { clients: new Set(), history: [] };
    rooms.set(name, room);
  }
  return room;
}

function encodeFrame(opcode, payload) {
  const len = payload.length;
  let header;
  if (len < 126) {
    header = Buffer.from([0x80 | opcode, len]);
  } else if (len < 65536) {
    header = Buffer.allocUnsafe(4);
    header[0] = 0x80 | opcode;
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.allocUnsafe(10);
    header[0] = 0x80 | opcode;
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([header, payload]);
}

function send(client, opcode, payload) {
  if (client.dead || client.socket.destroyed) return;
  if (client.socket.writableLength > 2 * 1024 * 1024) {
    finish(client, 1008, "slow consumer");
    return;
  }
  client.socket.write(encodeFrame(opcode, payload));
}

function sendJSON(client, obj) {
  send(client, 0x1, Buffer.from(JSON.stringify(obj)));
}

function broadcast(room, obj, except) {
  const payload = Buffer.from(JSON.stringify(obj));
  const frame = encodeFrame(0x1, payload);
  for (const client of room.clients) {
    if (client === except || client.dead || client.socket.destroyed) continue;
    if (client.socket.writableLength > 2 * 1024 * 1024) {
      finish(client, 1008, "slow consumer");
      continue;
    }
    client.socket.write(frame);
  }
}

function cleanText(value, max) {
  return String(value == null ? "" : value)
    .replace(/[\u0000-\u001f\u007f\u2028\u2029]/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, max);
}

function uniqueName(room, wanted) {
  let base = cleanText(wanted, 20);
  if (base.length < 2) base = "Guest";
  const taken = new Set([...room.clients].map((c) => c.name));
  if (!taken.has(base)) return base;
  for (let i = 2; i < 1000; i++) {
    const candidate = `${base.slice(0, 17)}·${i}`;
    if (!taken.has(candidate)) return candidate;
  }
  return `${base.slice(0, 14)}·${Math.floor(Math.random() * 9000 + 1000)}`;
}

function finish(client, code, reason) {
  if (client.dead) return;
  client.dead = true;
  if (client.joined && !client.socket.destroyed) {
    const payload = Buffer.alloc(2 + Buffer.byteLength(reason || ""));
    payload.writeUInt16BE(code, 0);
    payload.write(reason || "", 2);
    try {
      client.socket.write(encodeFrame(0x8, payload));
    } catch {
      /* socket already gone */
    }
  }
  client.socket.end();
  setTimeout(() => client.socket.destroy(), 200).unref();
  leave(client);
}

function leave(client) {
  if (!client.room) return;
  const room = client.room;
  room.clients.delete(client);
  client.room = null;
  if (room.clients.size) {
    broadcast(room, {
      type: "presence",
      event: "leave",
      user: client.name,
      count: room.clients.size,
    });
  }
}

function join(client, target) {
  let roomName = "lobby";
  let wantedName = "";
  try {
    const url = new URL(target, "http://local");
    const qRoom = cleanText(url.searchParams.get("room"), 24).replace(/[^a-zA-Z0-9_-]/g, "");
    if (qRoom) roomName = qRoom;
    wantedName = url.searchParams.get("name") || "";
  } catch {
    /* defaults */
  }
  const room = getRoom(roomName);
  client.room = room;
  client.name = uniqueName(room, wantedName || "Guest");
  client.joined = true;
  room.clients.add(client);
  sendJSON(client, {
    type: "welcome",
    you: client.name,
    room: roomName,
    count: room.clients.size,
    users: [...room.clients].map((c) => c.name),
    history: room.history,
  });
  broadcast(
    room,
    {
      type: "presence",
      event: "join",
      user: client.name,
      count: room.clients.size,
      users: [...room.clients].map((c) => c.name),
    },
    client
  );
}

function handleMessage(client, obj) {
  const now = Date.now();
  if (now - client.windowStart > 1000) {
    client.windowStart = now;
    client.windowCount = 0;
  }
  if (++client.windowCount > 25) return; // flood guard
  const room = client.room;
  if (!room) return;

  switch (obj.type) {
    case "msg": {
      const text = cleanText(obj.text, 2000);
      if (!text) return;
      const message = {
        type: "msg",
        id: nextId++,
        user: client.name,
        text,
        ts: now,
        reactions: {},
      };
      room.history.push(message);
      if (room.history.length > HISTORY_LIMIT) room.history.shift();
      broadcast(room, message);
      break;
    }
    case "typing": {
      if (now - client.lastTyping < 600) return;
      client.lastTyping = now;
      broadcast(room, { type: "typing", user: client.name }, client);
      break;
    }
    case "setname": {
      const wanted = cleanText(obj.name, 20);
      if (wanted.length < 2) {
        sendJSON(client, { type: "error", message: "Name must be 2-20 characters." });
        return;
      }
      const from = client.name;
      client.name = uniqueName(room, wanted);
      for (const m of room.history) {
        if (m.user === from) m.user = client.name;
      }
      sendJSON(client, { type: "you", user: client.name });
      broadcast(room, {
        type: "rename",
        from,
        to: client.name,
        users: [...room.clients].map((c) => c.name),
      });
      break;
    }
    case "react": {
      if (!EMOJI.has(obj.emoji)) return;
      const id = Number(obj.id);
      const message = room.history.find((m) => m.id === id);
      if (!message) return;
      const users = (message.reactions[obj.emoji] ||= []);
      const at = users.indexOf(client.name);
      if (at >= 0) users.splice(at, 1);
      else users.push(client.name);
      if (!users.length) delete message.reactions[obj.emoji];
      broadcast(room, {
        type: "react",
        id,
        emoji: obj.emoji,
        users: users.slice(),
      });
      break;
    }
    case "ping":
      sendJSON(client, { type: "pong", ts: now });
      break;
    default:
      break;
  }
}

function handleFrame(client, fin, opcode, payload) {
  if (opcode >= 0x8) {
    if (!fin || payload.length > 125) {
      finish(client, 1002, "bad control frame");
      return;
    }
    if (opcode === 0x8) {
      finish(client, 1000, "");
    } else if (opcode === 0x9) {
      send(client, 0xa, payload); // ping -> pong
    }
    return;
  }
  if (opcode === 0x1 || opcode === 0x2) {
    if (client.fragment) {
      finish(client, 1002, "interleaved data frame");
      return;
    }
    if (!fin) {
      if (opcode !== 0x1) {
        finish(client, 1003, "binary not supported");
        return;
      }
      client.fragment = { chunks: [payload], size: payload.length };
      return;
    }
    if (opcode === 0x2) {
      finish(client, 1003, "binary not supported");
      return;
    }
    dispatchText(client, payload);
    return;
  }
  if (opcode === 0x0) {
    if (!client.fragment) {
      finish(client, 1002, "unexpected continuation");
      return;
    }
    client.fragment.chunks.push(payload);
    client.fragment.size += payload.length;
    if (client.fragment.size > MAX_MSG) {
      finish(client, 1009, "message too big");
      return;
    }
    if (fin) {
      const whole = Buffer.concat(client.fragment.chunks);
      client.fragment = null;
      dispatchText(client, whole);
    }
    return;
  }
  finish(client, 1002, "unknown opcode");
}

function dispatchText(client, payload) {
  const raw = payload.toString("utf8");
  let obj;
  try {
    obj = JSON.parse(raw);
  } catch {
    obj = { type: "msg", text: raw };
  }
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return;
  handleMessage(client, obj);
}

function onData(client, chunk) {
  if (client.dead) return;
  client.buffer = client.buffer.length ? Buffer.concat([client.buffer, chunk]) : chunk;
  if (client.buffer.length > MAX_BUF) {
    finish(client, 1009, "buffer overflow");
    return;
  }
  if (!client.joined) {
    const nl = client.buffer.indexOf(0x0a);
    if (nl < 0) return;
    const line = client.buffer.subarray(0, nl).toString("utf8").replace(/\r$/, "");
    const rest = client.buffer.subarray(nl + 1);
    client.buffer = Buffer.alloc(0);
    const m = /^MFWS\/1 (\S+) (\S+)$/.exec(line);
    if (!m) {
      finish(client, 1002, "bad preamble");
      return;
    }
    client.clientAddr = m[2];
    join(client, m[1]);
    if (rest.length) onData(client, rest);
    return;
  }
  // Parse as many complete client frames as are buffered.
  for (;;) {
    const b = client.buffer;
    if (b.length < 2) break;
    const fin = (b[0] & 0x80) !== 0;
    const opcode = b[0] & 0x0f;
    const masked = (b[1] & 0x80) !== 0;
    let len = b[1] & 0x7f;
    let off = 2;
    if (!masked) {
      finish(client, 1002, "client frames must be masked");
      return;
    }
    if (len === 126) {
      if (b.length < 4) break;
      len = b.readUInt16BE(2);
      off = 4;
    } else if (len === 127) {
      if (b.length < 10) break;
      const big = b.readBigUInt64BE(2);
      if (big > BigInt(MAX_MSG)) {
        finish(client, 1009, "message too big");
        return;
      }
      len = Number(big);
      off = 10;
    }
    if (len > MAX_MSG) {
      finish(client, 1009, "message too big");
      return;
    }
    const maskOff = off;
    off += 4;
    if (b.length < off + len) break;
    const payload = Buffer.allocUnsafe(len);
    for (let i = 0; i < len; i++) payload[i] = b[off + i] ^ b[maskOff + (i & 3)];
    client.buffer = b.subarray(off + len);
    handleFrame(client, fin, opcode, payload);
    if (client.dead) break;
  }
}

const server = net.createServer((socket) => {
  socket.setNoDelay(true);
  const client = {
    socket,
    buffer: Buffer.alloc(0),
    room: null,
    name: "Guest",
    joined: false,
    dead: false,
    alive: true,
    fragment: null,
    windowStart: Date.now(),
    windowCount: 0,
    lastTyping: 0,
    clientAddr: "",
  };
  socket.on("data", (chunk) => onData(client, chunk));
  socket.on("error", () => finish(client, 1006, "socket error"));
  socket.on("close", () => {
    client.dead = true;
    leave(client);
  });
  client.pinger = setInterval(() => {
    if (!client.alive) {
      finish(client, 1001, "idle");
      return;
    }
    client.alive = false;
    send(client, 0x9, Buffer.from("hb"));
  }, 25000);
  client.pong = () => {
    client.alive = true;
  };
  socket.on("data", (chunk) => {
    // Any inbound bytes count as activity; pong frames flip alive too.
    client.alive = true;
    void chunk;
  });
  socket.once("close", () => clearInterval(client.pinger));
});

server.on("error", (err) => {
  console.error(`ws-chat backend error: ${err.message}`);
  process.exit(1);
});

server.listen(PORT, HOST, () => {
  console.log(`ws-chat backend (raw RFC 6455) listening on ${HOST}:${PORT}`);
});

function shutdown() {
  for (const room of rooms.values()) {
    for (const client of room.clients) finish(client, 1001, "server shutting down");
  }
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 300).unref();
}
process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
