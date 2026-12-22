#!/usr/bin/env node
/* make-icons.js — renders the PWA manifest icons (192 & 512 px PNG) without
 * any image library: raw RGBA scanlines -> zlib -> PNG chunks with CRC32.
 * Run: node make-icons.js  (writes ../public/assets/pwa-icon-{192,512}.png)
 */
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function chunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length);
  const body = Buffer.concat([Buffer.from(type, 'ascii'), data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(body));
  return Buffer.concat([len, body, crc]);
}

function png(width, height, pixel) {
  const stride = 1 + width * 4;
  const raw = Buffer.alloc(height * stride);
  for (let y = 0; y < height; y++) {
    raw[y * stride] = 0; // filter: none
    for (let x = 0; x < width; x++) {
      const [r, g, b, a] = pixel(x / width, y / height);
      const o = y * stride + 1 + x * 4;
      raw[o] = r; raw[o + 1] = g; raw[o + 2] = b; raw[o + 3] = a;
    }
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8;  // bit depth
  ihdr[9] = 6;  // colour type RGBA
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk('IHDR', ihdr),
    chunk('IDAT', zlib.deflateSync(raw, { level: 9 })),
    chunk('IEND', Buffer.alloc(0)),
  ]);
}

/* Pixel shader in normalised coords: dark rounded tile + amber padlock glyph. */
function iconPixel(u, v) {
  // rounded-tile background
  const rx = 0.5, ry = 0.5;
  const inTile = roundDist(u, v, rx, ry, 0.5, 0.5, 0.16) <= 0;
  if (!inTile) return [0, 0, 0, 0];

  // vertical sheen on the tile
  const sheen = 14 + 10 * (1 - v);
  let [r, g, b] = [11 + sheen * 0.4, 13 + sheen * 0.4, 26 + sheen * 0.5];

  // padlock: shackle arch above the body
  const cx = 0.5, cy = 0.47;
  const dx = u - cx, dy = v - cy;
  const d = Math.hypot(dx, dy);
  const shackle = v <= 0.475 && d >= 0.115 && d <= 0.175;
  // body: rounded rect
  const body = roundDist(u, v, 0.5, 0.615, 0.235, 0.135, 0.05) <= 0;
  // keyhole: small dark circle in the body
  const hole = Math.hypot(u - 0.5, v - 0.6) <= 0.035 || (Math.abs(u - 0.5) <= 0.018 && v > 0.6 && v < 0.68);

  if (shackle || body) {
    if (hole) return [16, 12, 8, 255];
    // amber with a soft top-light
    const lift = shackle ? 18 : 26 * (1 - (v - 0.47) / 0.3);
    return [251 - lift * 0.2, 191 - lift * 0.35, 36 + lift * 0.4, 255];
  }
  return [r, g, b, 255];
}

/* signed distance-ish test for a rounded rectangle centred at (cx,cy) */
function roundDist(u, v, cx, cy, hw, hh, rad) {
  const qx = Math.abs(u - cx) - (hw - rad);
  const qy = Math.abs(v - cy) - (hh - rad);
  const ox = Math.max(qx, 0), oy = Math.max(qy, 0);
  return Math.hypot(ox, oy) + Math.min(Math.max(qx, qy), 0) - rad;
}

const outDir = path.join(__dirname, '..', 'public', 'assets');
for (const size of [192, 512]) {
  const buf = png(size, size, iconPixel);
  const file = path.join(outDir, `pwa-icon-${size}.png`);
  fs.writeFileSync(file, buf);
  console.log(`wrote ${file} (${buf.length} bytes)`);
}