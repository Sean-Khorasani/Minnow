/* wasm-lab.worker.js — off-main-thread Mandelbrot engine for wasm-lab.html.
 *
 * Fetches the freestanding C kernel (assets/mandel.wasm, built by
 * wasm/build.sh with clang --target=wasm32 + wasm-ld) and runs the entire
 * escape-count loop inside WebAssembly. The main thread never does per-pixel
 * math — it only receives finished shade bytes and blits them to a canvas.
 *
 * Protocol (postMessage):
 *   main -> worker  {type:'init', url}
 *   worker -> main  {type:'ready', moduleBytes, compileMs, memoryBytes}
 *   main -> worker  {type:'render', token, width, height, cx, cy, scale, maxIter}
 *   worker -> main  {type:'frame', token, ms, total, escaped, width, height, shades}
 *                   (shades is a transferred ArrayBuffer: width*height bytes)
 */
let ex = null; // exported wasm functions + memory
let pendingRender = null; // latest render request, applied once the module is ready

async function loadModule(url) {
  const t0 = performance.now();
  const resp = await fetch(url, { credentials: 'same-origin' });
  if (!resp.ok) throw new Error(`GET ${url} -> HTTP ${resp.status}`);

  let instance, moduleBytes = null;
  const ct = resp.headers.get('content-type') || '';
  if (ct.includes('application/wasm') && typeof WebAssembly.instantiateStreaming === 'function') {
    // Streaming path: the module is compiled while it downloads. This only
    // works because the C server labels .wasm as application/wasm.
    ({ instance } = await WebAssembly.instantiateStreaming(resp, {}));
    const cl = parseInt(resp.headers.get('content-length'), 10);
    moduleBytes = Number.isFinite(cl) ? cl : null;
  } else {
    const buf = await resp.arrayBuffer();
    moduleBytes = buf.byteLength;
    ({ instance } = await WebAssembly.instantiate(buf, {}));
  }
  return { exports: instance.exports, moduleBytes, compileMs: performance.now() - t0 };
}

async function doRender(msg) {
  const { token, width, height, cx, cy, scale, maxIter } = msg;
  const t0 = performance.now();
  if (ex.setup(width, height) !== 0) throw new Error('frame buffer too small');
  for (let y = 0; y < height; y++) ex.render_row(y, cx, cy, scale, maxIter);
  const ms = performance.now() - t0;

  // Zero-copy-ish handoff: copy the framebuffer out of linear memory and
  // transfer the copy, so neither side keeps a stale view.
  const base = ex.fb_ptr();
  const view = new Uint8Array(ex.memory.buffer, base, width * height);
  const copy = view.slice();
  postMessage({
    type: 'frame',
    token,
    ms,
    total: ex.total(), // BigInt
    escaped: ex.escaped(),
    width,
    height,
    shades: copy.buffer,
  }, [copy.buffer]);
}

self.onmessage = async (e) => {
  const msg = e.data;
  try {
    if (msg.type === 'init') {
      const { exports, moduleBytes, compileMs } = await loadModule(msg.url);
      ex = exports;
      postMessage({
        type: 'ready',
        moduleBytes,
        compileMs,
        memoryBytes: ex.memory.buffer.byteLength,
      });
      if (pendingRender) {
        const queued = pendingRender;
        pendingRender = null;
        await doRender(queued);
      }
    } else if (msg.type === 'render') {
      if (!ex) {
        pendingRender = msg; // module still downloading/compiling
        return;
      }
      await doRender(msg);
    }
  } catch (err) {
    postMessage({
      type: 'error',
      token: msg && msg.token,
      message: String((err && err.message) || err),
    });
  }
};