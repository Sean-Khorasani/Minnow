"use strict";
/* MF Pulse — SSE dashboard client. One EventSource drives every chart;
 * a second EventSource measures a 1,500-frame burst stream. */
(() => {
  const SERIES_MAX = 180;
  const BURST_N = 1500;
  const MONO = '10px "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace';
  const $ = (id) => document.getElementById(id);
  const el = {
    connPill: $("connPill"), connText: $("connText"), stressBtn: $("stressBtn"),
    statCpu: $("statCpu"), statMem: $("statMem"), statRps: $("statRps"),
    statP95: $("statP95"), statEvents: $("statEvents"), statClients: $("statClients"),
    statCpuTrend: $("statCpuTrend"), statMemTrend: $("statMemTrend"),
    statRpsTrend: $("statRpsTrend"), statP95Trend: $("statP95Trend"),
    rpsBadge: $("rpsBadge"), footTick: $("footTick"),
    logList: $("logList"), toast: $("toast"),
    chartMain: $("chartMain"), chartLat: $("chartLat"), chartRps: $("chartRps"),
    burstBadge: $("burstBadge"), burstCount: $("burstCount"), burstBar: $("burstBar"),
    burstStatus: $("burstStatus"), burstTime: $("burstTime"),
  };

  const state = { series: [], current: null, totals: {}, received: 0 };
  let logPinned = true;
  let toastTimer = null;
  let drawQueued = false;
  let stress = null;
  let streamWasOpen = false;

  /* ---------- ui helpers ---------- */

  function toast(text) {
    el.toast.textContent = text;
    el.toast.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.toast.classList.remove("show"), 2600);
  }

  function setConn(open, text) {
    el.connPill.dataset.state = open ? "open" : "connecting";
    el.connText.textContent = text;
  }

  function setTrend(node, cur, prev, invert = false) {
    if (!node) return;
    if (prev == null || !Number.isFinite(prev)) {
      node.textContent = "";
      node.className = "trend";
      return;
    }
    const delta = cur - prev;
    if (Math.abs(delta) < 0.05) {
      node.textContent = "±0";
      node.className = "trend";
      return;
    }
    const up = delta > 0;
    const good = invert ? !up : up;
    node.textContent = `${up ? "▲" : "▼"} ${Math.abs(delta).toFixed(1)}`;
    node.className = "trend " + (good ? "up" : "down");
  }

  function updateEventsStat() {
    el.statEvents.textContent = state.received.toLocaleString();
  }

  function updateStats() {
    const cur = state.current;
    if (!cur) return;
    const prev = state.series.length >= 2 ? state.series[state.series.length - 2] : null;
    el.statCpu.textContent = Number(cur.cpu).toFixed(1);
    el.statMem.textContent = Number(cur.mem).toFixed(1);
    el.statRps.textContent = Math.round(cur.rps).toLocaleString();
    el.statP95.textContent = Number(cur.p95).toFixed(1);
    el.statClients.textContent = String(cur.clients ?? "—");
    el.rpsBadge.textContent = `${Math.round(cur.rps)} rps`;
    setTrend(el.statCpuTrend, cur.cpu, prev && prev.cpu);
    setTrend(el.statMemTrend, cur.mem, prev && prev.mem);
    setTrend(el.statRpsTrend, cur.rps, prev && prev.rps);
    setTrend(el.statP95Trend, cur.p95, prev && prev.p95, true);
    updateEventsStat();
  }

  /* ---------- event log ---------- */

  const timeFmt = new Intl.DateTimeFormat(undefined, {
    hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit",
  });

  function addLog(entry) {
    const li = document.createElement("li");
    const time = document.createElement("span");
    time.className = "log-time";
    time.textContent = timeFmt.format(new Date(entry.ts || Date.now()));
    const level = document.createElement("span");
    const lvl = entry.level === "warn" ? "warn" : entry.level === "local" ? "local" : "info";
    level.className = "log-lvl " + lvl;
    level.textContent = lvl;
    const msg = document.createElement("span");
    msg.className = "log-msg";
    msg.textContent = entry.msg || "";
    li.append(time, level, msg);
    el.logList.append(li);
    while (el.logList.children.length > 70) el.logList.firstElementChild.remove();
    if (logPinned) el.logList.scrollTop = el.logList.scrollHeight;
  }

  el.logList.addEventListener("scroll", () => {
    logPinned =
      el.logList.scrollHeight - el.logList.scrollTop - el.logList.clientHeight < 32;
  });

  /* ---------- SSE stream ---------- */

  const es = new EventSource("/events");

  es.onopen = () => {
    setConn(true, "Live stream");
    addLog({
      level: "local",
      msg: streamWasOpen
        ? "EventSource reconnected · retry 1500 ms"
        : "EventSource open · text/event-stream",
    });
    streamWasOpen = true;
  };

  es.onerror = () => {
    setConn(false, "Reconnecting…");
    if (streamWasOpen) {
      streamWasOpen = false;
      addLog({ level: "local", msg: "stream interrupted · browser retrying" });
    }
  };

  es.addEventListener("snapshot", (event) => {
    let data;
    try {
      data = JSON.parse(event.data);
    } catch {
      return;
    }
    state.series = Array.isArray(data.series) ? data.series : [];
    state.current = data.current || state.series[state.series.length - 1] || null;
    state.totals = data.totals || {};
    if (state.totals.tickMs) el.footTick.textContent = `${state.totals.tickMs} ms`;
    updateStats();
    addLog({
      level: "local",
      msg: `snapshot · ${state.series.length} samples replayed · tick ${state.totals.tickMs || 250} ms`,
    });
    scheduleDraw();
  });

  es.addEventListener("metrics", (event) => {
    let data;
    try {
      data = JSON.parse(event.data);
    } catch {
      return;
    }
    state.received++;
    state.current = data;
    state.series.push(data);
    if (state.series.length > SERIES_MAX) state.series.shift();
    updateStats();
    scheduleDraw();
  });

  es.addEventListener("log", (event) => {
    let data;
    try {
      data = JSON.parse(event.data);
    } catch {
      return;
    }
    state.received++;
    addLog({ ts: data.ts, level: data.level, msg: data.msg });
    updateEventsStat();
  });

  /* ---------- stress tunnel ---------- */

  function startStress() {
    if (stress) return;
    const started = performance.now();
    let count = 0;

    el.stressBtn.disabled = true;
    el.burstCount.textContent = "0";
    el.burstBar.style.width = "0%";
    el.burstTime.textContent = "";
    el.burstBadge.textContent = "streaming";
    el.burstBadge.className = "badge amber";
    el.burstStatus.textContent = `Opening second EventSource → /events?burst=${BURST_N} …`;

    const src = new EventSource(`/events?burst=${BURST_N}`);

    const finish = (ms, ok, why) => {
      if (!stress) return;
      clearTimeout(stress.timer);
      try {
        src.close();
      } catch {
        /* already closed */
      }
      stress = null;
      el.stressBtn.disabled = false;
      const secs = Math.max(ms, 1) / 1000;
      el.burstBadge.textContent = ok ? "done" : "error";
      el.burstBadge.className = "badge " + (ok ? "violet" : "amber");
      el.burstStatus.textContent = ok
        ? `${count.toLocaleString()} frames in ${Math.round(ms)} ms · ${Math.round(count / secs).toLocaleString()} events/s · stream closed`
        : why || "Burst stream failed.";
      el.burstTime.textContent = ok ? `elapsed ${Math.round(ms)} ms` : "";
      addLog({
        level: ok ? "info" : "warn",
        msg: `burst stream · ${count}/${BURST_N} frames in ${Math.round(ms)} ms`,
      });
      if (ok) toast(`Burst complete — ${count.toLocaleString()} SSE frames in ${Math.round(ms)} ms`);
    };

    src.addEventListener("burst", () => {
      if (!stress) return;
      count++;
      state.received++;
      el.burstCount.textContent = count.toLocaleString();
      el.burstBar.style.width = `${(count / BURST_N) * 100}%`;
      updateEventsStat();
    });

    src.addEventListener("burst-done", (event) => {
      let ms = performance.now() - started;
      try {
        ms = JSON.parse(event.data).ms ?? ms;
      } catch {
        /* keep client timing */
      }
      finish(ms, true);
    });

    src.onerror = () => {
      if (stress) finish(performance.now() - started, false, "Burst stream error — is the backend running?");
    };

    stress = {
      src,
      timer: setTimeout(() => {
        if (stress) finish(performance.now() - started, false, "Burst timed out after 10s");
      }, 10000),
    };
  }

  el.stressBtn.addEventListener("click", startStress);

  /* ---------- canvas charts ---------- */

  const dpr = Math.min(window.devicePixelRatio || 1, 2);

  function prep(canvas) {
    const rect = canvas.getBoundingClientRect();
    if (rect.width < 2 || rect.height < 2) return null;
    const w = Math.round(rect.width);
    const h = Math.round(rect.height);
    if (canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(h * dpr)) {
      canvas.width = Math.round(w * dpr);
      canvas.height = Math.round(h * dpr);
    }
    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);
    return { ctx, w, h };
  }

  function pathSmooth(ctx, pts) {
    ctx.moveTo(pts[0].x, pts[0].y);
    for (let i = 1; i < pts.length - 1; i++) {
      const mx = (pts[i].x + pts[i + 1].x) / 2;
      const my = (pts[i].y + pts[i + 1].y) / 2;
      ctx.quadraticCurveTo(pts[i].x, pts[i].y, mx, my);
    }
    ctx.lineTo(pts[pts.length - 1].x, pts[pts.length - 1].y);
  }

  function drawGrid(ctx, padL, padT, pw, ph, rows, labels) {
    ctx.lineWidth = 1;
    for (let i = 0; i <= rows; i++) {
      const y = padT + (ph * i) / rows;
      ctx.strokeStyle = "rgba(148,180,230,0.08)";
      ctx.beginPath();
      ctx.moveTo(padL, y);
      ctx.lineTo(padL + pw, y);
      ctx.stroke();
      if (labels) {
        ctx.fillStyle = "rgba(143,162,194,0.72)";
        ctx.font = MONO;
        ctx.textAlign = "right";
        ctx.textBaseline = "middle";
        ctx.fillText(labels[i], padL - 7, y);
      }
    }
  }

  function emptyChart(ctx, w, h) {
    ctx.fillStyle = "rgba(143,162,194,0.6)";
    ctx.font = '12px "Inter", system-ui, sans-serif';
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText("Waiting for stream…", w / 2, h / 2);
  }

  function drawMain() {
    const p = prep(el.chartMain);
    if (!p) return;
    const { ctx, w, h } = p;
    const padL = 34, padR = 12, padT = 12, padB = 22;
    const pw = w - padL - padR;
    const ph = h - padT - padB;
    drawGrid(ctx, padL, padT, pw, ph, 4, ["100", "75", "50", "25", "0"]);

    ctx.fillStyle = "rgba(95,113,147,0.9)";
    ctx.font = MONO;
    ctx.textBaseline = "top";
    const xLabels = ["-45s", "-30s", "-15s", "now"];
    for (let i = 0; i < xLabels.length; i++) {
      ctx.textAlign = i === 0 ? "left" : i === xLabels.length - 1 ? "right" : "center";
      ctx.fillText(xLabels[i], padL + (pw * i) / (xLabels.length - 1), padT + ph + 6);
    }

    const data = state.series.slice(-SERIES_MAX);
    if (!data.length) {
      emptyChart(ctx, w, h);
      return;
    }
    const offset = SERIES_MAX - data.length;
    const xAt = (i) => padL + ((offset + i) / (SERIES_MAX - 1)) * pw;
    const yAt = (v) => padT + ph * (1 - Math.max(0, Math.min(100, v)) / 100);

    const series = (key, color, fills) => {
      const pts = data.map((d, i) => ({ x: xAt(i), y: yAt(d[key]) }));
      ctx.beginPath();
      pathSmooth(ctx, pts);
      ctx.lineTo(pts[pts.length - 1].x, padT + ph);
      ctx.lineTo(pts[0].x, padT + ph);
      ctx.closePath();
      const g = ctx.createLinearGradient(0, padT, 0, padT + ph);
      g.addColorStop(0, fills[0]);
      g.addColorStop(1, fills[1]);
      ctx.fillStyle = g;
      ctx.fill();

      ctx.beginPath();
      pathSmooth(ctx, pts);
      ctx.strokeStyle = color;
      ctx.lineWidth = 2;
      ctx.lineJoin = "round";
      ctx.lineCap = "round";
      ctx.shadowColor = color;
      ctx.shadowBlur = 10;
      ctx.stroke();
      ctx.shadowBlur = 0;

      const last = pts[pts.length - 1];
      ctx.beginPath();
      ctx.arc(last.x, last.y, 3, 0, Math.PI * 2);
      ctx.fillStyle = color;
      ctx.shadowColor = color;
      ctx.shadowBlur = 14;
      ctx.fill();
      ctx.shadowBlur = 0;
    };

    series("mem", "#818cf8", ["rgba(129,140,248,0.24)", "rgba(129,140,248,0)"]);
    series("cpu", "#22d3ee", ["rgba(34,211,238,0.28)", "rgba(34,211,238,0)"]);
  }

  function drawLatency() {
    const p = prep(el.chartLat);
    if (!p) return;
    const { ctx, w, h } = p;
    const padL = 34, padR = 10, padT = 10, padB = 10;
    const pw = w - padL - padR;
    const ph = h - padT - padB;
    const data = state.series.slice(-90);
    let rawMax = 40;
    for (const d of data) rawMax = Math.max(rawMax, d.p95 || 0);
    const niceMax = Math.ceil(rawMax / 20) * 20;
    drawGrid(ctx, padL, padT, pw, ph, 2, [String(niceMax), String(niceMax / 2), "0"]);
    if (!data.length) {
      emptyChart(ctx, w, h);
      return;
    }
    const offset = 90 - data.length;
    const xAt = (i) => padL + ((offset + i) / 89) * pw;
    const yAt = (v) => padT + ph * (1 - Math.min(1, v / niceMax));

    const p50 = data.map((d, i) => ({ x: xAt(i), y: yAt(d.latency) }));
    ctx.beginPath();
    pathSmooth(ctx, p50);
    ctx.lineTo(p50[p50.length - 1].x, padT + ph);
    ctx.lineTo(p50[0].x, padT + ph);
    ctx.closePath();
    const g = ctx.createLinearGradient(0, padT, 0, padT + ph);
    g.addColorStop(0, "rgba(251,191,36,0.3)");
    g.addColorStop(1, "rgba(251,191,36,0)");
    ctx.fillStyle = g;
    ctx.fill();

    ctx.beginPath();
    pathSmooth(ctx, p50);
    ctx.strokeStyle = "#fbbf24";
    ctx.lineWidth = 2;
    ctx.shadowColor = "#fbbf24";
    ctx.shadowBlur = 10;
    ctx.stroke();
    ctx.shadowBlur = 0;

    const p95 = data.map((d, i) => ({ x: xAt(i), y: yAt(d.p95) }));
    ctx.beginPath();
    pathSmooth(ctx, p95);
    ctx.strokeStyle = "#f472b6";
    ctx.lineWidth = 1.5;
    ctx.setLineDash([4, 4]);
    ctx.stroke();
    ctx.setLineDash([]);
  }

  function drawRps() {
    const p = prep(el.chartRps);
    if (!p) return;
    const { ctx, w, h } = p;
    const padL = 34, padR = 10, padT = 10, padB = 10;
    const pw = w - padL - padR;
    const ph = h - padT - padB;
    const data = state.series.slice(-50);
    let rawMax = 200;
    for (const d of data) rawMax = Math.max(rawMax, d.rps || 0);
    const niceMax = Math.ceil(rawMax / 100) * 100;
    drawGrid(ctx, padL, padT, pw, ph, 2, [String(niceMax), String(niceMax / 2), "0"]);
    if (!data.length) {
      emptyChart(ctx, w, h);
      return;
    }
    const offset = 50 - data.length;
    const slot = pw / 50;
    const barW = Math.max(1.5, slot * 0.62);
    for (let i = 0; i < data.length; i++) {
      const barH = Math.max(1, ph * Math.min(1, data[i].rps / niceMax));
      const x = padL + (offset + i) * slot + (slot - barW) / 2;
      const y = padT + ph - barH;
      const g = ctx.createLinearGradient(0, y, 0, padT + ph);
      g.addColorStop(0, i === data.length - 1 ? "#818cf8" : "#22d3ee");
      g.addColorStop(1, "rgba(34,211,238,0.18)");
      ctx.fillStyle = g;
      ctx.beginPath();
      if (typeof ctx.roundRect === "function") ctx.roundRect(x, y, barW, barH, Math.min(3, barW / 2));
      else ctx.rect(x, y, barW, barH);
      ctx.fill();
    }
    const lastX = padL + (offset + data.length - 1) * slot + slot / 2;
    ctx.beginPath();
    ctx.arc(lastX, padT + 4, 2.5, 0, Math.PI * 2);
    ctx.fillStyle = "#a5b4fc";
    ctx.shadowColor = "#818cf8";
    ctx.shadowBlur = 12;
    ctx.fill();
    ctx.shadowBlur = 0;
  }

  function drawAll() {
    drawQueued = false;
    drawMain();
    drawLatency();
    drawRps();
  }

  function scheduleDraw() {
    if (drawQueued) return;
    drawQueued = true;
    requestAnimationFrame(drawAll);
  }

  if (typeof ResizeObserver === "function") {
    const ro = new ResizeObserver(() => scheduleDraw());
    ro.observe(document.querySelector(".grid"));
  }
  window.addEventListener("resize", scheduleDraw);

  drawAll();
})();
