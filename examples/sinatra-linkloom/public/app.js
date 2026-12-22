"use strict";

const $ = (sel) => document.querySelector(sel);
const state = {
  links: [],
  stats: null,
  visits: [],
  search: "",
  editing: null,
  deleting: null,
  toastTimer: null,
};

const els = {
  search: $("#search"),
  newBtn: $("#newBtn"),
  connPill: $("#connPill"),
  shortenForm: $("#shortenForm"),
  sUrl: $("#sUrl"),
  sSlug: $("#sSlug"),
  sTitle: $("#sTitle"),
  sHint: $("#sHint"),
  sBtn: $("#sBtn"),
  statLinks: $("#statLinks"),
  statLinksSub: $("#statLinksSub"),
  statClicks: $("#statClicks"),
  statClicksSub: $("#statClicksSub"),
  stat7d: $("#stat7d"),
  stat7dSub: $("#stat7dSub"),
  statAvg: $("#statAvg"),
  statAvgSub: $("#statAvgSub"),
  linkCount: $("#linkCount"),
  linkList: $("#linkList"),
  chart: $("#chart"),
  topList: $("#topList"),
  visitFeed: $("#visitFeed"),
  editDialog: $("#editDialog"),
  editForm: $("#editForm"),
  editTitle: $("#editTitle"),
  editError: $("#editError"),
  editSaveBtn: $("#editSaveBtn"),
  fUrl: $("#fUrl"),
  fTitle: $("#fTitle"),
  fSlug: $("#fSlug"),
  deleteDialog: $("#deleteDialog"),
  deleteForm: $("#deleteForm"),
  deleteError: $("#deleteError"),
  deleteName: $("#deleteName"),
  deleteClicks: $("#deleteClicks"),
  toast: $("#toast"),
};

const intFmt = new Intl.NumberFormat("en-US");

function esc(v) {
  return String(v ?? "")
    .replaceAll("&", "&")
    .replaceAll("<", "<")
    .replaceAll(">", ">")
    .replaceAll('"', """)
    .replaceAll("'", "&#39;");
}

function whole(n) {
  return intFmt.format(Number(n) || 0);
}

function when(iso) {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "never";
  const s = Math.max(0, Math.round((Date.now() - d.getTime()) / 1000));
  if (s < 45) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return d.toLocaleDateString("en-US", { month: "short", day: "numeric" });
}

function shortUrl(link) {
  return `${location.origin}${link.short_path}`;
}

function showToast(msg, isErr = false) {
  clearTimeout(state.toastTimer);
  els.toast.textContent = msg;
  els.toast.classList.toggle("error", isErr);
  els.toast.classList.add("show");
  state.toastTimer = setTimeout(() => els.toast.classList.remove("show"), 2800);
}

function setConnection(online, text) {
  els.connPill.classList.toggle("offline", !online);
  els.connPill.querySelector("span").textContent = text || (online ? "API online" : "API offline");
}

async function api(path, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (options.body) headers["Content-Type"] = "application/json";
  const res = await fetch(path, { ...options, headers });
  if (res.status === 204) return null;
  const data = await res.json().catch(() => null);
  if (!res.ok) {
    const detail = data && (data.error || data.detail);
    throw new Error(detail ? String(detail) : `Request failed (${res.status})`);
  }
  return data;
}

/* ---------- rendering ---------- */

function renderStats() {
  const s = state.stats;
  if (!s) return;
  els.statLinks.textContent = whole(s.total_links);
  els.statLinksSub.textContent = `${s.active_links} with clicks`;
  els.statClicks.textContent = whole(s.total_clicks);
  els.statClicksSub.textContent = "tracked redirects";
  els.stat7d.textContent = whole(s.clicks_7d);
  els.stat7dSub.textContent = `last week · ${whole(s.clicks_30d)} in 30 d`;
  els.statAvg.textContent = Number(s.avg_clicks).toFixed(1);
  els.statAvgSub.textContent = "clicks / active link";
}

function renderChart() {
  const series = state.stats?.series || [];
  if (!series.length) {
    els.chart.innerHTML = '<p class="empty small">No visits yet.</p>';
    return;
  }
  const max = Math.max(...series.map((d) => d.clicks), 1);
  const today = series[series.length - 1];
  els.chart.innerHTML = series
    .map((d) => {
      const pct = Math.max(4, Math.round((d.clicks / max) * 100));
      const isToday = d.date === today.date ? " today" : "";
      return `<div class="bar${isToday}" title="${d.date}: ${d.clicks} clicks">
          <b>${d.clicks || ""}</b>
          <div class="track"><div class="fill" style="height:${pct}%"></div></div>
          <span>${esc(d.label)}</span>
        </div>`;
    })
    .join("");
}

function renderLinks() {
  const filtered = Boolean(state.search);
  els.linkCount.textContent = filtered
    ? `${state.links.length} matching “${state.search}”`
    : `${state.links.length} link${state.links.length === 1 ? "" : "s"} · SQLite ledger`;
  if (!state.links.length) {
    els.linkList.innerHTML = `<li class="empty">${
      filtered ? "No links match that search." : "No links yet — shorten your first URL above."
    }</li>`;
    return;
  }
  els.linkList.innerHTML = state.links
    .map((link) => {
      const zero = link.click_count === 0;
      return `
      <li data-id="${link.id}">
        <div class="link-main">
          <div class="link-top">
            <span class="short-chip"><b>/r/${esc(link.slug)}</b>
              <button class="copy-btn" type="button" data-copy="${esc(shortUrl(link))}" title="Copy short URL" aria-label="Copy short URL for ${esc(link.title)}">
                <svg viewBox="0 0 24 24" aria-hidden="true"><rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V6a2 2 0 0 1 2-2h9"/></svg>
              </button>
            </span>
            <a class="link-url" href="${esc(link.url)}" target="_blank" rel="noopener noreferrer">${esc(link.url)}</a>
          </div>
          <span class="link-title">${esc(link.title)}</span>
          <div class="link-meta">
            <span class="click-badge${zero ? " zero" : ""}">${whole(link.click_count)} clicks</span>
            <span class="badge-7d">+${whole(link.clicks_7d)} / 7 d</span>
            <span>created ${esc(when(link.created_at))}</span>
            <span>last click ${esc(when(link.last_clicked_at))}</span>
          </div>
        </div>
        <div class="link-actions">
          <a class="act open" href="${esc(link.short_path)}" target="_blank" rel="noopener" title="Open short link (tracks the click)" aria-label="Open ${esc(link.title)} short link">
            <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M14 4h6v6M20 4l-9 9M11 5H6a2 2 0 0 0-2 2v11a2 2 0 0 0 2 2h11a2 2 0 0 0 2-2v-5"/></svg>
          </a>
          <button class="act edit" type="button" data-edit="${link.id}" title="Edit link" aria-label="Edit ${esc(link.title)}">
            <svg viewBox="0 0 24 24" aria-hidden="true"><path d="m4 20 4.2-1 10.4-10.4a2 2 0 0 0 0-2.8l-.4-.4a2 2 0 0 0-2.8 0L5 15.8 4 20Z"/><path d="m13.5 6.5 4 4"/></svg>
          </button>
          <button class="act del" type="button" data-del="${link.id}" title="Delete link" aria-label="Delete ${esc(link.title)}">
            <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 7h16M9 7V4h6v3M6.5 7l1 13h9l1-13M10 11v5M14 11v5"/></svg>
          </button>
        </div>
      </li>`;
    })
    .join("");
}

function renderTop() {
  const top = state.stats?.top_links || [];
  if (!top.length) {
    els.topList.innerHTML = '<li class="empty small">No clicks recorded yet.</li>';
    return;
  }
  els.topList.innerHTML = top
    .map((l, i) => `
      <li>
        <span class="rank">${i + 1}</span>
        <div class="t-main"><b title="${esc(l.url)}">${esc(l.title)}</b><span>/r/${esc(l.slug)} · ${esc(when(l.last_clicked_at))}</span></div>
        <span class="t-count">${whole(l.click_count)}</span>
      </li>`)
    .join("");
}

function renderVisits() {
  if (!state.visits.length) {
    els.visitFeed.innerHTML = '<li class="empty small">No visits yet.</li>';
    return;
  }
  els.visitFeed.innerHTML = state.visits
    .map((v) => {
      const direct = !v.source || v.source === "Direct";
      return `
      <li>
        <span class="src${direct ? " direct" : ""}" title="${esc(v.source || "Direct")}">${esc(v.source || "Direct")}</span>
        <div class="v-main"><b title="${esc(v.title)}">${esc(v.title)}</b><span>/r/${esc(v.slug)} · ${esc(when(v.clicked_at))}</span></div>
      </li>`;
    })
    .join("");
}

function renderAll() {
  renderStats();
  renderChart();
  renderLinks();
  renderTop();
  renderVisits();
}

async function refresh() {
  try {
    const query = state.search ? `?q=${encodeURIComponent(state.search)}` : "";
    const [links, stats, visits] = await Promise.all([
      api(`/api/links${query}`),
      api("/api/stats"),
      api("/api/visits?limit=12"),
    ]);
    state.links = links.links;
    state.stats = stats;
    state.visits = visits.visits;
    setConnection(true);
    renderAll();
  } catch (err) {
    setConnection(false);
    showToast(`Linkloom API: ${err.message}`, true);
    if (!state.stats) {
      els.linkList.innerHTML = `<li class="empty">Could not reach /api — is the Sinatra backend running on :4003?<br>${esc(err.message)}</li>`;
    }
  }
}

/* ---------- shorten ---------- */

async function submitShorten(event) {
  event.preventDefault();
  const url = els.sUrl.value.trim();
  if (!url) return;
  const payload = { url };
  const slug = els.sSlug.value.trim();
  const title = els.sTitle.value.trim();
  if (slug) payload.slug = slug;
  if (title) payload.title = title;
  els.sBtn.disabled = true;
  els.sHint.classList.remove("error");
  els.sHint.textContent = "Minting…";
  try {
    const link = await api("/api/links", { method: "POST", body: JSON.stringify(payload) });
    els.sHint.textContent = `${shortUrl(link)} is live — ${link.short_path}`;
    els.shortenForm.reset();
    els.sHint.classList.remove("error");
    showToast(`/r/${link.slug} created`);
    await refresh();
  } catch (err) {
    els.sHint.textContent = err.message;
    els.sHint.classList.add("error");
  } finally {
    els.sBtn.disabled = false;
  }
}

/* ---------- edit ---------- */

function openEdit(link) {
  state.editing = link;
  els.editForm.reset();
  els.editError.textContent = "";
  els.editTitle.textContent = `Edit /r/${link.slug}`;
  els.fUrl.value = link.url;
  els.fTitle.value = link.title;
  els.fSlug.value = link.slug;
  els.editDialog.showModal();
  setTimeout(() => els.fUrl.focus(), 30);
}

async function submitEdit(event) {
  event.preventDefault();
  const id = state.editing?.id;
  if (id == null) return;
  els.editError.textContent = "";
  const body = {};
  if (els.fUrl.value.trim() && els.fUrl.value.trim() !== state.editing.url) body.url = els.fUrl.value.trim();
  if (els.fTitle.value.trim() !== state.editing.title) body.title = els.fTitle.value.trim();
  if (els.fSlug.value.trim() !== state.editing.slug) body.slug = els.fSlug.value.trim().toLowerCase();
  if (!Object.keys(body).length) {
    els.editDialog.close();
    return;
  }
  els.editSaveBtn.disabled = true;
  try {
    const link = await api(`/api/links/${id}`, { method: "PATCH", body: JSON.stringify(body) });
    els.editDialog.close();
    showToast(`/r/${link.slug} updated`);
    await refresh();
  } catch (err) {
    els.editError.textContent = err.message;
  } finally {
    els.editSaveBtn.disabled = false;
  }
}

/* ---------- delete ---------- */

function openDelete(link) {
  state.deleting = link;
  els.deleteForm.reset();
  els.deleteError.textContent = "";
  els.deleteName.textContent = `/r/${link.slug} — ${link.title}`;
  els.deleteClicks.textContent = whole(link.click_count);
  els.deleteDialog.showModal();
}

async function submitDelete(event) {
  event.preventDefault();
  const id = state.deleting?.id;
  if (id == null) return;
  els.deleteError.textContent = "";
  const btn = els.deleteForm.querySelector('button[type="submit"]');
  btn.disabled = true;
  try {
    await api(`/api/links/${id}`, { method: "DELETE" });
    els.deleteDialog.close();
    showToast(`/r/${state.deleting.slug} deleted`);
    await refresh();
  } catch (err) {
    els.deleteError.textContent = err.message;
  } finally {
    btn.disabled = false;
  }
}

/* ---------- wiring ---------- */

let searchTimer = null;
els.search.addEventListener("input", () => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(() => {
    state.search = els.search.value.trim();
    refresh();
  }, 220);
});

els.shortenForm.addEventListener("submit", submitShorten);
els.editForm.addEventListener("submit", submitEdit);
els.deleteForm.addEventListener("submit", submitDelete);
els.newBtn.addEventListener("click", () => {
  els.sUrl.focus();
  els.sUrl.select();
});

els.linkList.addEventListener("click", async (event) => {
  const copy = event.target.closest("button[data-copy]");
  if (copy) {
    try {
      await navigator.clipboard.writeText(copy.dataset.copy);
    } catch {
      showToast("Clipboard blocked by the browser", true);
      return;
    }
    copy.classList.add("done");
    setTimeout(() => copy.classList.remove("done"), 900);
    showToast("Short URL copied");
    return;
  }
  const edit = event.target.closest("button[data-edit]");
  if (edit) {
    const link = state.links.find((l) => l.id === Number(edit.dataset.edit));
    if (link) openEdit(link);
    return;
  }
  const del = event.target.closest("button[data-del]");
  if (del) {
    const link = state.links.find((l) => l.id === Number(del.dataset.del));
    if (link) openDelete(link);
  }
});

for (const dialog of [els.editDialog, els.deleteDialog]) {
  dialog.addEventListener("click", (event) => {
    if (event.target === dialog) dialog.close();
  });
  dialog.querySelectorAll("[data-close]").forEach((btn) => btn.addEventListener("click", () => dialog.close()));
}

document.addEventListener("keydown", (event) => {
  const tag = document.activeElement?.tagName || "";
  const inShorten = els.shortenForm.contains(document.activeElement);
  if (event.key === "/" && !["INPUT", "TEXTAREA", "SELECT"].includes(tag) && !inShorten) {
    event.preventDefault();
    els.search.focus();
  }
});

refresh();
setInterval(() => {
  if (!document.hidden && !document.querySelector("dialog[open]")) refresh();
}, 30000);
