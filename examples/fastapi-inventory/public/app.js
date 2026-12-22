"use strict";

const $ = (selector) => document.querySelector(selector);
const state = {
  items: [],
  stats: null,
  movements: [],
  filters: { q: "", category: "", low: false },
  editingId: null,
  adjustingId: null,
  deletingId: null,
  toastTimer: null,
};

const els = {
  search: $("#search"),
  categoryFilter: $("#categoryFilter"),
  lowOnly: $("#lowOnly"),
  refreshBtn: $("#refreshBtn"),
  addBtn: $("#addBtn"),
  connPill: $("#connPill"),
  itemsBody: $("#itemsBody"),
  itemCount: $("#itemCount"),
  categoryBars: $("#categoryBars"),
  movementList: $("#movementList"),
  categoryList: $("#categoryList"),
  statItems: $("#statItems"),
  statItemsSub: $("#statItemsSub"),
  statUnits: $("#statUnits"),
  statUnitsSub: $("#statUnitsSub"),
  statValue: $("#statValue"),
  statValueSub: $("#statValueSub"),
  statLow: $("#statLow"),
  statLowSub: $("#statLowSub"),
  lastSync: $("#lastSync"),
  itemDialog: $("#itemDialog"),
  itemForm: $("#itemForm"),
  itemError: $("#itemError"),
  itemDialogKicker: $("#itemDialogKicker"),
  itemDialogTitle: $("#itemDialogTitle"),
  itemSaveBtn: $("#itemSaveBtn"),
  fSku: $("#fSku"),
  fCategory: $("#fCategory"),
  fName: $("#fName"),
  fQuantity: $("#fQuantity"),
  fReorder: $("#fReorder"),
  fPrice: $("#fPrice"),
  adjustDialog: $("#adjustDialog"),
  adjustForm: $("#adjustForm"),
  adjustError: $("#adjustError"),
  adjustTitle: $("#adjustTitle"),
  adjustCurrent: $("#adjustCurrent"),
  fDelta: $("#fDelta"),
  fReason: $("#fReason"),
  deleteDialog: $("#deleteDialog"),
  deleteForm: $("#deleteForm"),
  deleteError: $("#deleteError"),
  deleteName: $("#deleteName"),
  toast: $("#toast"),
};

const moneyFmt = new Intl.NumberFormat("en-US", { style: "currency", currency: "USD" });
const intFmt = new Intl.NumberFormat("en-US");

function esc(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function money(value) {
  return moneyFmt.format(Number(value) || 0);
}

function whole(value) {
  return intFmt.format(Number(value) || 0);
}

function when(iso) {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "—";
  const seconds = Math.max(0, Math.round((Date.now() - date.getTime()) / 1000));
  if (seconds < 45) return "just now";
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  return date.toLocaleDateString("en-US", { month: "short", day: "numeric" });
}

function fullTime(iso) {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? "" : date.toLocaleString();
}

function showToast(message, isError = false) {
  clearTimeout(state.toastTimer);
  els.toast.textContent = message;
  els.toast.classList.toggle("error", isError);
  els.toast.classList.add("show");
  state.toastTimer = setTimeout(() => els.toast.classList.remove("show"), 2800);
}

function setConnection(online, text) {
  els.connPill.classList.toggle("offline", !online);
  els.connPill.classList.toggle("online", online);
  els.connPill.querySelector("span").textContent = text || (online ? "API online" : "API offline");
}

function formatApiError(data, status) {
  if (!data) return `Request failed (${status})`;
  let detail = data.detail ?? data.error;
  if (Array.isArray(detail)) {
    detail = detail
      .map((entry) => `${(entry.loc || []).slice(-1)[0] || "field"}: ${entry.msg}`)
      .join("; ");
  }
  return detail ? String(detail) : `Request failed (${status})`;
}

async function api(path, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (options.body) headers["Content-Type"] = "application/json";
  const response = await fetch(path, { ...options, headers });
  if (response.status === 204) return null;
  const data = await response.json().catch(() => null);
  if (!response.ok) throw new Error(formatApiError(data, response.status));
  return data;
}

function findItem(id) {
  return state.items.find((item) => item.id === id);
}

function renderStats() {
  const s = state.stats;
  if (!s) return;
  els.statItems.textContent = whole(s.total_items);
  els.statItemsSub.textContent = `${s.categories.length} active categor${s.categories.length === 1 ? "y" : "ies"}`;
  els.statUnits.textContent = whole(s.total_units);
  const avg = s.total_items ? Math.round(s.total_units / s.total_items) : 0;
  els.statUnitsSub.textContent = `avg ${whole(avg)} per SKU`;
  els.statValue.textContent = money(s.inventory_value);
  els.statValueSub.textContent = "quantity × unit price";
  els.statLow.textContent = whole(s.low_stock_count);
  els.statLowSub.textContent = s.out_of_stock
    ? `${s.out_of_stock} out of stock · reorder now`
    : "at or below reorder level";
  els.lastSync.textContent = `SQLite synced ${new Date().toLocaleTimeString()} · ${s.total_items} rows`;
}

function renderCategoryControls() {
  const s = state.stats;
  const cats = (s?.categories || []).map((c) => c.category);
  const current = state.filters.category;
  els.categoryFilter.innerHTML =
    '<option value="">All categories</option>' +
    cats.map((cat) => `<option value="${esc(cat)}">${esc(cat)}</option>`).join("");
  els.categoryFilter.value = cats.includes(current) ? current : "";
  els.categoryList.innerHTML = cats.map((cat) => `<option value="${esc(cat)}"></option>`).join("");
}

function renderItems() {
  const total = state.stats?.total_items ?? state.items.length;
  const filtered = Boolean(state.filters.q || state.filters.category || state.filters.low);
  els.itemCount.textContent = filtered
    ? `${state.items.length} of ${total} parts shown`
    : `${total} parts · persisted in SQLite`;

  if (!state.items.length) {
    els.itemsBody.innerHTML = `<tr><td colspan="5" class="empty">${
      filtered ? "No parts match those filters." : "No inventory yet — add your first part."
    }</td></tr>`;
    return;
  }

  els.itemsBody.innerHTML = state.items
    .map((item) => {
      const pct = Math.max(4, Math.min(100, Math.round((item.quantity / Math.max(item.reorder_level * 2, 4)) * 100)));
      const badge =
        item.quantity === 0
          ? '<span class="badge-low badge-out">OUT</span>'
          : item.low_stock
            ? '<span class="badge-low">LOW</span>'
            : "";
      return `
        <tr class="${item.low_stock ? "low" : ""}" data-id="${item.id}">
          <td>
            <div class="item-cell">
              <span class="item-name">${esc(item.name)}</span>
              <span class="item-meta"><span class="sku">${esc(item.sku)}</span><span class="cat-badge">${esc(item.category)}</span></span>
            </div>
          </td>
          <td class="stock-cell">
            <div class="stock-line"><b>${whole(item.quantity)}</b><span>/ reorder ${whole(item.reorder_level)}</span>${badge}</div>
            <div class="stock-bar"><i style="width:${pct}%"></i></div>
          </td>
          <td>
            <span class="money muted">${money(item.unit_price)}</span>
          </td>
          <td>
            <span class="money">${money(item.inventory_value)}</span>
            <span class="updated" title="${esc(fullTime(item.updated_at))}">${esc(when(item.updated_at))}</span>
          </td>
          <td>
            <div class="row-actions">
              <button class="act adjust" type="button" data-action="adjust" data-id="${item.id}" title="Adjust stock" aria-label="Adjust stock for ${esc(item.name)}">
                <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 12h14M8 7h8M8 17h8"/></svg>
              </button>
              <button class="act edit" type="button" data-action="edit" data-id="${item.id}" title="Edit item" aria-label="Edit ${esc(item.name)}">
                <svg viewBox="0 0 24 24" aria-hidden="true"><path d="m4 20 4.2-1 10.4-10.4a2 2 0 0 0 0-2.8l-.4-.4a2 2 0 0 0-2.8 0L5 15.8 4 20Z"/><path d="m13.5 6.5 4 4"/></svg>
              </button>
              <button class="act del" type="button" data-action="delete" data-id="${item.id}" title="Delete item" aria-label="Delete ${esc(item.name)}">
                <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 7h16M9 7V4h6v3M6.5 7l1 13h9l1-13M10 11v5M14 11v5"/></svg>
              </button>
            </div>
          </td>
        </tr>`;
    })
    .join("");
}

function renderCategories() {
  const cats = state.stats?.categories || [];
  if (!cats.length) {
    els.categoryBars.innerHTML = '<p class="empty small">No categories yet.</p>';
    return;
  }
  const maxValue = Math.max(...cats.map((cat) => cat.value), 1);
  els.categoryBars.innerHTML = cats
    .map((cat) => {
      const pct = Math.max(4, Math.round((cat.value / maxValue) * 100));
      return `
        <div class="cat-row">
          <div class="cat-top"><b>${esc(cat.category)}</b><span>${money(cat.value)} · ${whole(cat.units)} u</span></div>
          <div class="cat-track"><i style="width:${pct}%"></i></div>
        </div>`;
    })
    .join("");
}

function renderMovements() {
  if (!state.movements.length) {
    els.movementList.innerHTML = '<li class="empty small">No stock movements yet.</li>';
    return;
  }
  els.movementList.innerHTML = state.movements
    .map((move) => {
      const positive = move.delta > 0;
      return `
        <li>
          <span class="delta ${positive ? "plus" : "minus"}">${positive ? "+" : ""}${whole(move.delta)}</span>
          <div class="mov-body">
            <b>${esc(move.item_name)}</b>
            <span>${esc(move.reason)} · stock ${whole(move.stock_after)} · ${esc(when(move.created_at))}</span>
          </div>
        </li>`;
    })
    .join("");
}

function renderAll() {
  renderStats();
  renderCategoryControls();
  renderItems();
  renderCategories();
  renderMovements();
}

let searchTimer = null;

async function refresh() {
  els.refreshBtn.classList.add("spin");
  try {
    const params = new URLSearchParams();
    if (state.filters.q) params.set("q", state.filters.q);
    if (state.filters.category) params.set("category", state.filters.category);
    if (state.filters.low) params.set("low_stock", "true");
    const query = params.toString();
    const [itemsRes, stats, movements] = await Promise.all([
      api(`/api/items${query ? `?${query}` : ""}`),
      api("/api/stats"),
      api("/api/movements?limit=10"),
    ]);
    state.items = itemsRes.items;
    state.stats = stats;
    state.movements = movements.movements;
    setConnection(true);
    renderAll();
  } catch (error) {
    setConnection(false);
    showToast(`Inventory API: ${error.message}`, true);
    if (!state.stats) {
      els.itemsBody.innerHTML = `<tr><td colspan="5" class="empty">Could not reach /api — is the FastAPI backend running on :4002?<br>${esc(error.message)}</td></tr>`;
    }
  } finally {
    els.refreshBtn.classList.remove("spin");
  }
}

/* ---------- item create / edit ---------- */

function openItemDialog(item) {
  state.editingId = item ? item.id : null;
  els.itemForm.reset();
  els.itemError.textContent = "";
  els.itemDialogKicker.textContent = item ? "Edit part" : "New part";
  els.itemDialogTitle.textContent = item ? "Edit inventory item" : "Add inventory item";
  els.itemSaveBtn.textContent = item ? "Save changes" : "Add to inventory";
  if (item) {
    els.fSku.value = item.sku;
    els.fName.value = item.name;
    els.fCategory.value = item.category;
    els.fQuantity.value = item.quantity;
    els.fReorder.value = item.reorder_level;
    els.fPrice.value = item.unit_price;
  } else {
    els.fQuantity.value = "0";
    els.fReorder.value = "5";
    els.fPrice.value = "0";
  }
  els.itemDialog.showModal();
  setTimeout(() => (item ? els.fName : els.fSku).focus(), 30);
}

async function submitItem(event) {
  event.preventDefault();
  els.itemError.textContent = "";
  const fd = new FormData(els.itemForm);
  const payload = {
    sku: String(fd.get("sku") || "").trim(),
    name: String(fd.get("name") || "").trim(),
    category: String(fd.get("category") || "").trim(),
    quantity: Number(fd.get("quantity")),
    reorder_level: Number(fd.get("reorder_level")),
    unit_price: Number(fd.get("unit_price")),
  };
  if (!Number.isInteger(payload.quantity) || !Number.isInteger(payload.reorder_level)) {
    els.itemError.textContent = "Quantity and reorder level must be whole numbers.";
    return;
  }
  const editing = state.editingId;
  els.itemSaveBtn.disabled = true;
  try {
    if (editing == null) {
      await api("/api/items", { method: "POST", body: JSON.stringify(payload) });
      showToast(`${payload.name} added to inventory`);
    } else {
      await api(`/api/items/${editing}`, { method: "PUT", body: JSON.stringify(payload) });
      showToast(`${payload.name} updated`);
    }
    els.itemDialog.close();
    await refresh();
  } catch (error) {
    els.itemError.textContent = error.message;
  } finally {
    els.itemSaveBtn.disabled = false;
  }
}

/* ---------- stock adjustment ---------- */

function openAdjustDialog(item) {
  state.adjustingId = item.id;
  els.adjustForm.reset();
  els.adjustError.textContent = "";
  els.adjustTitle.textContent = "Adjust stock";
  els.adjustCurrent.innerHTML = `<b>${esc(item.sku)}</b> · ${esc(item.name)} · <b>${whole(item.quantity)}</b> on hand`;
  els.fReason.value = "manual adjustment";
  els.adjustDialog.showModal();
  setTimeout(() => els.fDelta.focus(), 30);
}

async function submitAdjust(event) {
  event.preventDefault();
  els.adjustError.textContent = "";
  const delta = Number(els.fDelta.value);
  const reason = els.fReason.value.trim() || "manual adjustment";
  if (!Number.isInteger(delta) || delta === 0) {
    els.adjustError.textContent = "Enter a non-zero whole-number delta (positive or negative).";
    return;
  }
  const item = findItem(state.adjustingId);
  const submit = els.adjustForm.querySelector('button[type="submit"]');
  submit.disabled = true;
  try {
    const updated = await api(`/api/items/${state.adjustingId}/adjust`, {
      method: "POST",
      body: JSON.stringify({ delta, reason }),
    });
    els.adjustDialog.close();
    showToast(`${updated.sku}: ${delta > 0 ? "+" : ""}${delta} → ${updated.quantity} on hand`);
    await refresh();
  } catch (error) {
    els.adjustError.textContent = error.message;
  } finally {
    submit.disabled = false;
  }
}

/* ---------- delete ---------- */

function openDeleteDialog(item) {
  state.deletingId = item.id;
  els.deleteForm.reset();
  els.deleteError.textContent = "";
  els.deleteName.textContent = `${item.name} (${item.sku})`;
  els.deleteDialog.showModal();
}

async function submitDelete(event) {
  event.preventDefault();
  els.deleteError.textContent = "";
  const item = findItem(state.deletingId);
  const submit = els.deleteForm.querySelector('button[type="submit"]');
  submit.disabled = true;
  try {
    await api(`/api/items/${state.deletingId}`, { method: "DELETE" });
    els.deleteDialog.close();
    showToast(`${item?.name || "Item"} deleted`);
    await refresh();
  } catch (error) {
    els.deleteError.textContent = error.message;
  } finally {
    submit.disabled = false;
  }
}

/* ---------- wiring ---------- */

els.search.addEventListener("input", () => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(() => {
    state.filters.q = els.search.value.trim();
    refresh();
  }, 220);
});

els.categoryFilter.addEventListener("change", () => {
  state.filters.category = els.categoryFilter.value;
  refresh();
});

els.lowOnly.addEventListener("change", () => {
  state.filters.low = els.lowOnly.checked;
  refresh();
});

els.refreshBtn.addEventListener("click", refresh);
els.addBtn.addEventListener("click", () => openItemDialog(null));

els.itemsBody.addEventListener("click", (event) => {
  const button = event.target.closest("button[data-action]");
  if (!button) return;
  const item = findItem(Number(button.dataset.id));
  if (!item) return;
  if (button.dataset.action === "adjust") openAdjustDialog(item);
  else if (button.dataset.action === "edit") openItemDialog(item);
  else if (button.dataset.action === "delete") openDeleteDialog(item);
});

els.itemForm.addEventListener("submit", submitItem);
els.adjustForm.addEventListener("submit", submitAdjust);
els.deleteForm.addEventListener("submit", submitDelete);

els["deltaChips"] = $("#deltaChips");
els["deltaChips"].addEventListener("click", (event) => {
  const chip = event.target.closest("button[data-delta]");
  if (!chip) return;
  els.fDelta.value = chip.dataset.delta;
  els.fDelta.focus();
});

for (const dialog of [els.itemDialog, els.adjustDialog, els.deleteDialog]) {
  dialog.addEventListener("click", (event) => {
    if (event.target === dialog) dialog.close();
  });
  dialog.querySelectorAll("[data-close]").forEach((button) => {
    button.addEventListener("click", () => dialog.close());
  });
}

document.addEventListener("keydown", (event) => {
  const tag = document.activeElement?.tagName || "";
  if (event.key === "/" && !["INPUT", "TEXTAREA", "SELECT"].includes(tag)) {
    event.preventDefault();
    els.search.focus();
  }
});

refresh();
setInterval(() => {
  if (!document.hidden && !document.querySelector("dialog[open]")) refresh();
}, 30000);
